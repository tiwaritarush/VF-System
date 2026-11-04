//! WSTG coverage: which tests of the OWASP Web Security Testing Guide a campaign exercised, what it found,
//! and what it didn't cover. A vf test maps to WSTG tests through its vulnerability type (vf-authored,
//! [`crate::classify::wstg_for`]).

use std::collections::BTreeMap;

use crate::{Kb, KbError};

/// One run, reduced to what coverage needs.
#[derive(Debug, Clone)]
pub struct Run {
    pub test: String,
    pub vuln_type: String,
    /// `finding`, `refuted`, `design_question`, `void`, `note`, `lead` or `stopped`.
    pub outcome: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// At least one run found something.
    Found,
    /// Runs completed and found nothing to report (refuted, design question, void, note).
    TestedClean,
    /// Runs didn't complete (lead, stopped): not evidence either way.
    Inconclusive,
    NotCovered,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::TestedClean => "tested, nothing found",
            Self::Inconclusive => "inconclusive",
            Self::NotCovered => "not covered",
        }
    }
}

pub struct Coverage {
    /// WSTG id → (category, name, status, the tests that covered it).
    pub rows: Vec<(String, String, String, Status, Vec<String>)>,
}

pub fn coverage(kb: &Kb, runs: &[Run]) -> Result<Coverage, KbError> {
    let mut by_wstg: BTreeMap<&str, (Status, Vec<String>)> = BTreeMap::new();
    for r in runs {
        let s = match r.outcome.as_str() {
            "finding" => Status::Found,
            "refuted" | "design_question" | "void" | "note" => Status::TestedClean,
            _ => Status::Inconclusive,
        };
        for w in crate::classify::wstg_for(&r.vuln_type) {
            let e = by_wstg.entry(w).or_insert((Status::NotCovered, Vec::new()));
            e.0 = e.0.min(s);
            if !e.1.contains(&r.test) {
                e.1.push(r.test.clone());
            }
        }
    }
    let mut st = kb.conn().prepare("SELECT id, category, name FROM wstg ORDER BY category, id")?;
    let all = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
    let mut rows = Vec::new();
    for row in all {
        let (id, cat, name) = row?;
        let (status, tests) = by_wstg.get(id.as_str()).cloned().unwrap_or((Status::NotCovered, Vec::new()));
        rows.push((id, cat, name, status, tests));
    }
    Ok(Coverage { rows })
}

impl Coverage {
    pub fn count(&self, s: Status) -> usize {
        self.rows.iter().filter(|r| r.3 == s).count()
    }

    pub fn markdown(&self, snapshot: &str) -> String {
        let mut out = format!(
            "## WSTG coverage\n\n{} of {} WSTG tests exercised: {} found something, {} found nothing, {} inconclusive. \
             Mapping from vf tests to WSTG is vf-authored; WSTG ids from KB snapshot `{}`.\n\n",
            self.rows.len() - self.count(Status::NotCovered),
            self.rows.len(),
            self.count(Status::Found),
            self.count(Status::TestedClean),
            self.count(Status::Inconclusive),
            &snapshot[..snapshot.len().min(12)],
        );
        let mut cat = String::new();
        for (id, c, name, status, tests) in &self.rows {
            if *status == Status::NotCovered {
                continue;
            }
            if *c != cat {
                out.push_str(&format!("\n**{c}**\n\n| Test | Status | Covered by |\n|---|---|---|\n"));
                cat = c.clone();
            }
            out.push_str(&format!("| {id} {name} | {} | {} |\n", status.label(), tests.join(", ")));
        }
        let missing: Vec<&str> = self.rows.iter().filter(|r| r.3 == Status::NotCovered).map(|r| r.0.as_str()).collect();
        out.push_str(&format!("\n**Not covered** ({}): {}\n", missing.len(), missing.join(", ")));
        out
    }
}
