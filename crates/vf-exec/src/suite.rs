//! Running a lab suite (`vf.lab-suite/1`) and comparing it with lab ground truth
//! (`vf.lab-ground-truth/1`). Used by `vf suite` and by the exit-gate test.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use vf_core::dsl::TestFile;
use vf_verify::Outcome;

use crate::{Approver, ExecError, Executor, RunConfig, RunReport};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    pub format: String,
    /// UI pages (paths on the scope's first `url` rule) to read as each principal before the suite runs:
    /// the app's UI-implied policy becomes an intent signal (Intent Mining).
    #[serde(default)]
    pub ui_pages: Vec<String>,
    /// Single-page-app pages (paths on the scope's first `url` rule) to render in vf's browser as each
    /// principal with a browser session: the reads each one's UI makes on its own become what that UI offers
    /// (`vf_intent::offered_by_requests`). The caller renders them (it owns the browser) and passes the policy
    /// to [`run_suite_with_ui`].
    #[serde(default)]
    pub ui_spa_pages: Vec<String>,
    pub case: Vec<Case>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub scenario: String,
    pub test: String,
    #[serde(default)]
    pub subtests: Vec<String>,
    /// Ground-truth key to compare with on the vulnerable twin (default `vulnerable`).
    pub expect_vulnerable: Option<String>,
    /// Ground-truth key to compare with on the fixed twin (default `fixed`).
    pub expect_fixed: Option<String>,
}

/// Ground truth: per scenario, whether it's intended and the expected outcome on each twin.
pub struct GroundTruth {
    scenarios: BTreeMap<String, toml::Table>,
}

impl GroundTruth {
    pub fn parse(text: &str) -> Result<Self, String> {
        let v: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
        if v.get("format").and_then(|f| f.as_str()) != Some("vf.lab-ground-truth/1") {
            return Err("expected format \"vf.lab-ground-truth/1\"".into());
        }
        let list = v.get("scenario").and_then(|s| s.as_array()).ok_or("no [[scenario]] entries")?;
        let mut scenarios = BTreeMap::new();
        for s in list {
            let t = s.as_table().ok_or("scenario must be a table")?;
            let id = t.get("id").and_then(|i| i.as_str()).ok_or("scenario without id")?;
            scenarios.insert(id.to_string(), t.clone());
        }
        Ok(Self { scenarios })
    }

    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.scenarios.keys().map(String::as_str)
    }

    pub fn intended(&self, scenario: &str) -> Option<bool> {
        self.scenarios.get(scenario)?.get("intended")?.as_bool()
    }

    /// The same expectations, but no lab intent: every intent signal has to come from the app itself.
    pub fn without_intent(mut self) -> Self {
        for t in self.scenarios.values_mut() {
            t.remove("intended");
        }
        self
    }

    /// The expectation table for `twin` (`"vulnerable"` or `"fixed"`).
    pub fn expected(&self, scenario: &str, twin: &str) -> Option<&toml::Table> {
        self.scenarios.get(scenario)?.get(twin)?.as_table()
    }
}

/// A run, reduced to what ground truth talks about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub outcome: String,
    pub claim_type: Option<String>,
    pub caveats: BTreeSet<String>,
    pub metrics: BTreeMap<String, String>,
    /// The vector for a finding; the reason otherwise.
    pub detail: String,
}

pub fn summarize(report: &RunReport) -> Summary {
    let simple = |outcome: &str, detail: String| Summary {
        outcome: outcome.into(),
        claim_type: None,
        caveats: BTreeSet::new(),
        metrics: BTreeMap::new(),
        detail,
    };
    let outcome = match report {
        RunReport::Stopped { reason } => return simple("lead", reason.clone()),
        RunReport::Preflight { outcome } | RunReport::Gated { outcome, .. } => outcome,
    };
    let name = |v: serde_json::Value| v.as_str().map(String::from).unwrap_or_default();
    match outcome {
        Outcome::Finding(f) => {
            let r = f.rating();
            Summary {
                outcome: "finding".into(),
                claim_type: Some(name(serde_json::to_value(r.claim_type).expect("serializes"))),
                caveats: r
                    .caveats
                    .iter()
                    .map(|c| name(serde_json::to_value(c).expect("serializes")["kind"].clone()))
                    .collect(),
                metrics: r.metrics.iter().map(|(m, v)| (format!("{m:?}"), v.to_string())).collect(),
                detail: format!("{} {} {}", r.score, r.score.rating(), r.vector()),
            }
        }
        Outcome::Lead { gate, reason, blocked_by } => simple("lead", format!("{gate:?}: {reason} {blocked_by:?}")),
        Outcome::Refuted { reason } => simple("refuted", reason.clone()),
        Outcome::Void { rule } => simple("void", rule.clone()),
        Outcome::Dropped { reason } => simple("dropped", reason.clone()),
        Outcome::DesignQuestion { reason } => simple("design_question", reason.clone()),
        Outcome::Note { excluded_type } => simple("note", excluded_type.clone()),
    }
}

/// Differences between an expectation table and a summary. Empty means it matches.
pub fn compare(expected: &toml::Table, got: &Summary) -> Vec<String> {
    let mut out = Vec::new();
    let want = expected.get("outcome").and_then(|o| o.as_str()).unwrap_or("?");
    if want != got.outcome {
        out.push(format!("outcome: expected {want}, got {} ({})", got.outcome, got.detail));
        return out;
    }
    if let Some(ct) = expected.get("claim_type").and_then(|v| v.as_str())
        && got.claim_type.as_deref() != Some(ct)
    {
        out.push(format!("claim_type: expected {ct}, got {:?}", got.claim_type));
    }
    if let Some(cv) = expected.get("caveats").and_then(|v| v.as_array()) {
        let want: BTreeSet<String> = cv.iter().filter_map(|c| c.as_str().map(String::from)).collect();
        if want != got.caveats {
            out.push(format!("caveats: expected {want:?}, got {:?}", got.caveats));
        }
    }
    if let Some(want) = expected.get("detail_contains").and_then(|v| v.as_str())
        && !got.detail.contains(want)
    {
        out.push(format!("detail: expected it to mention \"{want}\", got \"{}\"", got.detail));
    }
    if let Some(cvss) = expected.get("cvss").and_then(|v| v.as_table()) {
        for (m, v) in cvss {
            if got.metrics.get(m).map(String::as_str) != v.as_str() {
                out.push(format!("{m}: expected {v}, got {:?} ({})", got.metrics.get(m), got.detail));
            }
        }
    }
    out
}

#[derive(Debug)]
pub struct CaseResult {
    pub scenario: String,
    pub summary: Summary,
    pub mismatches: Vec<String>,
    /// What ran and what came back, for bundling findings into PCFs.
    pub run: Option<CaseRun>,
}

#[derive(Debug)]
pub struct CaseRun {
    pub test: TestFile,
    pub subtests: Vec<TestFile>,
    pub report: RunReport,
    /// The run's ledger entries, `(first_seq, last_seq)`.
    pub ledger_range: Option<(u64, u64)>,
}

/// Load the suite in `dir`, run every case on this executor, and compare with ground truth for `twin`.
pub async fn run_suite(
    exec: &mut Executor<'_>,
    dir: &Path,
    gt: &GroundTruth,
    twin: &str,
    approver: &mut dyn Approver,
    campaign_key: [u8; 32],
    run_prefix: &str,
) -> Result<Vec<CaseResult>, ExecError> {
    run_suite_with_ui(exec, dir, gt, twin, approver, campaign_key, run_prefix, None).await
}

/// The suite's `ui_spa_pages`, if it has any.
pub fn spa_pages(dir: &Path) -> Result<Vec<String>, ExecError> {
    let text = std::fs::read_to_string(dir.join("suite.toml"))
        .map_err(|e| ExecError::Config(format!("{}: {e}", dir.join("suite.toml").display())))?;
    let suite: Suite = toml::from_str(&text).map_err(|e| ExecError::Config(e.to_string()))?;
    Ok(suite.ui_spa_pages)
}

/// As [`run_suite`], with what single-page-app UIs offered each principal (from `ui_spa_pages`, rendered by
/// the caller) added to the UI policy.
#[allow(clippy::too_many_arguments)]
pub async fn run_suite_with_ui(
    exec: &mut Executor<'_>,
    dir: &Path,
    gt: &GroundTruth,
    twin: &str,
    approver: &mut dyn Approver,
    campaign_key: [u8; 32],
    run_prefix: &str,
    spa: Option<vf_intent::UiPolicy>,
) -> Result<Vec<CaseResult>, ExecError> {
    let read = |f: &str| {
        std::fs::read_to_string(dir.join(f)).map_err(|e| ExecError::Config(format!("{}: {e}", dir.join(f).display())))
    };
    let suite: Suite = toml::from_str(&read("suite.toml")?).map_err(|e| ExecError::Config(e.to_string()))?;
    if suite.format != "vf.lab-suite/1" {
        return Err(ExecError::Config("expected format \"vf.lab-suite/1\"".into()));
    }
    let ui = if suite.ui_pages.is_empty() {
        None
    } else {
        let base = exec
            .scope
            .scope
            .in_rules
            .iter()
            .find_map(|r| r.url.as_deref().and_then(|u| url::Url::parse(u).ok()))
            .ok_or_else(|| ExecError::Config("ui_pages need a url rule in the scope".into()))?;
        let pages: Vec<url::Url> = suite.ui_pages.iter().filter_map(|p| base.join(p).ok()).collect();
        let policy = vf_intent::mine(exec.kernel, exec.client, exec.ledger, &mut *approver, &pages)
            .await
            .map_err(|e| ExecError::Config(format!("intent mining: {e}")))?;
        Some(policy)
    };
    let ui = match (ui, spa) {
        (Some(mut u), Some(s)) => {
            u.pages.extend(s.pages);
            for (p, o) in s.by_principal {
                u.by_principal.entry(p).or_default().merge(o);
            }
            Some(u)
        }
        (u, s) => u.or(s),
    };
    let load = |f: &str| -> Result<TestFile, ExecError> {
        TestFile::load_toml(&read(f)?).map_err(|e| ExecError::Config(format!("{f}: {e}")))
    };
    let tests = suite.case.iter().map(|c| load(&c.test)).collect::<Result<Vec<_>, _>>()?;
    let mut results = Vec::new();
    for (n, (case, test)) in suite.case.iter().zip(&tests).enumerate() {
        // The suite picks cases in file order: the remaining cases are the options, chosen with certainty.
        exec.set_choice("suite_order", tests[n..].iter().map(|t| t.test.id.clone()).collect());
        let subs = case.subtests.iter().map(|f| load(f)).collect::<Result<Vec<_>, _>>()?;
        let mut cfg = RunConfig {
            campaign_key,
            run_nonce: format!("{run_prefix}-{}-{n}", case.scenario.to_lowercase()),
            approver: &mut *approver,
            lab_intent: gt.intended(&case.scenario),
            ui: ui.as_ref(),
        };
        let report = exec.run(test, &subs, &mut cfg).await?;
        let ledger_range = exec.last_ledger_range();
        let summary = summarize(&report);
        let key = match twin {
            "vulnerable" => case.expect_vulnerable.as_deref().unwrap_or("vulnerable"),
            "fixed" => case.expect_fixed.as_deref().unwrap_or("fixed"),
            other => other,
        };
        let mismatches = match gt.expected(&case.scenario, key) {
            Some(exp) => compare(exp, &summary),
            None => vec![format!("no ground truth \"{key}\" for {}", case.scenario)],
        };
        results.push(CaseResult {
            scenario: case.scenario.clone(),
            summary,
            mismatches,
            run: Some(CaseRun { test: test.clone(), subtests: subs, report, ledger_range }),
        });
    }
    let covered: BTreeSet<String> = results.iter().map(|r| r.scenario.clone()).collect();
    for id in gt.ids() {
        if !covered.contains(id) {
            results.push(CaseResult {
                scenario: id.to_string(),
                summary: Summary {
                    outcome: "missing".into(),
                    claim_type: None,
                    caveats: BTreeSet::new(),
                    metrics: BTreeMap::new(),
                    detail: String::new(),
                },
                mismatches: vec!["scenario is in ground truth but not in the suite".into()],
                run: None,
            });
        }
    }
    Ok(results)
}

/// A fixed-width table of results, with mismatches under their row.
pub fn render(results: &[CaseResult]) -> String {
    let mut t = String::new();
    for r in results {
        let s = &r.summary;
        let caveats: Vec<&str> = s.caveats.iter().map(String::as_str).collect();
        t.push_str(&format!(
            "{:<3} {:<16} {:<20} {:<75} {}\n",
            r.scenario,
            s.outcome,
            s.claim_type.as_deref().unwrap_or("-"),
            if s.outcome == "finding" { s.detail.as_str() } else { "" },
            caveats.join(",")
        ));
        for m in &r.mismatches {
            t.push_str(&format!("    MISMATCH {m}\n"));
        }
    }
    t
}
