//! Scorecards: per tool and per template, how many leads it produced, how many a test with an oracle
//! confirmed, and how many it refuted. Noisy templates rank down; useful ones up (PLAN §5b).

use std::path::Path;

use rusqlite::{Connection, params};

pub struct Scorecard {
    conn: Connection,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Score {
    pub tool: String,
    pub template: String,
    pub leads: u32,
    pub confirmed: u32,
    pub refuted: u32,
}

impl Score {
    /// Laplace-smoothed precision: how likely its next lead is to be confirmed.
    pub fn precision(&self) -> f64 {
        (f64::from(self.confirmed) + 1.0) / (f64::from(self.confirmed + self.refuted) + 2.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Confirmed,
    Refuted,
}

impl Scorecard {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS lead (id TEXT PRIMARY KEY, tool TEXT NOT NULL, template TEXT NOT NULL, verdict TEXT);",
        )?;
        Ok(Self { conn })
    }

    /// Record leads (a lead seen again isn't counted twice).
    pub fn add(&self, leads: &[crate::parse::Lead]) -> rusqlite::Result<usize> {
        let mut n = 0;
        for l in leads {
            n += self.conn.execute(
                "INSERT OR IGNORE INTO lead (id, tool, template) VALUES (?1, ?2, ?3)",
                params![l.id, l.tool, l.template.as_deref().unwrap_or("-")],
            )?;
        }
        Ok(n)
    }

    /// A test with an oracle confirmed or refuted the lead `id`.
    pub fn verdict(&self, id: &str, v: Verdict) -> rusqlite::Result<bool> {
        let s = match v {
            Verdict::Confirmed => "confirmed",
            Verdict::Refuted => "refuted",
        };
        Ok(self.conn.execute("UPDATE lead SET verdict = ?2 WHERE id = ?1", params![id, s])? == 1)
    }

    /// Every tool and template, best first.
    pub fn ranked(&self) -> rusqlite::Result<Vec<Score>> {
        let mut st = self.conn.prepare(
            "SELECT tool, template, COUNT(*), SUM(verdict = 'confirmed'), SUM(verdict = 'refuted') FROM lead GROUP BY tool, template",
        )?;
        let mut v: Vec<Score> = st
            .query_map([], |r| {
                Ok(Score {
                    tool: r.get(0)?,
                    template: r.get(1)?,
                    leads: r.get(2)?,
                    confirmed: r.get::<_, Option<u32>>(3)?.unwrap_or(0),
                    refuted: r.get::<_, Option<u32>>(4)?.unwrap_or(0),
                })
            })?
            .collect::<Result<_, _>>()?;
        v.sort_by(|a, b| b.precision().total_cmp(&a.precision()).then(a.template.cmp(&b.template)));
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse;

    #[test]
    fn noisy_templates_rank_below_useful_ones() {
        let db = std::env::temp_dir().join(format!("vf-fabric-score-unit-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let sc = Scorecard::open(&db).unwrap();
        let mut lines = String::new();
        for i in 0..4 {
            lines.push_str(&format!("{{\"template-id\":\"noisy\",\"info\":{{\"name\":\"n\",\"severity\":\"info\"}},\"matched-at\":\"http://t/{i}\"}}\n"));
            lines.push_str(&format!("{{\"template-id\":\"useful\",\"info\":{{\"name\":\"u\",\"severity\":\"high\"}},\"matched-at\":\"http://t/{i}\"}}\n"));
        }
        let (leads, _) = parse("nuclei", "nuclei", lines.as_bytes());
        assert_eq!(sc.add(&leads).unwrap(), 8);
        for l in &leads {
            let v = if l.template.as_deref() == Some("useful") { Verdict::Confirmed } else { Verdict::Refuted };
            assert!(sc.verdict(&l.id, v).unwrap());
        }
        let r = sc.ranked().unwrap();
        assert_eq!(r.iter().map(|s| s.template.as_str()).collect::<Vec<_>>(), ["useful", "noisy"]);
        assert!(r[0].precision() > 0.8 && r[1].precision() < 0.2, "{r:?}");
        assert!(!sc.verdict("no-such-lead", Verdict::Confirmed).unwrap());
    }
}
