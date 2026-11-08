//! The model scorecard (PLAN §4.2, §4.7): per source (a model and version, the engine, the Technique
//! Library) and per job, how many proposals it made, how many passed the gates, and what they cost. Budget
//! is shared out by a Thompson draw on the pass rate per unit cost, with a small floor so a source can
//! recover. A model that floods proposals that fail the gates earns no reward and loses its budget.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bandit::Rng;

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub proposed: u32,
    /// Rejected before running: malformed, out of scope, or failing static checks.
    pub rejected: u32,
    /// Passed every gate (a verified finding, or a proven-secure cell for a test that was meant to probe one).
    pub verified: u32,
    /// Requests spent on its proposals.
    pub requests: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Scorecard {
    /// `source/job` → record.
    pub records: BTreeMap<String, Record>,
}

fn key(source: &str, job: &str) -> String {
    format!("{source}/{job}")
}

impl Scorecard {
    pub fn propose(&mut self, source: &str, job: &str) {
        self.records.entry(key(source, job)).or_default().proposed += 1;
    }
    pub fn reject(&mut self, source: &str, job: &str) {
        self.records.entry(key(source, job)).or_default().rejected += 1;
    }
    pub fn outcome(&mut self, source: &str, job: &str, verified: bool, requests: u64) {
        let r = self.records.entry(key(source, job)).or_default();
        r.verified += u32::from(verified);
        r.requests += requests;
    }

    pub fn get(&self, source: &str, job: &str) -> Record {
        self.records.get(&key(source, job)).copied().unwrap_or_default()
    }

    /// Each source's share of the next budget for `job`, summing to 1. A Thompson draw on verified per
    /// proposal (rejected proposals count as failures), averaged over draws; a 2% floor each.
    pub fn shares(&self, job: &str, sources: &[String], seed: u64) -> BTreeMap<String, f64> {
        let mut rng = Rng::new(seed);
        let mut wins: BTreeMap<String, f64> = sources.iter().map(|s| (s.clone(), 0.0)).collect();
        let draws = 500;
        for _ in 0..draws {
            let mut best = (String::new(), f64::MIN);
            for s in sources {
                let r = self.get(s, job);
                let fails = f64::from(r.proposed.saturating_sub(r.verified));
                let v = rng.beta(f64::from(r.verified) + 1.0, fails + 1.0);
                if v > best.1 {
                    best = (s.clone(), v);
                }
            }
            *wins.get_mut(&best.0).expect("a source") += 1.0;
        }
        let floor = 0.02;
        let n = sources.len() as f64;
        wins.into_iter().map(|(s, w)| (s, floor + (1.0 - floor * n) * w / f64::from(draws))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_whose_proposals_fail_the_gates_loses_its_budget() {
        let mut sc = Scorecard::default();
        let srcs: Vec<String> = ["library", "model:bad", "model:good"].map(String::from).into();
        for i in 0..30 {
            sc.propose("model:bad", "draft_test");
            sc.outcome("model:bad", "draft_test", false, 12);
            sc.propose("model:good", "draft_test");
            sc.outcome("model:good", "draft_test", i % 3 == 0, 8);
            sc.propose("library", "draft_test");
            sc.outcome("library", "draft_test", i % 2 == 0, 6);
        }
        let s = sc.shares("draft_test", &srcs, 9);
        assert!(s["model:bad"] < 0.05, "{s:?}");
        assert!(s["library"] > s["model:good"]);
        assert!((s.values().sum::<f64>() - 1.0).abs() < 1e-9);
    }
}
