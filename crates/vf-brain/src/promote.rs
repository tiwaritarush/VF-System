//! Champion/challenger (PLAN §4.1 rule 2, §4.5): a new version of anything learned is promoted only if it
//! keeps **zero findings on fixed twins** (a hard constraint, never traded off), does at least as well on
//! held-out apps, and its off-policy estimate on the logged episodes has a **lower confidence bound above
//! the champion's estimate** (high-confidence policy improvement). Versions are kept; any can be restored.

use serde::{Deserialize, Serialize};

/// A logged decision: the context, the options, what was chosen with what probability, and the verifier's
/// reward (0 or 1; weighted by evidence-based severity if the caller wants).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Logged {
    pub context: String,
    pub options: Vec<String>,
    pub chosen: String,
    pub propensity: f64,
    pub reward: f64,
}

/// Inverse-propensity estimate of a policy's value on the log, with weights clipped at `clip`, and a 95%
/// lower bound (normal approximation over the per-episode estimates).
pub fn ips(policy: impl Fn(&Logged) -> f64, log: &[Logged], clip: f64) -> (f64, f64) {
    if log.is_empty() {
        return (0.0, 0.0);
    }
    let xs: Vec<f64> = log.iter().map(|e| (policy(e) / e.propensity.max(1e-6)).min(clip) * e.reward).collect();
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
    (mean, mean - 1.96 * (var / n).sqrt())
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Evaluation {
    /// Findings on fixed twins: must be 0.
    pub twin_findings: u32,
    /// Verified findings per held-out app (or another per-app score).
    pub held_out: Vec<f64>,
    /// Off-policy value on the logged episodes, and its lower bound.
    pub ope: (f64, f64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Decision {
    Promote,
    Reject(String),
}

pub fn decide(champion: &Evaluation, challenger: &Evaluation) -> Decision {
    let mean = |v: &[f64]| if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 };
    if challenger.twin_findings > 0 {
        return Decision::Reject(format!("{} finding(s) on fixed twins", challenger.twin_findings));
    }
    if mean(&challenger.held_out) < mean(&champion.held_out) {
        return Decision::Reject(format!(
            "worse on held-out apps ({:.2} < {:.2})",
            mean(&challenger.held_out),
            mean(&champion.held_out)
        ));
    }
    if challenger.ope.1 <= champion.ope.0 {
        return Decision::Reject(format!(
            "not confidently better: lower bound {:.3} ≤ champion {:.3}",
            challenger.ope.1, champion.ope.0
        ));
    }
    Decision::Promote
}

/// Versions of the Brain's learned state (JSON), with the champion marked. Promotion appends; rollback
/// restores an earlier champion.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Versions {
    pub history: Vec<(u32, String, String)>,
    pub champion: usize,
}

impl Versions {
    pub fn new(initial: String) -> Self {
        Self { history: vec![(1, initial, "initial".into())], champion: 0 }
    }
    pub fn champion(&self) -> &str {
        &self.history[self.champion].1
    }
    /// Record a challenger and, if the decision says so, make it champion.
    pub fn consider(&mut self, state: String, d: &Decision) -> bool {
        let n = self.history.len() as u32 + 1;
        let note = match d {
            Decision::Promote => "promoted".to_string(),
            Decision::Reject(why) => format!("rejected: {why}"),
        };
        self.history.push((n, state, note));
        if *d == Decision::Promote {
            self.champion = self.history.len() - 1;
            true
        } else {
            false
        }
    }
    pub fn rollback(&mut self, to: u32) -> bool {
        match self.history.iter().position(|(n, _, note)| *n == to && (note == "initial" || note == "promoted")) {
            Some(i) => {
                self.champion = i;
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log() -> Vec<Logged> {
        // A logging policy that chose uniformly among three arms; arm "a" verifies 60%, the others 10%.
        (0..300)
            .map(|i| {
                let chosen = ["a", "b", "c"][i % 3];
                let reward = match chosen {
                    "a" => f64::from(u8::from(i % 5 < 3)),
                    _ => f64::from(u8::from(i % 10 == 0)),
                };
                Logged {
                    context: "x".into(),
                    options: vec!["a".into(), "b".into(), "c".into()],
                    chosen: chosen.into(),
                    propensity: 1.0 / 3.0,
                    reward,
                }
            })
            .collect()
    }

    #[test]
    fn a_challenger_must_be_confidently_better_and_never_fire_on_twins() {
        let l = log();
        let uniform = ips(|_| 1.0 / 3.0, &l, 10.0);
        let prefer_a = ips(|e| if e.chosen == "a" { 0.9 } else { 0.05 }, &l, 10.0);
        let prefer_b = ips(|e| if e.chosen == "b" { 0.9 } else { 0.05 }, &l, 10.0);
        assert!(prefer_a.0 > uniform.0 && prefer_b.0 < uniform.0);
        let champ = Evaluation { twin_findings: 0, held_out: vec![2.0, 3.0], ope: uniform };
        let good = Evaluation { twin_findings: 0, held_out: vec![2.0, 3.0], ope: prefer_a };
        assert_eq!(decide(&champ, &good), Decision::Promote);
        assert!(matches!(decide(&champ, &Evaluation { ope: prefer_b, ..good.clone() }), Decision::Reject(_)));
        assert!(
            matches!(decide(&champ, &Evaluation { twin_findings: 1, ..good.clone() }), Decision::Reject(r) if r.contains("twins"))
        );
        assert!(matches!(
            decide(&champ, &Evaluation { held_out: vec![1.0, 1.0], ..good.clone() }),
            Decision::Reject(_)
        ));
        let mut v = Versions::new("{}".into());
        assert!(v.consider("{\"v\":2}".into(), &decide(&champ, &good)));
        assert!(!v.consider("{\"v\":3}".into(), &Decision::Reject("x".into())));
        assert_eq!(v.champion(), "{\"v\":2}");
        assert!(v.rollback(1) && v.champion() == "{}");
        assert!(!v.rollback(3), "a rejected version can't become champion");
    }
}
