//! The Lead Investigation loop (PLAN §0c): every lead gets a budget and a fixed procedure instead of just a
//! name. Reproduce, minimize, vary (principals, objects, doors, methods), explain, **siblings**, chain, then
//! the gates. "One IDOR usually means ten": the sibling step searches the Asset Graph for every endpoint
//! with the same pattern and proposes a play for each.

use serde::{Deserialize, Serialize};
use vf_recon::AssetGraph;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Reproduce,
    Minimize,
    Vary,
    Explain,
    Siblings,
    Chain,
    Gates,
}

pub const PROCEDURE: &[Step] =
    &[Step::Reproduce, Step::Minimize, Step::Vary, Step::Explain, Step::Siblings, Step::Chain, Step::Gates];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Investigation {
    pub lead: String,
    /// The asset the lead is on.
    pub asset: String,
    pub budget: u32,
    /// Steps done, in order, with what each found.
    pub done: Vec<(Step, String)>,
}

impl Investigation {
    pub fn new(lead: &str, asset: &str, budget: u32) -> Self {
        Self { lead: lead.into(), asset: asset.into(), budget, done: vec![] }
    }
    /// The next step of the procedure (none once the gates ran).
    pub fn next(&self) -> Option<Step> {
        PROCEDURE.get(self.done.len()).copied()
    }
    pub fn record(&mut self, s: Step, note: &str) {
        if self.next() == Some(s) {
            self.done.push((s, note.into()));
        }
    }
}

/// The pattern of a template: its literal segments with the resource segment(s) and values generalized.
/// `/api/v1/invoices/{id}` → `/api/v1/*/{}`.
fn pattern(t: &str) -> Vec<String> {
    let segs: Vec<&str> = t.split('/').collect();
    let last_lit = segs.iter().rposition(|s| !s.is_empty() && !s.starts_with('{'));
    segs.iter()
        .enumerate()
        .map(|(i, s)| {
            if s.starts_with('{') {
                "{}".to_string()
            } else if Some(i) == last_lit || segs.get(i + 1).is_some_and(|n| n.starts_with('{')) {
                "*".to_string()
            } else {
                s.to_string()
            }
        })
        .collect()
}

/// Endpoints with the same pattern and method on the same origin as `key` (not `key` itself).
pub fn siblings(g: &AssetGraph, key: &str) -> Vec<String> {
    let Some(a) = g.assets.get(key) else { return vec![] };
    let p = pattern(&a.template);
    let mut out: Vec<String> = g
        .assets
        .values()
        .filter(|b| {
            b.key() != a.key()
                && b.origin == a.origin
                && b.method == a.method
                && b.kind == a.kind
                && pattern(&b.template) == p
        })
        .map(|b| b.key())
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_generalize_the_resource() {
        assert_eq!(pattern("/api/v1/invoices/{id}"), ["", "api", "v1", "*", "{}"]);
        assert_eq!(pattern("/api/v1/projects/{id}/notes"), ["", "api", "v1", "*", "{}", "*"]);
        let mut i = Investigation::new("lead-1", "GET h/api/v1/invoices/{id}", 50);
        assert_eq!(i.next(), Some(Step::Reproduce));
        i.record(Step::Siblings, "out of order: ignored");
        assert!(i.done.is_empty());
        for s in PROCEDURE {
            i.record(*s, "ok");
        }
        assert_eq!(i.next(), None);
    }
}
