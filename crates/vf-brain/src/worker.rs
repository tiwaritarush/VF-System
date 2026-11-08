//! Models as workers (PLAN §4.4): a narrow, typed job list. Every model output is schema-checked
//! (malformed output is rejected, never repaired by guessing), turned into proposals the Brain ranks next
//! to its own, and attributed to the model for its scorecard. Every job has a deterministic no-model
//! fallback; the engine runs end to end with zero model calls.

use serde::{Deserialize, Serialize};
use vf_core::dsl::TestFile;
use vf_core::scope::ScopeFile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Job {
    ProposeHypotheses,
    ChooseAlphabet,
    DraftTest,
    Skeptic,
    Summarize,
}

impl Job {
    pub fn name(self) -> &'static str {
        match self {
            Job::ProposeHypotheses => "propose_hypotheses",
            Job::ChooseAlphabet => "choose_alphabet",
            Job::DraftTest => "draft_test",
            Job::Skeptic => "skeptic",
            Job::Summarize => "summarize",
        }
    }
    /// What runs when no model is configured (or a model's output is rejected).
    pub fn fallback(self) -> &'static str {
        match self {
            Job::ProposeHypotheses => {
                "lattice gaps, strictest-door mismatches, flow-graph edges, library templates matched to the Asset Graph"
            }
            Job::ChooseAlphabet => "capture-derived action clustering",
            Job::DraftTest => "parameterized Technique Library templates",
            Job::Skeptic => "the standard sub-test library per oracle class",
            Job::Summarize => "the templated caveat-first report",
        }
    }
}

/// What a worker gets: one job, the relevant slice only, and a token budget it must fit in.
#[derive(Debug, Clone, Serialize)]
pub struct TaskPacket {
    pub job: Job,
    pub context: serde_json::Value,
    /// Most tokens the packet may use (≈ 4 bytes per token); at most a quarter of the model's window.
    pub budget_tokens: usize,
}

impl TaskPacket {
    pub fn new(job: Job, context: serde_json::Value, window_tokens: usize) -> Result<Self, String> {
        let budget = window_tokens / 4;
        let size = serde_json::to_string(&context).map(|s| s.len() / 4).unwrap_or(usize::MAX);
        if size > budget {
            return Err(format!(
                "{} packet is ~{size} tokens, over its budget of {budget} (a quarter of the window): send a smaller slice",
                job.name()
            ));
        }
        Ok(Self { job, context, budget_tokens: budget })
    }
}

/// A model behind the typed interface. It returns text; vf decides whether that text is a valid proposal.
pub trait Worker {
    fn name(&self) -> String;
    fn run(&mut self, packet: &TaskPacket) -> Result<String, String>;
}

/// A `draft_test` result, checked: it must parse as `vf.test/1`, pass the DSL's static checks, and fit the
/// signed scope (its doors, principals and parameters). Anything else is rejected as it is.
pub fn accept_test(output: &str, scope: &ScopeFile) -> Result<TestFile, String> {
    let t = TestFile::load_toml(output).map_err(|e| format!("rejected: not a valid vf.test/1 ({e})"))?;
    t.validate_against(scope).map_err(|e| format!("rejected: doesn't fit the scope ({e})"))?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_have_budgets_and_model_output_is_checked_not_repaired() {
        assert!(TaskPacket::new(Job::DraftTest, serde_json::json!({"x": "y".repeat(100)}), 2000).is_ok());
        let e = TaskPacket::new(Job::DraftTest, serde_json::json!({"x": "y".repeat(10_000)}), 2000).unwrap_err();
        assert!(e.contains("budget"));
        let scope = ScopeFile::load(include_str!("../../../docs/specs/examples/scope.lab.toml")).unwrap();
        assert!(accept_test("not toml at all {{", &scope).unwrap_err().starts_with("rejected"));
        assert!(accept_test("format = \"vf.test/1\"\n[test]\nid = \"x\"", &scope).is_err());
        let good = include_str!("../../../docs/specs/examples/bola-invoice-read.vft.toml");
        assert!(accept_test(good, &scope).is_ok());
        assert!(Job::DraftTest.fallback().contains("Technique Library"));
    }
}
