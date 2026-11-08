//! `vf-brain`: what vf learns from (PLAN §4). Phase 1 has only the **episode log**.
//!
//! One episode per decision: the deterministic context, the options considered, the option chosen, the
//! probability it was chosen with, the outcome and the cost. Logging the probability is what makes
//! off-policy evaluation possible later (§4.5): estimating how a different policy would have done on past
//! runs without re-running them.
//!
//! Rules this crate keeps (§4.1, §6):
//! - outcomes come from the verifier only: each one points at the ledger entry of its gate decision;
//! - context features are computed by the engine from the scope and the test, never by a model;
//! - no model output is ever written here.

pub mod bandit;
pub mod promote;
pub mod scorecard;
pub mod technique;
pub mod worker;

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const FORMAT: &str = "vf.episode/1";
/// Probabilities are stored as parts per million, so the log has no floats.
pub const PPM: u32 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Episode {
    pub format: String,
    pub seq: u64,
    pub ts: String,
    pub scope_id: String,
    /// The decision this episode records, e.g. `run_test`.
    pub decision: String,
    /// Who chose: `operator`, `suite_order`, or later `brain:<version>`.
    pub policy: String,
    /// Deterministic features of the target and the test (no model embeddings).
    pub context: Map<String, Value>,
    pub options: Vec<String>,
    pub chosen: String,
    /// Probability the chosen option had under `policy`, in parts per million.
    pub propensity_ppm: u32,
    pub outcome: EpisodeOutcome,
    pub cost: Cost,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpisodeOutcome {
    /// `finding`, `refuted`, `design_question`, `void`, `lead`, `dropped`, `note`.
    pub kind: String,
    pub verified: bool,
    pub claim_type: Option<String>,
    pub cvss4_vector: Option<String>,
    pub caveats: Vec<String>,
    /// Hash of the ledger entry where the gates (or preflight) decided. The only source of truth.
    pub ledger_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    pub requests: u32,
    pub writes: u32,
    pub duration_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum EpisodeError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("line {line}: {reason}")]
    Invalid { line: u64, reason: String },
}

/// Append-only JSON Lines file of episodes.
pub struct EpisodeLog {
    file: File,
    next_seq: u64,
}

impl EpisodeLog {
    /// Open for appending, creating the file if needed. Existing lines are validated first.
    pub fn open(path: &Path) -> Result<Self, EpisodeError> {
        let next_seq = if path.exists() { read_all(path)?.len() as u64 } else { 0 };
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self { file, next_seq })
    }

    /// Fill in `format`, `seq` and `ts`, then append.
    pub fn append(&mut self, mut e: Episode) -> Result<Episode, EpisodeError> {
        e.format = FORMAT.into();
        e.seq = self.next_seq;
        e.ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        if e.propensity_ppm > PPM {
            return Err(EpisodeError::Invalid { line: e.seq, reason: "propensity over 1".into() });
        }
        let mut line = serde_json::to_string(&e).expect("episode serializes");
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        self.next_seq += 1;
        Ok(e)
    }
}

/// Read and validate every episode: format, contiguous `seq`, propensity in range, no floats.
pub fn read_all(path: &Path) -> Result<Vec<Episode>, EpisodeError> {
    let mut out = Vec::new();
    for (n, line) in BufReader::new(File::open(path)?).lines().enumerate() {
        let n = n as u64;
        let line = line?;
        let bad = |reason: String| EpisodeError::Invalid { line: n, reason };
        let raw: Value = serde_json::from_str(&line).map_err(|e| bad(e.to_string()))?;
        if has_float(&raw) {
            return Err(bad("floating-point numbers aren't allowed".into()));
        }
        let e: Episode = serde_json::from_value(raw).map_err(|e| bad(e.to_string()))?;
        if e.format != FORMAT || e.seq != n || e.propensity_ppm > PPM {
            return Err(bad("wrong format, seq out of order, or propensity over 1".into()));
        }
        out.push(e);
    }
    Ok(out)
}

fn has_float(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64(),
        Value::Array(a) => a.iter().any(has_float),
        Value::Object(o) => o.values().any(has_float),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Episode {
        Episode {
            format: String::new(),
            seq: 0,
            ts: String::new(),
            scope_id: "s".into(),
            decision: "run_test".into(),
            policy: "operator".into(),
            context: [("doors".to_string(), Value::from(3))].into_iter().collect(),
            options: vec!["t1".into()],
            chosen: "t1".into(),
            propensity_ppm: PPM,
            outcome: EpisodeOutcome {
                kind: "finding".into(),
                verified: true,
                claim_type: Some("access_violation".into()),
                cvss4_vector: None,
                caveats: vec![],
                ledger_ref: Some("ab".repeat(32)),
            },
            cost: Cost { requests: 12, writes: 2, duration_ms: 40 },
        }
    }

    #[test]
    fn append_reopen_and_read_back() {
        let p = std::env::temp_dir().join(format!("vf-episodes-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&p);
        EpisodeLog::open(&p).unwrap().append(sample()).unwrap();
        let mut log = EpisodeLog::open(&p).unwrap();
        assert_eq!(log.append(sample()).unwrap().seq, 1, "seq continues after reopening");
        let all = read_all(&p).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].outcome, sample().outcome);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn floats_and_bad_propensities_are_rejected() {
        let p = std::env::temp_dir().join(format!("vf-episodes-bad-{}.jsonl", std::process::id()));
        let mut e = sample();
        e.format = FORMAT.into();
        let mut v = serde_json::to_value(&e).unwrap();
        v["context"]["rate"] = Value::from(0.5);
        std::fs::write(&p, format!("{v}\n")).unwrap();
        assert!(read_all(&p).is_err());
        let _ = std::fs::remove_file(&p);
        e.propensity_ppm = PPM + 1;
        assert!(EpisodeLog::open(&p).unwrap().append(e).is_err());
        let _ = std::fs::remove_file(&p);
    }
}
