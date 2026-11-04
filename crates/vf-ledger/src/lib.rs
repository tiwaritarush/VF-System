//! Append-only, hash-chained ledger (`vf.ledger/1`). Spec: `docs/specs/pcf.md` §1.
//!
//! Each line is one entry: `{seq, ts, kind, body, prev, hash}` where
//! `hash = sha256(canonical_json({seq, ts, kind, body, prev}))` and `prev` is the previous entry's hash.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    CampaignStart,
    Request,
    Response,
    Oracle,
    Subtest,
    Gate,
    Approval,
    Cleanup,
    Note,
    CampaignEnd,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub seq: u64,
    pub ts: String,
    pub kind: Kind,
    pub body: Value,
    pub prev: String,
    pub hash: String,
}

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("entry {seq}: {reason}")]
    Broken { seq: u64, reason: String },
    #[error("floating-point numbers aren't allowed in the ledger (at {0})")]
    Float(String),
}

/// Canonical JSON: keys sorted by code point, no whitespace, no floats.
pub fn canonical(v: &Value) -> Result<String, LedgerError> {
    let mut out = String::new();
    write_canonical(v, "$", &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, path: &str, out: &mut String) -> Result<(), LedgerError> {
    match v {
        Value::Number(n) if n.is_f64() => return Err(LedgerError::Float(path.to_string())),
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(&m[k], &format!("{path}.{k}"), out)?;
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, &format!("{path}[{i}]"), out)?;
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
    Ok(())
}

/// The hash of an entry's content.
pub fn entry_hash(seq: u64, ts: &str, kind: Kind, body: &Value, prev: &str) -> Result<String, LedgerError> {
    let content = json!({"seq": seq, "ts": ts, "kind": kind, "body": body, "prev": prev});
    Ok(hex::encode(Sha256::digest(canonical(&content)?.as_bytes())))
}

/// Summary of a verified ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub entries: u64,
    /// Hash of the last entry, or the genesis value for an empty ledger.
    pub root: String,
}

/// Verify a whole ledger: every hash, every `prev` link, and `seq` without gaps.
pub fn verify(reader: impl BufRead) -> Result<Verified, LedgerError> {
    let mut prev = GENESIS.to_string();
    let mut n = 0u64;
    for line in reader.lines() {
        let line = line?;
        let e: Entry = serde_json::from_str(&line)
            .map_err(|err| LedgerError::Broken { seq: n, reason: format!("unparsable: {err}") })?;
        let broken = |reason: &str| LedgerError::Broken { seq: n, reason: reason.to_string() };
        if e.seq != n {
            return Err(broken(&format!("expected seq {n}, found {}", e.seq)));
        }
        if e.prev != prev {
            return Err(broken("prev doesn't match the previous entry's hash"));
        }
        if entry_hash(e.seq, &e.ts, e.kind, &e.body, &e.prev)? != e.hash {
            return Err(broken("hash doesn't match the content"));
        }
        prev = e.hash;
        n += 1;
    }
    Ok(Verified { entries: n, root: prev })
}

pub fn verify_file(path: &Path) -> Result<Verified, LedgerError> {
    verify(BufReader::new(File::open(path)?))
}

/// An open ledger file to append to.
pub struct Ledger {
    file: File,
    path: std::path::PathBuf,
    next_seq: u64,
    last_hash: String,
}

impl Ledger {
    /// Create a new, empty ledger. Fails if the file exists.
    pub fn create(path: &Path) -> Result<Self, LedgerError> {
        let file = OpenOptions::new().create_new(true).append(true).open(path)?;
        Ok(Self { file, path: path.to_path_buf(), next_seq: 0, last_hash: GENESIS.to_string() })
    }

    /// Open an existing ledger for appending. Verifies it first, so a tampered ledger can't be extended.
    pub fn open(path: &Path) -> Result<Self, LedgerError> {
        let v = verify_file(path)?;
        let file = OpenOptions::new().append(true).open(path)?;
        Ok(Self { file, path: path.to_path_buf(), next_seq: v.entries, last_hash: v.root })
    }

    pub fn append(&mut self, kind: Kind, body: Value) -> Result<Entry, LedgerError> {
        self.append_at(&Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true), kind, body)
    }

    /// Append with an explicit timestamp (tests and imports).
    pub fn append_at(&mut self, ts: &str, kind: Kind, body: Value) -> Result<Entry, LedgerError> {
        if !matches!(body, Value::Object(_)) {
            return Err(LedgerError::Broken { seq: self.next_seq, reason: "body must be a JSON object".into() });
        }
        let hash = entry_hash(self.next_seq, ts, kind, &body, &self.last_hash)?;
        let e = Entry { seq: self.next_seq, ts: ts.to_string(), kind, body, prev: self.last_hash.clone(), hash };
        let mut line = serde_json::to_string(&e).expect("entry serializes");
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        self.next_seq += 1;
        self.last_hash = e.hash.clone();
        Ok(e)
    }

    pub fn root(&self) -> &str {
        &self.last_hash
    }

    /// The `seq` the next entry will get.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Read entries `first..=last` from a ledger file (e.g. one finding's run, for its PCF).
pub fn read_range(path: &Path, first: u64, last: u64) -> Result<Vec<Entry>, LedgerError> {
    let mut out = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        let e: Entry = serde_json::from_str(&line?)
            .map_err(|err| LedgerError::Broken { seq: out.len() as u64, reason: format!("unparsable: {err}") })?;
        if e.seq > last {
            break;
        }
        if e.seq >= first {
            out.push(e);
        }
    }
    if out.first().map(|e| e.seq) != Some(first) || out.last().map(|e| e.seq) != Some(last) {
        return Err(LedgerError::Broken { seq: first, reason: format!("range {first}..={last} not in the ledger") });
    }
    Ok(out)
}

/// Verify a contiguous segment on its own: every hash, every `prev` link inside it, contiguous `seq`.
/// The first entry's `prev` is taken as given (it points at the entry before the segment).
pub fn verify_segment(entries: &[Entry]) -> Result<Verified, LedgerError> {
    let Some(first) = entries.first() else { return Ok(Verified { entries: 0, root: GENESIS.into() }) };
    let mut prev = first.prev.clone();
    for (i, e) in entries.iter().enumerate() {
        let broken = |reason: &str| LedgerError::Broken { seq: e.seq, reason: reason.to_string() };
        if e.seq != first.seq + i as u64 {
            return Err(broken("seq not contiguous"));
        }
        if e.prev != prev {
            return Err(broken("prev doesn't match the previous entry's hash"));
        }
        if entry_hash(e.seq, &e.ts, e.kind, &e.body, &e.prev)? != e.hash {
            return Err(broken("hash doesn't match the content"));
        }
        prev = e.hash.clone();
    }
    Ok(Verified { entries: entries.len() as u64, root: prev })
}

/// Convenience for tests and tools: build an object body.
pub fn body(pairs: &[(&str, Value)]) -> Value {
    Value::Object(pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect::<Map<_, _>>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("vf-ledger-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        dir
    }

    fn sample(path: &Path) -> Vec<Entry> {
        let mut l = Ledger::create(path).unwrap();
        (0..5)
            .map(|i| {
                l.append_at(
                    "2026-11-04T17:00:00.000Z",
                    Kind::Note,
                    body(&[("i", json!(i)), ("z", json!("a")), ("a", json!(null))]),
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn canonical_json_sorts_keys_and_rejects_floats() {
        assert_eq!(
            canonical(&json!({"b": 1, "a": {"d": [1, "x"], "c": null}})).unwrap(),
            r#"{"a":{"c":null,"d":[1,"x"]},"b":1}"#
        );
        assert!(matches!(canonical(&json!({"rate": 0.5})), Err(LedgerError::Float(p)) if p == "$.rate"));
    }

    #[test]
    fn a_written_ledger_verifies_and_reopens() {
        let p = tmp("ok");
        let entries = sample(&p);
        let v = verify_file(&p).unwrap();
        assert_eq!(v, Verified { entries: 5, root: entries[4].hash.clone() });
        let mut l = Ledger::open(&p).unwrap();
        l.append(Kind::CampaignEnd, json!({})).unwrap();
        assert_eq!(verify_file(&p).unwrap().entries, 6);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn any_change_breaks_the_chain_at_that_entry() {
        let p = tmp("tamper");
        sample(&p);
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();

        let edited = text.replacen("\"i\":2", "\"i\":7", 1);
        assert!(matches!(verify(Cursor::new(edited)), Err(LedgerError::Broken { seq: 2, .. })));

        let dropped = [lines[0], lines[1], lines[3], lines[4]].join("\n");
        assert!(matches!(verify(Cursor::new(dropped)), Err(LedgerError::Broken { seq: 2, .. })));

        let swapped = [lines[1], lines[0]].join("\n");
        assert!(matches!(verify(Cursor::new(swapped)), Err(LedgerError::Broken { seq: 0, .. })));
    }

    #[test]
    fn a_tampered_ledger_cannot_be_extended() {
        let p = tmp("extend");
        sample(&p);
        let text = std::fs::read_to_string(&p).unwrap().replacen("\"i\":1", "\"i\":9", 1);
        std::fs::write(&p, text).unwrap();
        assert!(Ledger::open(&p).is_err());
        std::fs::remove_file(&p).unwrap();
    }
}
