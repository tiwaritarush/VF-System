//! Canaries and the Phase 1 HTTP-channel oracles. Spec: `docs/specs/test-dsl.md` §7–8.
//!
//! An oracle answers one question: was the protected data or action observed in this response?
//! There is no status-code oracle; status codes are preconditions (`require`), never proof.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use vf_core::dsl::Expect;
use vf_core::jsonpath;

pub const CANARY_PREFIX: &str = "vfc";
pub const CANARY_LEN: usize = 3 + 16;
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_lower(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Derive the canary for `(owner, field, run_id, label)`:
/// `vfc` + base32(first 10 bytes of HMAC-SHA256(campaign_key, owner␟field␟run_id␟label)).
pub fn canary(campaign_key: &[u8], owner: &str, field: &str, run_id: &str, label: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(campaign_key).expect("HMAC accepts any key length");
    for (i, part) in [owner, field, run_id, label].iter().enumerate() {
        if i > 0 {
            mac.update(&[0x1f]);
        }
        mac.update(part.as_bytes());
    }
    let tag = mac.finalize().into_bytes();
    format!("{CANARY_PREFIX}{}", base32_lower(&tag[..10]))
}

pub fn is_canary(s: &str) -> bool {
    s.len() == CANARY_LEN
        && s.starts_with(CANARY_PREFIX)
        && s[3..].bytes().all(|b| BASE32.contains(&b.to_ascii_lowercase()))
}

/// Offsets of every case-insensitive occurrence of `canary` in `haystack`.
pub fn find(haystack: &str, canary: &str) -> Vec<usize> {
    let hay = haystack.to_ascii_lowercase();
    let needle = canary.to_ascii_lowercase();
    hay.match_indices(&needle).map(|(i, _)| i).collect()
}

/// Offsets where `value` occurs as a whole token: not preceded or followed by an ASCII letter or digit.
/// `1007` matches in `{"id":1007}` but not in `10070`.
pub fn find_token(haystack: &str, value: &str) -> Vec<usize> {
    if value.is_empty() {
        return Vec::new();
    }
    let bytes = haystack.as_bytes();
    let alnum = |i: Option<&u8>| i.is_some_and(|b| b.is_ascii_alphanumeric());
    haystack
        .match_indices(value)
        .map(|(i, _)| i)
        .filter(|&i| !alnum(i.checked_sub(1).and_then(|j| bytes.get(j))) && !alnum(bytes.get(i + value.len())))
        .collect()
}

/// Every canary-shaped token in `haystack`, with offsets. Used to look canaries up in the registry.
pub fn scan(haystack: &str) -> Vec<(usize, String)> {
    let lower = haystack.to_ascii_lowercase();
    lower
        .match_indices(CANARY_PREFIX)
        .filter_map(|(i, _)| lower.get(i..i + CANARY_LEN).filter(|t| is_canary(t)).map(|t| (i, t.to_string())))
        .collect()
}

/// A response as the oracles see it.
#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Values a step can refer to: canaries by label, and captured or parameter values by name.
#[derive(Debug, Clone, Default)]
pub struct Bindings {
    pub canaries: BTreeMap<String, String>,
    pub values: BTreeMap<String, String>,
}

impl Bindings {
    /// Resolve `{name}` placeholders. Unknown names are an error.
    pub fn resolve(&self, s: &str) -> Result<String, OracleError> {
        let names = vf_core::dsl::placeholders(s).map_err(OracleError::Placeholder)?;
        let mut out = s.replace("{{", "\u{0}").replace("}}", "\u{1}");
        for n in names {
            let v = match n.strip_prefix("canary:") {
                Some(label) => self.canaries.get(label),
                None => self.values.get(&n),
            }
            .ok_or_else(|| OracleError::Unbound(n.clone()))?;
            out = out.replacen(&format!("{{{n}}}"), v, 1);
        }
        Ok(out.replace('\u{0}', "{").replace('\u{1}', "}"))
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OracleError {
    #[error("canary \"{0}\" is not bound")]
    UnboundCanary(String),
    #[error("\"{0}\" is not bound")]
    Unbound(String),
    #[error("{0}")]
    Placeholder(String),
    #[error("{0} is not available until a later phase")]
    NotYetAvailable(&'static str),
    #[error("invalid json path \"{0}\"")]
    JsonPath(String),
}

/// The result of one oracle evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub fired: bool,
    /// Offsets of hits in the body (for canary and value oracles). Stored in the ledger, redacted.
    pub body_offsets: Vec<usize>,
}

/// Evaluate an `expect` against a response.
pub fn evaluate(expect: &Expect, resp: &Response, b: &Bindings) -> Result<Observation, OracleError> {
    match expect {
        Expect::CanaryPresent { canary } => {
            let c = b.canaries.get(canary).ok_or_else(|| OracleError::UnboundCanary(canary.clone()))?;
            let body_offsets = find(&resp.body, c);
            let in_headers = resp.headers.iter().any(|(_, v)| !find(v, c).is_empty());
            Ok(Observation { fired: in_headers || !body_offsets.is_empty(), body_offsets })
        }
        Expect::CanaryAbsent { canary } => {
            let c = b.canaries.get(canary).ok_or_else(|| OracleError::UnboundCanary(canary.clone()))?;
            let definitive = (200..300).contains(&resp.status) || resp.status == 404 || resp.status == 410;
            let present = !find(&resp.body, c).is_empty() || resp.headers.iter().any(|(_, v)| !find(v, c).is_empty());
            Ok(Observation { fired: definitive && !present, body_offsets: Vec::new() })
        }
        Expect::ValuePresent { value } => {
            let v = b.resolve(value)?;
            let body_offsets = find_token(&resp.body, &v);
            Ok(Observation { fired: !body_offsets.is_empty(), body_offsets })
        }
        Expect::RecordPresent { fields } => {
            let mut want = serde_json::Map::new();
            for (k, v) in fields {
                let v = match v {
                    Value::String(s) => Value::String(b.resolve(s)?),
                    other => other.clone(),
                };
                want.insert(k.clone(), v);
            }
            let fired = serde_json::from_str::<Value>(&resp.body).ok().is_some_and(|doc| has_record(&doc, &want));
            Ok(Observation { fired, body_offsets: Vec::new() })
        }
        Expect::ExactValue { json_path, equals } => {
            let path = jsonpath::parse(json_path).ok_or_else(|| OracleError::JsonPath(json_path.clone()))?;
            let fired = serde_json::from_str::<Value>(&resp.body)
                .ok()
                .and_then(|doc| jsonpath::get(&doc, &path).cloned())
                .is_some_and(|got| &got == equals);
            Ok(Observation { fired, body_offsets: Vec::new() })
        }
        Expect::OobCallback { .. } => Err(OracleError::NotYetAvailable("oob_callback (Phase 2)")),
        Expect::BrowserBeacon { .. } => Err(OracleError::NotYetAvailable("browser_beacon (Phase 3)")),
    }
}

/// A wanted value matches a field exactly, or, for a wanted string (placeholders and captures are always
/// strings), a JSON number whose text is exactly that string: `"25"` matches `25`, never `25.0` or `250`.
fn same(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::String(s), Value::Number(n)) => n.to_string() == *s,
        _ => want == got,
    }
}

/// Any object at any depth whose fields include every `(key, value)` in `want`.
fn has_record(v: &Value, want: &serde_json::Map<String, Value>) -> bool {
    match v {
        Value::Object(o) => {
            want.iter().all(|(k, w)| o.get(k).is_some_and(|g| same(w, g))) || o.values().any(|x| has_record(x, want))
        }
        Value::Array(a) => a.iter().any(|x| has_record(x, want)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &[u8] = b"campaign-key-for-tests";

    fn bindings() -> Bindings {
        let mut b = Bindings::default();
        b.canaries.insert("note".into(), canary(KEY, "A_member", "invoice.note", "run-1", "note"));
        b.values.insert("invoice_id".into(), "1007".into());
        b
    }

    fn resp(status: u16, body: &str) -> Response {
        Response { status, headers: vec![], body: body.into() }
    }

    #[test]
    fn canaries_are_deterministic_unique_and_well_formed() {
        let a = canary(KEY, "A_member", "invoice.note", "run-1", "note");
        assert_eq!(a, canary(KEY, "A_member", "invoice.note", "run-1", "note"), "replay regenerates");
        assert!(is_canary(&a), "{a}");
        assert_ne!(a, canary(KEY, "B_member", "invoice.note", "run-1", "note"), "bound to owner");
        assert_ne!(a, canary(KEY, "A_member", "invoice.note", "run-2", "note"), "bound to run");
        assert_ne!(a, canary(b"other key", "A_member", "invoice.note", "run-1", "note"), "keyed");
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi", "RFC 4648 vector, lowercase, no padding");
    }

    #[test]
    fn canary_survives_case_folding_and_escaping() {
        let b = bindings();
        let c = &b.canaries["note"];
        let e = Expect::CanaryPresent { canary: "note".into() };
        for body in [
            format!("{{\"note\":\"{c}\"}}"),
            c.to_uppercase(),
            format!("&lt;b&gt;{c}&lt;/b&gt;"),
            format!("note%3D{c}"),
        ] {
            assert!(evaluate(&e, &resp(200, &body), &b).unwrap().fired, "{body}");
        }
        assert_eq!(scan(&format!("x {c} y"))[0].1, *c);
    }

    #[test]
    fn a_200_with_an_error_body_is_not_a_hit() {
        let b = bindings();
        let e = Expect::CanaryPresent { canary: "note".into() };
        assert!(!evaluate(&e, &resp(200, r#"{"error":"forbidden"}"#), &b).unwrap().fired);
    }

    #[test]
    fn value_and_exact_value_oracles() {
        let b = bindings();
        let v = Expect::ValuePresent { value: "{invoice_id}".into() };
        assert!(evaluate(&v, &resp(200, r#"[{"id":1007}]"#), &b).unwrap().fired);
        assert!(!evaluate(&v, &resp(200, r#"[{"id":1008}]"#), &b).unwrap().fired);
        assert!(!evaluate(&v, &resp(200, r#"[{"id":10070},{"id":21007}]"#), &b).unwrap().fired, "whole tokens only");
        assert!(evaluate(&v, &resp(200, r#"/invoices/1007/pdf"#), &b).unwrap().fired);
        let x = Expect::ExactValue { json_path: "$.role".into(), equals: json!("admin") };
        assert!(evaluate(&x, &resp(200, r#"{"role":"admin"}"#), &b).unwrap().fired);
        assert!(!evaluate(&x, &resp(200, r#"{"role":"member"}"#), &b).unwrap().fired);
        assert!(!evaluate(&x, &resp(200, "not json"), &b).unwrap().fired);
    }

    #[test]
    fn record_present_matches_whole_records_at_any_depth() {
        let b = bindings();
        let mut fields = BTreeMap::new();
        fields.insert("username".to_string(), json!("{invoice_id}"));
        fields.insert("admin".to_string(), json!(true));
        let e = Expect::RecordPresent { fields };
        let hit = r#"{"users":[{"username":"x","admin":true},{"username":"1007","admin":true}]}"#;
        let split = r#"{"users":[{"username":"1007","admin":false},{"username":"x","admin":true}]}"#;
        assert!(evaluate(&e, &resp(200, hit), &b).unwrap().fired);
        assert!(!evaluate(&e, &resp(200, split), &b).unwrap().fired, "fields must be in the same record");
    }

    #[test]
    fn record_present_matches_a_numeric_id_by_its_exact_text() {
        let b = bindings(); // invoice_id = "1007"
        let mut fields = BTreeMap::new();
        fields.insert("id".to_string(), json!("{invoice_id}"));
        let e = Expect::RecordPresent { fields };
        assert!(evaluate(&e, &resp(200, r#"{"data":{"id":1007}}"#), &b).unwrap().fired);
        assert!(evaluate(&e, &resp(200, r#"{"data":{"id":"1007"}}"#), &b).unwrap().fired);
        for miss in [r#"{"data":{"id":10070}}"#, r#"{"data":{"id":1007.5}}"#, r#"{"data":{"id":[1007]}}"#] {
            assert!(!evaluate(&e, &resp(200, miss), &b).unwrap().fired, "{miss}");
        }
        // Only a wanted string bends to a number, never the other way round.
        let mut fields = BTreeMap::new();
        fields.insert("id".to_string(), json!(1007));
        let e = Expect::RecordPresent { fields };
        assert!(!evaluate(&e, &resp(200, r#"{"id":"1007"}"#), &b).unwrap().fired);
    }

    #[test]
    fn later_phase_oracles_say_so() {
        let e = Expect::OobCallback { canary: "note".into() };
        assert!(matches!(evaluate(&e, &resp(200, ""), &bindings()), Err(OracleError::NotYetAvailable(_))));
    }

    #[test]
    fn placeholders_resolve_with_literal_braces() {
        let b = bindings();
        assert_eq!(b.resolve("/invoices/{invoice_id}/{{raw}}").unwrap(), "/invoices/1007/{raw}");
        assert_eq!(b.resolve("{missing}"), Err(OracleError::Unbound("missing".into())));
    }
}
