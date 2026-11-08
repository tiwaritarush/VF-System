//! The test DSL (`vf.test/1`). Spec: `docs/specs/test-dsl.md`.
//!
//! This module parses tests and runs the static checks. Executing them is the Phase 1 executor's job.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::{AttackerKind, Authority, Capability, Cia, Effect, Limitation, SubTestKind};
use crate::jsonpath;
use crate::scope::ScopeFile;
use crate::validate::{Issues, LoadError, is_ident};

pub const FORMAT: &str = "vf.test/1";
pub const MAX_STEPS: usize = 64;
const FORBIDDEN_HEADERS: &[&str] = &["authorization", "cookie", "host"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestFile {
    pub format: String,
    pub test: TestHeader,
    #[serde(default)]
    pub params: BTreeMap<String, Param>,
    #[serde(default)]
    pub canaries: BTreeMap<String, CanaryDecl>,
    #[serde(default)]
    pub step: Vec<Step>,
    pub impact: Option<DeclaredImpact>,
    pub replay: Replay,
    pub subtest: Option<SubtestSection>,
    /// Endpoints on vf's own listener that stand in for a victim's system, e.g. the owner's webhook endpoint.
    #[serde(default)]
    pub receiver: Vec<Receiver>,
}

/// A receiver on vf's listener (`{oob.hook.<id>}`). With `verify`, a delivery counts only if its signature
/// checks out under that key, the way the victim's own endpoint would check it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiver {
    pub id: String,
    pub verify: Option<Signature>,
}

/// A declared signature scheme: `header: prefix + hex(HMAC-SHA256(key, exact body bytes))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub scheme: SignatureScheme,
    /// Usually a placeholder: a canary the owner set, or a value the attacker captured.
    pub key: String,
    pub header: String,
    #[serde(default)]
    pub prefix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureScheme {
    HmacSha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    Test,
    Subtest,
    Template,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestHeader {
    pub id: String,
    pub kind: TestKind,
    pub title: String,
    pub oracle_class: String,
    pub vuln_type: String,
    pub claim: String,
    pub attacker: AttackerDecl,
    pub victim: Option<String>,
    pub asset: AssetDecl,
    pub control: Option<String>,
    pub preconditions: Option<Vec<Capability>>,
    pub claimed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackerDecl {
    pub kind: AttackerKind,
    pub principal: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetDecl {
    pub resource: String,
    pub owner: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    Principal,
    Door,
    String,
    Integer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Param {
    #[serde(rename = "type")]
    pub ty: ParamType,
    pub value: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryDecl {
    pub owner: String,
    pub field: String,
    /// The canary is a credential (a signing secret, an API key). If the attacker obtains it, cleanup must
    /// rotate it (a cleanup step with `rotates`), or the finding is held (gate G11).
    #[serde(default)]
    pub credential: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepRole {
    Setup,
    Attack,
    NegativeAttack,
    Baseline,
    Crossing,
    NegativeControl,
    IntentDoor,
    Breadth,
    Probe,
    /// Shows the impact channel works for the legitimate party (e.g. a genuine delivery verifies at the
    /// owner's endpoint). Must fire for an `impact` step to count.
    ImpactBaseline,
    /// Exercises the consequence of the crossing (e.g. a delivery forged with the leaked secret is accepted).
    /// Runs only in sessions where the crossing fired. Fired → impact observed; not fired → inferred.
    Impact,
    Cleanup,
    /// Runs after the cleanup steps; cleanup is verified only if its oracle result matches `ok_if`.
    CleanupCheck,
}

impl StepRole {
    /// Roles that must not carry an `expect`.
    fn forbids_expect(self) -> bool {
        matches!(self, Self::Setup | Self::Cleanup | Self::Attack | Self::NegativeAttack)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub fn changes_state(self) -> bool {
        !matches!(self, Self::Get | Self::Head)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub id: String,
    pub role: StepRole,
    #[serde(rename = "as")]
    pub as_principal: String,
    pub door: String,
    pub method: Method,
    pub path: String,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub json: Option<Value>,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub capture: BTreeMap<String, String>,
    pub require: Option<Require>,
    pub expect: Option<Expect>,
    /// Sign the body (only on `infrastructure` doors, e.g. forging a webhook delivery).
    pub sign: Option<Signature>,
    /// On a cleanup step: the credential canary this step rotates.
    pub rotates: Option<String>,
    /// On a cleanup_check step: the oracle result that means cleanup worked.
    pub ok_if: Option<FiredCondition>,
    /// On an intent_door step: the door whose policy it checks, when it reads the result back through
    /// another (e.g. a delete attempted through `/v2`, read back through `/v1`). Defaults to `door`.
    pub via: Option<String>,
    /// On a cleanup or cleanup_check step: try again up to this many times (at most 3) if it doesn't
    /// succeed. Cleanup has to be idempotent; a transient failure while putting the target back shouldn't
    /// leave it unverified. Every attempt is ledgered.
    #[serde(default)]
    pub retry: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Require {
    pub status: Vec<u16>,
}

/// Oracles. There is deliberately no status-code variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "oracle", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expect {
    CanaryPresent {
        canary: String,
    },
    /// The object that carried the canary is gone: a definitive answer about it (2xx, 404 or 410) that no
    /// longer holds the canary. An error or an auth failure never counts. Only in `state_cross_principal`
    /// tests, read back by a principal who saw the canary in the baseline.
    CanaryAbsent {
        canary: String,
    },
    ValuePresent {
        value: String,
    },
    ExactValue {
        json_path: String,
        equals: Value,
    },
    /// Fires if any JSON object in the response (at any depth) has every one of these field values.
    /// String values may hold placeholders.
    RecordPresent {
        fields: BTreeMap<String, Value>,
    },
    OobCallback {
        canary: String,
    },
    BrowserBeacon {
        canary: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredLevel {
    Observed,
    Inferred,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredImpact {
    pub level: DeclaredLevel,
    pub confidentiality: Effect,
    pub integrity: Effect,
    pub availability: Effect,
    pub subsequent: Cia,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replay {
    pub clean_sessions: u32,
    pub attempts: u32,
    #[serde(default)]
    pub timing_window_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FiredCondition {
    Fired,
    NotFired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtestSection {
    pub limitation: Limitation,
    pub kind: SubTestKind,
    pub confirmed_if: Option<FiredCondition>,
    pub lookup: Option<Lookup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub source: String,
    pub key: String,
}

/// Extract placeholder names from a string. `{{` and `}}` are literal braces.
pub fn placeholders(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '{' if chars.peek().map(|&(_, n)| n) == Some('{') => {
                chars.next();
            }
            '}' if chars.peek().map(|&(_, n)| n) == Some('}') => {
                chars.next();
            }
            '{' => {
                let rest = &s[i + 1..];
                let end = rest.find('}').ok_or_else(|| format!("unclosed placeholder in \"{s}\""))?;
                let name = &rest[..end];
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b)) {
                    return Err(format!("invalid placeholder \"{{{name}}}\""));
                }
                out.push(name.to_string());
                for _ in 0..=end {
                    chars.next();
                }
            }
            '}' => return Err(format!("stray '}}' in \"{s}\" (use '}}}}' for a literal brace)")),
            _ => {}
        }
    }
    Ok(out)
}

/// Replace placeholders with `x` and collapse literal braces. Used to type-check templated strings.
fn with_dummy_values(s: &str) -> String {
    let mut out = String::new();
    let mut in_ph = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, in_ph) {
            ('{', false) if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            ('}', false) if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            ('{', false) => in_ph = true,
            ('}', true) => {
                in_ph = false;
                out.push('x');
            }
            (_, true) => {}
            (c, false) => out.push(c),
        }
    }
    out
}

fn json_strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| json_strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| json_strings(x, out)),
        _ => {}
    }
}

impl TestFile {
    pub fn load_toml(text: &str) -> Result<Self, LoadError> {
        let t: TestFile = toml::from_str(text).map_err(|e| LoadError::Parse(e.to_string()))?;
        t.check().map_err(LoadError::Invalid)?;
        Ok(t)
    }

    pub fn load_json(text: &str) -> Result<Self, LoadError> {
        let t: TestFile = serde_json::from_str(text).map_err(|e| LoadError::Parse(e.to_string()))?;
        t.check().map_err(LoadError::Invalid)?;
        Ok(t)
    }

    fn param_ref(&self, s: &str, ty: ParamType) -> bool {
        s.strip_prefix('{')
            .and_then(|r| r.strip_suffix('}'))
            .and_then(|name| self.params.get(name))
            .is_some_and(|p| p.ty == ty)
    }

    fn principal_ref(&self, s: &str) -> bool {
        s == "anonymous" || self.param_ref(s, ParamType::Principal)
    }

    /// Check that every placeholder in `s` is a known name.
    fn check_placeholders(&self, s: &str, known: &BTreeSet<String>, path: &str, is: &mut Issues) {
        match placeholders(s) {
            Err(e) => is.push(path, e),
            Ok(names) => {
                for n in names {
                    let ok = match n.strip_prefix("canary:") {
                        Some(label) => self.canaries.contains_key(label),
                        None if n.starts_with("oob.") => self.oob_name(&n),
                        // {param.attribute}: an app identity of a principal parameter (checked against the scope).
                        None => {
                            known.contains(&n)
                                || n.split_once('.').is_some_and(|(p, a)| {
                                    !a.is_empty() && self.params.get(p).is_some_and(|x| x.ty == ParamType::Principal)
                                })
                        }
                    };
                    if !ok {
                        is.push(path, format!("unknown placeholder \"{{{n}}}\""));
                    }
                }
            }
        }
    }

    /// True if the test needs vf's listener.
    pub fn uses_infrastructure(&self) -> bool {
        let mut texts: Vec<String> = Vec::new();
        for st in &self.step {
            texts.push(st.path.clone());
            texts.extend(st.query.values().cloned());
            texts.extend(st.headers.values().cloned());
            if let Some(j) = &st.json {
                texts.push(j.to_string());
            }
        }
        !self.receiver.is_empty()
            || texts.iter().any(|t| t.contains("{oob."))
            || self.step.iter().any(|st| matches!(st.expect, Some(Expect::OobCallback { .. })))
    }

    /// `{oob.token}`, `{oob.url}`, `{oob.host}`, `{oob.mail}` and `{oob.hook.<receiver>}` (DSL spec §7a).
    fn oob_name(&self, n: &str) -> bool {
        match n.strip_prefix("oob.") {
            Some("token" | "url" | "host" | "mail") => true,
            Some(rest) => rest.strip_prefix("hook.").is_some_and(|id| self.receiver.iter().any(|r| r.id == id)),
            None => false,
        }
    }

    /// The static checks from the spec, §12. Reports everything at once.
    pub fn check(&self) -> Result<(), Issues> {
        let mut is = Issues::default();
        let kind = self.test.kind;
        if self.format != FORMAT {
            is.push("format", format!("expected \"{FORMAT}\", got \"{}\"", self.format));
        }
        if !is_ident(&self.test.id, 3, 96, b".-", false) {
            is.push("test.id", "must match [a-z0-9.-]{3,96}");
        }
        if (kind == TestKind::Subtest) != self.subtest.is_some() {
            is.push("subtest", "[subtest] is required for kind = \"subtest\" and only allowed there");
        }
        self.check_header(&mut is);
        self.check_params(&mut is);
        self.check_steps(&mut is);
        self.check_roles(&mut is);
        self.check_impact(&mut is);
        self.check_infrastructure(&mut is);
        self.check_replay(&mut is);
        is.into_result()
    }

    fn param_names(&self) -> BTreeSet<String> {
        self.params.keys().cloned().collect()
    }

    fn check_header(&self, is: &mut Issues) {
        let h = &self.test;
        let params = self.param_names();
        self.check_placeholders(&h.claim, &params, "test.claim", is);
        if !self.principal_ref(&h.attacker.principal) {
            is.push("test.attacker.principal", "must be \"anonymous\" or a {principal} parameter");
        }
        if h.victim.as_deref().is_some_and(|v| !self.principal_ref(v)) {
            is.push("test.victim", "must be a {principal} parameter");
        }
        if !self.principal_ref(&h.asset.owner) {
            is.push("test.asset.owner", "must be a {principal} parameter");
        }
        self.check_placeholders(&h.claimed, &params, "test.claimed", is);
        if let Err(e) = with_dummy_values(&h.claimed).parse::<Authority>() {
            is.push("test.claimed", e);
        }
        for (label, c) in &self.canaries {
            if !self.principal_ref(&c.owner) {
                is.push(format!("canaries.{label}.owner"), "must be a {principal} parameter");
            }
        }
    }

    fn check_params(&self, is: &mut Issues) {
        for (name, p) in &self.params {
            let path = format!("params.{name}");
            if name.starts_with("canary") || name == "oob" {
                is.push(&path, "parameter names can't start with \"canary\" or be \"oob\"");
            }
            match &p.value {
                None if self.test.kind == TestKind::Test => is.push(&path, "a test must bind every parameter"),
                None => {}
                Some(v) => {
                    let ok = match p.ty {
                        ParamType::Principal | ParamType::Door | ParamType::String => v.is_string(),
                        ParamType::Integer => v.is_i64() || v.is_u64(),
                    };
                    if !ok {
                        is.push(&path, format!("value doesn't match type {:?}", p.ty));
                    }
                }
            }
        }
    }

    fn check_steps(&self, is: &mut Issues) {
        if self.step.len() > MAX_STEPS {
            is.push("step", format!("at most {MAX_STEPS} steps"));
        }
        let mut known = self.param_names();
        let mut ids = BTreeSet::new();
        for (n, s) in self.step.iter().enumerate() {
            let at = |f: &str| format!("step[{n}].{f}");
            if !ids.insert(&s.id) {
                is.push(at("id"), format!("duplicate step id \"{}\"", s.id));
            }
            if !self.principal_ref(&s.as_principal) {
                is.push(at("as"), "must be \"anonymous\" or a {principal} parameter");
            }
            if !self.param_ref(&s.door, ParamType::Door) {
                is.push(at("door"), "must be a {door} parameter");
            }
            if !s.path.starts_with('/') || s.path.contains("://") {
                is.push(at("path"), "must be relative to the door and start with '/'");
            }
            if s.method.changes_state() && !s.write {
                is.push(at("write"), format!("{:?} changes state: write = true is required", s.method));
            }
            for h in s.headers.keys() {
                let lower = h.to_ascii_lowercase();
                if FORBIDDEN_HEADERS.contains(&lower.as_str()) || lower.starts_with("proxy-") {
                    is.push(at("headers"), format!("header \"{h}\" is set by the kernel, not the test"));
                }
            }
            self.check_placeholders(&s.path, &known, &at("path"), is);
            for (k, v) in s.query.iter().chain(s.headers.iter()) {
                self.check_placeholders(v, &known, &at(k), is);
            }
            if let Some(j) = &s.json {
                let mut strs = Vec::new();
                json_strings(j, &mut strs);
                for v in strs {
                    self.check_placeholders(v, &known, &at("json"), is);
                }
            }
            if let Some(sig) = &s.sign {
                self.check_signature(sig, &known, &at("sign"), is);
                if s.json.is_none() {
                    is.push(at("sign"), "a signed step needs a json body to sign");
                }
            }
            match (&s.rotates, s.role) {
                (Some(c), StepRole::Cleanup) => {
                    if !self.canaries.get(c).is_some_and(|d| d.credential) {
                        is.push(at("rotates"), format!("\"{c}\" is not a canary declared with credential = true"));
                    }
                }
                (Some(_), _) => is.push(at("rotates"), "only cleanup steps rotate credentials"),
                _ => {}
            }
            if let Some(v) = &s.via {
                if s.role != StepRole::IntentDoor {
                    is.push(at("via"), "only intent_door steps take via");
                }
                if !self.param_ref(v, ParamType::Door) {
                    is.push(at("via"), "must be a {door} parameter");
                }
            }
            if s.retry > 0 && !matches!(s.role, StepRole::Cleanup | StepRole::CleanupCheck) {
                is.push(at("retry"), "only cleanup and cleanup_check steps retry");
            }
            if s.retry > 3 {
                is.push(at("retry"), "at most 3");
            }
            match (s.ok_if, s.role) {
                (None, StepRole::CleanupCheck) => is.push(at("ok_if"), "a cleanup_check needs ok_if"),
                (Some(_), r) if r != StepRole::CleanupCheck => {
                    is.push(at("ok_if"), "only cleanup_check steps take ok_if")
                }
                _ => {}
            }
            match (&s.expect, s.role.forbids_expect()) {
                (Some(_), true) => is.push(at("expect"), format!("role {:?} must not have expect", s.role)),
                (None, false) => is.push(at("expect"), format!("role {:?} requires expect", s.role)),
                _ => {}
            }
            if let Some(Expect::CanaryAbsent { .. }) = &s.expect {
                if self.test.oracle_class != "state_cross_principal" {
                    is.push(at("expect"), "canary_absent is only for state_cross_principal tests (a change read back)");
                }
                if s.role == StepRole::Baseline {
                    is.push(at("expect"), "a baseline shows the object is there: canary_present, not canary_absent");
                }
            }
            if let Some(e) = &s.expect {
                match e {
                    Expect::CanaryPresent { canary }
                    | Expect::CanaryAbsent { canary }
                    | Expect::OobCallback { canary }
                    | Expect::BrowserBeacon { canary } => {
                        if !self.canaries.contains_key(canary) {
                            is.push(at("expect.canary"), format!("undeclared canary \"{canary}\""));
                        }
                    }
                    Expect::ValuePresent { value } => self.check_placeholders(value, &known, &at("expect.value"), is),
                    Expect::RecordPresent { fields } => {
                        if fields.is_empty() {
                            is.push(at("expect.fields"), "record_present needs at least one field");
                        }
                        for v in fields.values() {
                            if let Value::String(s) = v {
                                self.check_placeholders(s, &known, &at("expect.fields"), is);
                            }
                        }
                    }
                    Expect::ExactValue { json_path, .. } => {
                        if jsonpath::parse(json_path).is_none() {
                            is.push(at("expect.json_path"), "outside the allowed subset ($.a.b, $.a[0].b)");
                        }
                    }
                }
            }
            for (name, p) in &s.capture {
                if jsonpath::parse(p).is_none() {
                    is.push(at(&format!("capture.{name}")), "outside the allowed subset ($.a.b, $.a[0].b)");
                }
                if self.params.contains_key(name) || name.starts_with("canary") {
                    is.push(at(&format!("capture.{name}")), "capture name clashes with a parameter or canary");
                }
            }
            // Captures become available to later steps only.
            known.extend(s.capture.keys().cloned());
        }
    }

    fn check_signature(&self, sig: &Signature, known: &BTreeSet<String>, path: &str, is: &mut Issues) {
        self.check_placeholders(&sig.key, known, &format!("{path}.key"), is);
        let h = sig.header.to_ascii_lowercase();
        if h.is_empty() || FORBIDDEN_HEADERS.contains(&h.as_str()) || h.starts_with("proxy-") || h == "content-type" {
            is.push(format!("{path}.header"), format!("can't sign into header \"{}\"", sig.header));
        }
    }

    /// Receivers, impact steps and cleanup checks (DSL spec §7a, §9, §11).
    fn check_infrastructure(&self, is: &mut Issues) {
        let mut ids = BTreeSet::new();
        for (n, r) in self.receiver.iter().enumerate() {
            if !is_ident(&r.id, 1, 32, b"-", false) || !ids.insert(&r.id) {
                is.push(format!("receiver[{n}].id"), "must be a unique [a-z0-9-]{1,32}");
            }
            if let Some(v) = &r.verify {
                // The key is known before any step runs: a parameter or a canary the owner sets.
                self.check_signature(v, &self.param_names(), &format!("receiver[{n}].verify"), is);
            }
        }
        let first = |role: StepRole| self.index(role);
        let last = |role: StepRole| self.step.iter().rposition(|s| s.role == role);
        let impacts = self.count(StepRole::Impact);
        if self.count(StepRole::ImpactBaseline) > 0 && impacts == 0 {
            is.push("step", "an impact_baseline step needs an impact step");
        }
        if let (Some(b), Some(i)) = (last(StepRole::ImpactBaseline), first(StepRole::Impact))
            && b > i
        {
            is.push("step", "impact_baseline steps must come before the impact steps");
        }
        if let (Some(c), Some(i)) = (first(StepRole::Crossing), first(StepRole::Impact))
            && i < c
        {
            is.push("step", "impact steps exercise what the crossing obtained: they come after it");
        }
        if impacts > 0 && self.impact.as_ref().is_some_and(|i| i.level == DeclaredLevel::Inferred) {
            is.push(
                "impact.level",
                "a test with impact steps declares observed (it falls back to inferred if they don't fire)",
            );
        }
        // Cleanup and cleanup_check steps run together, in file order, after everything else; a check
        // verifies something a cleanup step before it did (e.g. the rotated secret no longer signs).
        match (first(StepRole::CleanupCheck), first(StepRole::Cleanup)) {
            (Some(c), Some(k)) if c < k => is.push("step", "a cleanup_check needs a cleanup step before it"),
            (Some(_), None) => is.push("step", "a cleanup_check needs a cleanup step before it"),
            _ => {}
        }
    }

    fn count(&self, role: StepRole) -> usize {
        self.step.iter().filter(|s| s.role == role).count()
    }

    fn index(&self, role: StepRole) -> Option<usize> {
        self.step.iter().position(|s| s.role == role)
    }

    fn check_roles(&self, is: &mut Issues) {
        use StepRole::*;
        let exactly = |role: StepRole, n: usize, is: &mut Issues| {
            if self.count(role) != n {
                is.push("step", format!("expected exactly {n} {role:?} step(s), found {}", self.count(role)));
            }
        };
        match self.test.kind {
            TestKind::Test | TestKind::Template => {
                exactly(Baseline, 1, is);
                exactly(Crossing, 1, is);
                exactly(NegativeControl, 1, is);
                exactly(Probe, 0, is);
                if self.test.oracle_class == "state_cross_principal" {
                    exactly(Attack, 1, is);
                    if let (Some(a), Some(c)) = (self.index(Attack), self.index(Crossing)) {
                        if a > c {
                            is.push("step", "the Attack step must come before the Crossing read-back");
                        }
                        if self.step[a].as_principal == self.step[c].as_principal {
                            is.push("step", "the Crossing read-back must run as a different principal than the Attack");
                        }
                    }
                    if self.count(NegativeAttack) > 1 {
                        is.push("step", "at most one NegativeAttack step");
                    }
                    if let (Some(a), Some(c)) = (self.index(NegativeAttack), self.index(NegativeControl))
                        && a > c
                    {
                        is.push("step", "the NegativeAttack step must come before the NegativeControl read-back");
                    }
                } else {
                    exactly(Attack, 0, is);
                    exactly(NegativeAttack, 0, is);
                }
            }
            TestKind::Subtest => {
                for r in [Baseline, Crossing, NegativeControl, Attack, NegativeAttack, Impact, ImpactBaseline] {
                    exactly(r, 0, is);
                }
                if let Some(st) = &self.subtest {
                    if st.kind == SubTestKind::IntentLookup {
                        if !self.step.is_empty() {
                            is.push("step", "an intent_lookup sub-test has no steps");
                        }
                        if st.lookup.is_none() || st.confirmed_if.is_some() {
                            is.push("subtest", "intent_lookup needs lookup and no confirmed_if");
                        }
                    } else {
                        if self.count(Probe) == 0 {
                            is.push("step", "a sub-test experiment needs at least one Probe step");
                        }
                        if st.confirmed_if.is_none() || st.lookup.is_some() {
                            is.push("subtest", "an experiment needs confirmed_if and no lookup");
                        }
                    }
                }
            }
        }
    }

    fn check_impact(&self, is: &mut Issues) {
        match (&self.impact, self.test.kind) {
            (None, TestKind::Test | TestKind::Template) => is.push("impact", "required for tests and templates"),
            (Some(_), TestKind::Subtest) => is.push("impact", "not allowed on sub-tests"),
            (Some(i), _) => {
                let s = &i.subsequent;
                let any_subsequent =
                    [s.confidentiality, s.integrity, s.availability].iter().any(|e| *e != Effect::None);
                let exercises_other_system = self.step.iter().any(|st| {
                    st.role == StepRole::Impact
                        && matches!(st.expect, Some(Expect::OobCallback { .. } | Expect::BrowserBeacon { .. }))
                });
                if any_subsequent && !exercises_other_system {
                    is.push("impact.subsequent", "subsequent-system impact needs an impact step that exercises that system (oob_callback or browser_beacon)");
                }
            }
            (None, TestKind::Subtest) => {}
        }
    }

    fn check_replay(&self, is: &mut Issues) {
        let r = &self.replay;
        if !(1..=200).contains(&r.attempts) {
            is.push("replay.attempts", "must be 1–200");
        }
        let min = if self.test.kind == TestKind::Test { 2 } else { 1 };
        if !(min..=10).contains(&r.clean_sessions) {
            is.push("replay.clean_sessions", format!("must be {min}–10"));
        }
    }

    /// Checks against a signed scope: bound principals and doors must exist there.
    /// Every `{param.attribute}` placeholder the test uses.
    pub fn attribute_refs(&self) -> BTreeSet<(String, String)> {
        let mut texts: Vec<String> = vec![self.test.claim.clone()];
        for s in &self.step {
            texts.push(s.path.clone());
            texts.extend(s.query.values().cloned());
            texts.extend(s.headers.values().cloned());
            if let Some(j) = &s.json {
                let mut v = Vec::new();
                json_strings(j, &mut v);
                texts.extend(v.into_iter().map(String::from));
            }
            if let Some(e) = &s.expect {
                texts.push(serde_json::to_string(e).unwrap_or_default());
            }
        }
        let mut out = BTreeSet::new();
        for t in texts {
            for n in placeholders(&t).unwrap_or_default() {
                if let Some((p, a)) = n.split_once('.')
                    && self.params.get(p).is_some_and(|x| x.ty == ParamType::Principal)
                {
                    out.insert((p.to_string(), a.to_string()));
                }
            }
        }
        out
    }

    pub fn validate_against(&self, scope: &ScopeFile) -> Result<(), Issues> {
        let mut is = Issues::default();
        if self.uses_infrastructure() && scope.infrastructure.is_none() {
            is.push(
                "receiver",
                "this test uses vf's listener ({oob.*}, receivers or oob_callback): the scope needs [infrastructure]",
            );
        }
        for (n, st) in self.step.iter().enumerate() {
            let door = st
                .door
                .strip_prefix('{')
                .and_then(|d| d.strip_suffix('}'))
                .and_then(|d| self.params.get(d))
                .and_then(|p| p.value.as_ref())
                .and_then(|v| v.as_str())
                .and_then(|id| scope.door(id));
            let infra = door.is_some_and(|d| d.kind == crate::scope::DoorKind::Infrastructure);
            if st.sign.is_some() && !infra {
                is.push(
                    format!("step[{n}].sign"),
                    "only requests to vf's own listener (an infrastructure door) are signed",
                );
            }
        }
        for (p, a) in self.attribute_refs() {
            let Some(Value::String(name)) = self.params.get(&p).and_then(|x| x.value.as_ref()) else { continue };
            if scope.principal(name).is_some_and(|pr| !pr.attributes.contains_key(&a)) {
                is.push(format!("params.{p}"), format!("principal \"{name}\" has no attribute \"{a}\" in the scope"));
            }
        }
        for (name, p) in &self.params {
            let Some(Value::String(v)) = &p.value else { continue };
            match p.ty {
                ParamType::Principal if v != "anonymous" && scope.principal(v).is_none() => {
                    is.push(format!("params.{name}"), format!("principal \"{v}\" is not in the scope"));
                }
                ParamType::Door if scope.door(v).is_none() => {
                    is.push(format!("params.{name}"), format!("door \"{v}\" is not in the scope"));
                }
                _ => {}
            }
        }
        is.into_result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOLA: &str = include_str!("../../../docs/specs/examples/bola-invoice-read.vft.toml");
    const SUBTEST: &str = include_str!("../../../docs/specs/examples/subtest-id-source-pay-portal.vft.toml");
    const SCOPE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");

    fn invalid(text: &str) -> Issues {
        match TestFile::load_toml(text) {
            Err(LoadError::Invalid(is)) => is,
            other => panic!("expected validation failure, got {other:?}"),
        }
    }

    #[test]
    fn spec_examples_validate_against_the_example_scope() {
        let scope = ScopeFile::load(SCOPE).unwrap();
        for text in [BOLA, SUBTEST] {
            let t = TestFile::load_toml(text).unwrap_or_else(|e| panic!("{e}"));
            t.validate_against(&scope).unwrap_or_else(|e| panic!("{e}"));
        }
    }

    #[test]
    fn json_and_toml_parse_to_the_same_test() {
        let t = TestFile::load_toml(BOLA).unwrap();
        let json = serde_json::to_string(&t).unwrap();
        let back = TestFile::load_json(&json).unwrap();
        assert_eq!(serde_json::to_value(&t).unwrap(), serde_json::to_value(&back).unwrap());
    }

    #[test]
    fn placeholder_syntax() {
        assert_eq!(placeholders("/a/{x}/{canary:n}").unwrap(), vec!["x", "canary:n"]);
        assert_eq!(placeholders("{{literal}}").unwrap(), Vec::<String>::new());
        assert!(placeholders("{open").is_err());
        assert!(placeholders("close}").is_err());
        assert!(placeholders("{bad name}").is_err());
    }

    #[test]
    fn captures_are_only_visible_to_later_steps() {
        let bad = BOLA.replacen("path = \"/invoices\"\njson", "path = \"/invoices/{invoice_id}\"\njson", 1);
        assert!(invalid(&bad).has_path("step[0].path"));
    }

    #[test]
    fn status_is_not_an_oracle() {
        let bad = BOLA.replacen(
            "expect = { oracle = \"canary_present\", canary = \"note\" }",
            "expect = { oracle = \"status\", equals = 200 }",
            1,
        );
        assert!(matches!(TestFile::load_toml(&bad), Err(LoadError::Parse(_))));
    }

    #[test]
    fn writes_must_be_flagged() {
        let bad = BOLA.replacen("write = true\ncapture", "capture", 1);
        assert!(invalid(&bad).has_path("step[0].write"));
    }

    #[test]
    fn kernel_headers_and_absolute_urls_are_rejected() {
        let bad = BOLA
            .replacen("method = \"GET\"", "method = \"GET\"\nheaders = { Authorization = \"Bearer x\" }", 1)
            .replacen("path = \"/invoices/{invoice_id}\"", "path = \"https://evil.example/x\"", 1);
        let is = invalid(&bad);
        assert!(is.has_path("step[1].headers"), "{is}");
        assert!(is.has_path("step[1].path"), "{is}");
    }

    #[test]
    fn a_test_needs_exactly_one_crossing_and_negative_control() {
        let bad = BOLA.replacen("role = \"negative_control\"", "role = \"intent_door\"", 1);
        assert!(invalid(&bad).0.iter().any(|i| i.message.contains("NegativeControl")));
    }

    #[test]
    fn tests_must_bind_every_parameter() {
        let bad = BOLA.replacen(
            "owner = { type = \"principal\", value = \"A_member\" }",
            "owner = { type = \"principal\" }",
            1,
        );
        assert!(invalid(&bad).has_path("params.owner"));
    }

    const F6F: &str = include_str!("../../../lab/twinlab/vf-tests/f6f-forged-delivery.vft.toml");

    #[test]
    fn impact_steps_receivers_and_cleanup_checks_are_checked() {
        let f6f = TestFile::load_toml(F6F).unwrap();
        assert!(f6f.uses_infrastructure());
        assert!(!TestFile::load_toml(BOLA).unwrap().uses_infrastructure());
        let cases: &[(&str, &str, &str)] = &[
            // An impact step must use what the crossing obtained.
            ("id = \"forge\"\nrole = \"impact\"", "id = \"forge\"\nrole = \"impact\"", ""),
            ("level = \"observed\"", "level = \"inferred\"", "impact.level"),
            ("{oob.hook.owner-endpoint}", "{oob.hook.nobody}", "step[2].json"),
            ("rotates = \"secret\"", "rotates = \"genuine\"", "step[8].rotates"),
            ("ok_if = \"not_fired\"\n", "", "step[9].ok_if"),
            (
                "header = \"X-Twinlab-Signature\", prefix = \"sha256=\" }\nexpect",
                "header = \"Authorization\", prefix = \"\" }\nexpect",
                "step[7].sign.header",
            ),
            ("key = \"{leaked}\"", "key = \"{nothing}\"", "step[7].sign.key"),
        ];
        for (from, to, path) in cases {
            assert!(F6F.contains(from), "{from}");
            let text = F6F.replacen(from, to, 1);
            if path.is_empty() {
                assert!(TestFile::load_toml(&text).is_ok());
            } else {
                assert!(invalid(&text).has_path(path), "{path}: {}", invalid(&text));
            }
        }
        // Moving the forge step before the crossing.
        let forge_at = F6F.find("[[step]]\nid = \"forge\"").unwrap();
        let rotate_at = F6F.find("[[step]]\nid = \"rotate\"").unwrap();
        let crossing_at = F6F.find("[[step]]\nid = \"member-reads\"").unwrap();
        let early = format!(
            "{}{}{}{}",
            &F6F[..crossing_at],
            &F6F[forge_at..rotate_at],
            &F6F[crossing_at..forge_at],
            &F6F[rotate_at..]
        );
        assert!(invalid(&early).to_string().contains("come after it"), "{}", invalid(&early));
        // A parameter can't take the listener's namespace.
        let named_oob = F6F.replace("listener = { type", "oob = { type").replace("{listener}", "{oob}");
        assert!(invalid(&named_oob).has_path("params.oob"));
    }

    #[test]
    fn subsequent_impact_needs_an_exercising_step() {
        let bad =
            BOLA.replacen("subsequent = { confidentiality = \"none\"", "subsequent = { confidentiality = \"high\"", 1);
        assert!(invalid(&bad).has_path("impact.subsequent"));
    }

    #[test]
    fn unknown_scope_principals_and_doors_are_caught() {
        let scope = ScopeFile::load(SCOPE).unwrap();
        let t =
            TestFile::load_toml(&BOLA.replace("\"B_member\"", "\"Z_member\"").replace("\"invoices-v2\"", "\"nope\""))
                .unwrap();
        let is = t.validate_against(&scope).unwrap_err();
        assert!(is.has_path("params.attacker") && is.has_path("params.api_v2"), "{is}");
    }
}
