//! The EvidenceSet (`vf.evidence/1`). Spec: `docs/specs/evidence-and-gates.md`.
//!
//! These are plain data types. The gates and the severity function that read them live in `vf-verify`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::scope::Environment;
use crate::validate::{Issues, LoadError, is_hex64};

pub const FORMAT: &str = "vf.evidence/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSet {
    pub format: String,
    pub scope_id: String,
    pub environment: Environment,
    pub subtest_library: LibraryVersion,
    pub candidate: Candidate,
    pub scope_check: ScopeCheck,
    pub lineage: Vec<CredentialUse>,
    pub oracles: Oracles,
    pub impact: Impact,
    pub replay: ReplayEvidence,
    pub intent: Vec<IntentSignal>,
    pub subtests: Vec<SubTestRecord>,
    pub open_questions: Vec<OpenQuestion>,
    pub cleanup: Cleanup,
    pub ledger_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LibraryVersion {
    V0,
    V1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub id: String,
    pub claim: String,
    pub oracle_class: String,
    pub vuln_type: String,
    pub attacker: Attacker,
    pub victim: Option<String>,
    pub asset: Asset,
    pub control: Option<String>,
    pub preconditions: Vec<Capability>,
    pub claimed: Authority,
}

impl Candidate {
    /// Object-level oracle classes need an object-ID source (G2 rule 5).
    pub fn is_object_level(&self) -> bool {
        OBJECT_LEVEL_CLASSES.contains(&self.oracle_class.as_str())
    }
}

/// Oracle classes in v1. Object-level ones (an object reached by ID) need an object-ID source (G2 rule 5).
pub const OBJECT_LEVEL_CLASSES: &[&str] = &["canary_cross_principal", "value_cross_principal", "state_cross_principal"];
/// A tenant-wide singleton (e.g. account settings): no object ID involved.
pub const SINGLETON_CLASSES: &[&str] = &["setting_cross_principal"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attacker {
    pub kind: AttackerKind,
    pub principal: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackerKind {
    Anonymous,
    OtherTenant,
    LowPrivilegeMember,
    VictimAssisted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub resource: String,
    pub owner: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Internet,
    OwnAccount,
    VictimPerformsOneAction,
    /// The attacker was explicitly granted read access to the asset.
    GrantedRead,
    /// The attacker was explicitly granted write access to the asset.
    GrantedWrite,
    VictimSession,
    VictimPassword,
    VictimMagicLink,
    VictimInbox,
    VictimMfa,
}

impl Capability {
    pub fn is_victim_secret(self) -> bool {
        matches!(
            self,
            Self::VictimSession | Self::VictimPassword | Self::VictimMagicLink | Self::VictimInbox | Self::VictimMfa
        )
    }
}

/// What a principal can do to an asset. Serialized as `none`, `read:<resource>@<owner>`,
/// `write:<resource>@<owner>` or `account:<principal>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authority {
    None,
    Read { resource: String, owner: String },
    Write { resource: String, owner: String },
    Account { principal: String },
}

impl Authority {
    /// True if holding `self` already gives everything `other` gives.
    pub fn dominates(&self, other: &Authority) -> bool {
        use Authority::*;
        match (self, other) {
            (_, None) => true,
            (Account { principal }, Read { owner, .. } | Write { owner, .. }) => principal == owner,
            (Account { principal: a }, Account { principal: b }) => a == b,
            (
                Write { resource: r1, owner: o1 },
                Read { resource: r2, owner: o2 } | Write { resource: r2, owner: o2 },
            ) => r1 == r2 && o1 == o2,
            (Read { resource: r1, owner: o1 }, Read { resource: r2, owner: o2 }) => r1 == r2 && o1 == o2,
            _ => false,
        }
    }
}

impl fmt::Display for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Read { resource, owner } => write!(f, "read:{resource}@{owner}"),
            Self::Write { resource, owner } => write!(f, "write:{resource}@{owner}"),
            Self::Account { principal } => write!(f, "account:{principal}"),
        }
    }
}

impl FromStr for Authority {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        if s == "none" {
            return Ok(Self::None);
        }
        let (kind, rest) = s.split_once(':').ok_or_else(|| format!("invalid authority \"{s}\""))?;
        let nonempty =
            |v: &str| if v.is_empty() { Err(format!("invalid authority \"{s}\"")) } else { Ok(v.to_string()) };
        match kind {
            "account" => Ok(Self::Account { principal: nonempty(rest)? }),
            "read" | "write" => {
                let (r, o) =
                    rest.split_once('@').ok_or_else(|| format!("expected {kind}:<resource>@<owner>, got \"{s}\""))?;
                let (resource, owner) = (nonempty(r)?, nonempty(o)?);
                Ok(if kind == "read" { Self::Read { resource, owner } } else { Self::Write { resource, owner } })
            }
            _ => Err(format!("invalid authority \"{s}\"")),
        }
    }
}

impl Serialize for Authority {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Authority {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeCheck {
    pub all_requests_in_scope: bool,
    pub classes_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialUse {
    pub principal: String,
    pub principal_role: String,
    /// `self_signup`, `operator` or `principal:<name>`.
    pub created_by: String,
    pub creator_role: String,
}

impl CredentialUse {
    pub fn creator(&self) -> Option<&str> {
        self.created_by.strip_prefix("principal:")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oracles {
    pub baseline: OracleResult,
    pub crossing: OracleResult,
    pub negative_control: OracleResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleResult {
    pub kind: OracleKind,
    /// The protected data or action was observed. The step's role decides whether that's expected.
    pub fired: bool,
    pub ledger_ref: String,
}

/// There is deliberately no status-code oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleKind {
    CanaryPresent,
    CanaryAbsent,
    ValuePresent,
    ExactValue,
    RecordPresent,
    OobCallback,
    BrowserBeacon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactLevel {
    Observed,
    Inferred,
    BoundaryOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    None,
    Low,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Impact {
    pub level: ImpactLevel,
    pub confidentiality: Effect,
    pub integrity: Effect,
    pub availability: Effect,
    pub subsequent: Cia,
    /// The oracle of the step that exercised the consequence on a subsequent system (an `impact` step, e.g.
    /// a forged delivery accepted at the victim's endpoint). Subsequent-system impact counts only if it fired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exercised: Option<OracleResult>,
}

impl Impact {
    /// Did an impact step exercise the consequence, and did its oracle fire?
    pub fn exercised_fired(&self) -> bool {
        self.exercised.as_ref().is_some_and(|o| o.fired)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cia {
    pub confidentiality: Effect,
    pub integrity: Effect,
    pub availability: Effect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayEvidence {
    pub clean_session_runs: u32,
    pub attempts: u32,
    pub successes: u32,
    pub timing_window_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntentSignal {
    StrictestDoor { door: String, denied: bool },
    UiPolicy { offered: bool },
    Declared { intended: bool },
    LabGroundTruth { intended: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubTestRecord {
    pub id: String,
    pub origin: Origin,
    pub kind: SubTestKind,
    pub limitation: Limitation,
    pub status: SubTestStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Origin {
    Library { name: String, version: String },
    Model { name: String, version: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubTestKind {
    DslExperiment,
    PreconditionProbe,
    IntentLookup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limitation {
    SameOrganization,
    IdSourceUnknown,
    FeatureNotEnabled,
    ActiveInteractionRequired,
    PublicByDesign,
    DocumentedBehavior,
    SharedWithAttacker,
}

/// What a limitation feeds. Fixed engine mapping; a sub-test can't declare otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feeds {
    Gate(GateId),
    Severity(Metric),
    ClaimType,
}

impl Limitation {
    pub const ALL: [Limitation; 7] = [
        Self::SameOrganization,
        Self::IdSourceUnknown,
        Self::FeatureNotEnabled,
        Self::ActiveInteractionRequired,
        Self::PublicByDesign,
        Self::DocumentedBehavior,
        Self::SharedWithAttacker,
    ];

    pub fn feeds(self) -> Feeds {
        match self {
            Self::SameOrganization => Feeds::Gate(GateId::G2),
            Self::IdSourceUnknown => Feeds::Severity(Metric::AC),
            Self::FeatureNotEnabled => Feeds::ClaimType,
            Self::ActiveInteractionRequired => Feeds::Severity(Metric::UI),
            Self::PublicByDesign | Self::DocumentedBehavior | Self::SharedWithAttacker => Feeds::Gate(GateId::G8),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum SubTestStatus {
    Executed { result: SubTestResult, ledger_ref: String },
    NotRun { reason: String },
    Rejected { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubTestResult {
    Confirmed,
    RuledOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GateId {
    G1,
    G2,
    G3,
    G4,
    G5,
    G6,
    G7,
    G8,
    G9,
    G10,
    G11,
}

impl GateId {
    pub const ALL: [GateId; 11] = [
        Self::G1,
        Self::G2,
        Self::G3,
        Self::G4,
        Self::G5,
        Self::G6,
        Self::G7,
        Self::G8,
        Self::G9,
        Self::G10,
        Self::G11,
    ];
}

/// CVSS 4.0 base metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Metric {
    AV,
    AC,
    AT,
    PR,
    UI,
    VC,
    VI,
    VA,
    SC,
    SI,
    SA,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenQuestion {
    pub id: String,
    pub text: String,
    pub blocks: GateId,
    pub resolution: Option<Resolution>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    pub answer: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cleanup {
    pub verified: bool,
    pub credentials_obtained: bool,
    pub credentials_rotated: bool,
}

impl EvidenceSet {
    /// Parse JSON and validate structure (not the gates: that's `vf-verify`).
    pub fn load(text: &str) -> Result<Self, LoadError> {
        let ev: EvidenceSet = serde_json::from_str(text).map_err(|e| LoadError::Parse(e.to_string()))?;
        ev.validate().map_err(LoadError::Invalid)?;
        Ok(ev)
    }

    pub fn validate(&self) -> Result<(), Issues> {
        let mut is = Issues::default();
        if self.format != FORMAT {
            is.push("format", format!("expected \"{FORMAT}\", got \"{}\"", self.format));
        }
        let r = &self.replay;
        if r.successes > r.attempts {
            is.push("replay.successes", "can't exceed attempts");
        }
        for (name, o) in [
            ("baseline", &self.oracles.baseline),
            ("crossing", &self.oracles.crossing),
            ("negative_control", &self.oracles.negative_control),
        ] {
            if !is_hex64(&o.ledger_ref) {
                is.push(format!("oracles.{name}.ledger_ref"), "must be a 64-hex ledger hash");
            }
        }
        if let Some(x) = &self.impact.exercised
            && !is_hex64(&x.ledger_ref)
        {
            is.push("impact.exercised.ledger_ref", "must be a 64-hex ledger hash");
        }
        let s = &self.impact.subsequent;
        let any_subsequent = [s.confidentiality, s.integrity, s.availability].iter().any(|e| *e != Effect::None);
        if any_subsequent && self.impact.level == ImpactLevel::Observed && !self.impact.exercised_fired() {
            is.push("impact.subsequent", "observed subsequent-system impact needs an exercised oracle that fired");
        }
        for (n, h) in self.ledger_refs.iter().enumerate() {
            if !is_hex64(h) {
                is.push(format!("ledger_refs[{n}]"), "must be a 64-hex ledger hash");
            }
        }
        for (n, s) in self.subtests.iter().enumerate() {
            match (&s.origin, &s.status) {
                (Origin::Library { .. }, SubTestStatus::Rejected { .. }) => {
                    is.push(format!("subtests[{n}].status"), "library sub-tests can't be rejected; use not_run");
                }
                (_, SubTestStatus::Executed { ledger_ref, .. }) if !is_hex64(ledger_ref) => {
                    is.push(format!("subtests[{n}].status.ledger_ref"), "must be a 64-hex ledger hash");
                }
                _ => {}
            }
            if s.kind == SubTestKind::IntentLookup && !matches!(s.limitation.feeds(), Feeds::Gate(GateId::G8)) {
                is.push(format!("subtests[{n}].kind"), "intent_lookup sub-tests can only test G8 (intent) limitations");
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        for (n, q) in self.open_questions.iter().enumerate() {
            if !ids.insert(&q.id) {
                is.push(format!("open_questions[{n}].id"), "duplicate question id");
            }
        }
        is.into_result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOLA: &str = include_str!("../../../docs/specs/examples/evidence.bola-observed.json");
    const MAGIC: &str = include_str!("../../../docs/specs/examples/evidence.magic-link-race.json");

    #[test]
    fn spec_examples_validate() {
        let b = EvidenceSet::load(BOLA).unwrap_or_else(|e| panic!("{e}"));
        assert!(b.candidate.is_object_level());
        let m = EvidenceSet::load(MAGIC).unwrap_or_else(|e| panic!("{e}"));
        assert!(m.candidate.preconditions.iter().any(|c| c.is_victim_secret()));
    }

    #[test]
    fn authority_round_trips_and_orders() {
        let r: Authority = "read:invoice@A".parse().unwrap();
        let w: Authority = "write:invoice@A".parse().unwrap();
        let acct: Authority = "account:A".parse().unwrap();
        assert_eq!(r.to_string(), "read:invoice@A");
        assert!(w.dominates(&r) && !r.dominates(&w));
        assert!(acct.dominates(&w) && acct.dominates(&r));
        assert!(!acct.dominates(&"read:invoice@B".parse().unwrap()));
        assert!(Authority::None.dominates(&Authority::None) && !Authority::None.dominates(&r));
        for bad in ["", "read", "read:invoice", "read:@A", "admin:x", "account:"] {
            assert!(bad.parse::<Authority>().is_err(), "{bad}");
        }
    }

    #[test]
    fn there_is_no_status_code_oracle() {
        let bad = BOLA.replacen("\"kind\": \"canary_present\"", "\"kind\": \"status_code\"", 1);
        assert!(matches!(EvidenceSet::load(&bad), Err(LoadError::Parse(_))));
    }

    #[test]
    fn library_subtests_cannot_be_rejected() {
        let mut ev = EvidenceSet::load(BOLA).unwrap();
        ev.subtests[0].status = SubTestStatus::Rejected { reason: "x".into() };
        assert!(ev.validate().unwrap_err().has_path("subtests[0].status"));
    }
}
