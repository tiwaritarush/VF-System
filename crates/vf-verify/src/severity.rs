//! `severity()`: a pure function from evidence to a CVSS 4.0 base vector (evidence spec §4).
//!
//! Each metric takes the most limiting value the evidence can't rule out. No model output is an input.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;
use vf_core::evidence::{AttackerKind, Effect, EvidenceSet, ImpactLevel, Limitation, Metric};
use vf_core::pcf::ClaimType;

use crate::gates::GateContext;
use crate::limits::{self, LimitState};

/// Report caveats. Declaration order is strength order: strongest first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Caveat {
    ValidationIssue { feature: String },
    DelegatedAuthority { creator: String },
    InferredImpact,
    IdSourceNotDemonstrated,
    LabGroundTruth,
    ActiveInteractionRequired,
    AttackRequirements { successes: u32, attempts: u32, timing_window_required: bool },
}

impl fmt::Display for Caveat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValidationIssue { feature } => write!(
                f,
                "Feature \"{feature}\" isn't confirmed enabled: this is silent acceptance / a validation issue, not a control bypass"
            ),
            Self::DelegatedAuthority { creator } => {
                write!(
                    f,
                    "The attacker's credential was created by {creator}: delegated-authority behavior, not a low-privilege escalation"
                )
            }
            Self::InferredImpact => {
                write!(f, "Impact is inferred: the capability was shown, the downstream consequence wasn't exercised")
            }
            Self::IdSourceNotDemonstrated => write!(f, "No demonstrated way for the attacker to learn the object ID"),
            Self::LabGroundTruth => write!(f, "Intent came from lab ground truth (Phase 1 stand-in), not from the app"),
            Self::ActiveInteractionRequired => write!(f, "Requires an active action by the victim"),
            Self::AttackRequirements { successes, attempts, timing_window_required } => {
                write!(f, "Succeeded {successes} of {attempts} attempts")?;
                if *timing_window_required {
                    write!(f, "; needs a timing window")?;
                }
                Ok(())
            }
        }
    }
}

/// The output of `severity()`: a CVSS 4.0 base vector, why each metric got its value, and the caveats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rating {
    pub metrics: BTreeMap<Metric, &'static str>,
    /// The CVSS 4.0 base score of the vector (exact half-up rounding).
    pub score: crate::cvss4::Score4,
    pub decided_by: BTreeMap<Metric, String>,
    pub caveats: Vec<Caveat>,
    pub claim_type: ClaimType,
}

impl Rating {
    pub fn vector(&self) -> String {
        let parts: Vec<String> = self.metrics.iter().map(|(m, v)| format!("{m:?}:{v}")).collect();
        format!("CVSS:4.0/{}", parts.join("/"))
    }

    pub fn get(&self, m: Metric) -> &'static str {
        self.metrics[&m]
    }
}

/// How severe a metric value is, higher = more severe. Used to check that missing evidence only ever
/// makes a rating more limited.
pub fn severity_rank(m: Metric, v: &str) -> u8 {
    let order: &[&str] = match m {
        Metric::AV => &["P", "L", "A", "N"],
        Metric::AC => &["H", "L"],
        Metric::AT => &["P", "N"],
        Metric::PR => &["H", "L", "N"],
        Metric::UI => &["A", "P", "N"],
        _ => &["N", "L", "H"],
    };
    order.iter().position(|x| *x == v).expect("known metric value") as u8
}

/// The claim type and, if reframed for lineage, the creator. Shared by G2 and severity so they agree.
pub fn claim_type(ev: &EvidenceSet, ctx: &GateContext) -> (ClaimType, Option<String>) {
    let delegated = ev
        .lineage
        .iter()
        .find(|c| ctx.roles.outranks(&c.creator_role, &c.principal_role))
        .map(|c| c.creator().unwrap_or(&c.created_by).to_string());
    let validation = ev.candidate.control.is_some() && limits::limiting(ev, Limitation::FeatureNotEnabled);
    let ty = if validation {
        ClaimType::ValidationIssue
    } else if delegated.is_some() {
        ClaimType::DelegatedAuthority
    } else if ev.candidate.control.is_some() {
        ClaimType::ControlBypass
    } else {
        ClaimType::AccessViolation
    };
    (ty, delegated)
}

fn effect(e: Effect, cap_low: bool, zero: bool) -> &'static str {
    match (e, cap_low, zero) {
        (_, _, true) | (Effect::None, _, _) => "N",
        (Effect::High, false, _) => "H",
        _ => "L",
    }
}

/// The severity function. Pure: same EvidenceSet and context, same Rating.
pub fn severity(ev: &EvidenceSet, ctx: &GateContext) -> Rating {
    let mut metrics = BTreeMap::new();
    let mut why = BTreeMap::new();
    let mut caveats = Vec::new();
    let mut set = |m: Metric, v: &'static str, reason: String| {
        metrics.insert(m, v);
        why.insert(m, reason);
    };
    let (claim_type, delegated) = claim_type(ev, ctx);
    let kind = ev.candidate.attacker.kind;

    set(Metric::AV, "N", "web target reached over the network".into());

    match limits::state(ev, Limitation::IdSourceUnknown) {
        Some(LimitState::RuledOut) | None => set(Metric::AC, "L", "object-ID source demonstrated or not needed".into()),
        Some(s) => {
            set(Metric::AC, "H", format!("object-ID source not demonstrated ({s:?})"));
            caveats.push(Caveat::IdSourceNotDemonstrated);
        }
    }

    let r = &ev.replay;
    let reliable = r.attempts > 0 && u64::from(r.successes) * 100 >= u64::from(r.attempts) * 95;
    if reliable && !r.timing_window_required {
        set(Metric::AT, "N", format!("reproduced {} of {} attempts, no timing window", r.successes, r.attempts));
    } else {
        set(
            Metric::AT,
            "P",
            format!("{} of {} attempts, timing window: {}", r.successes, r.attempts, r.timing_window_required),
        );
        caveats.push(Caveat::AttackRequirements {
            successes: r.successes,
            attempts: r.attempts,
            timing_window_required: r.timing_window_required,
        });
    }

    match (&delegated, kind) {
        (Some(creator), _) => {
            set(Metric::PR, "H", format!("credential created by {creator}"));
            caveats.push(Caveat::DelegatedAuthority { creator: creator.clone() });
        }
        (None, AttackerKind::Anonymous | AttackerKind::VictimAssisted) => {
            set(Metric::PR, "N", format!("attacker is {kind:?}"))
        }
        (None, _) => set(Metric::PR, "L", format!("attacker is {kind:?} with an own account")),
    }

    if kind == AttackerKind::VictimAssisted {
        if limits::state(ev, Limitation::ActiveInteractionRequired) == Some(LimitState::RuledOut) {
            set(Metric::UI, "P", "passive victim interaction shown to suffice".into());
        } else {
            set(Metric::UI, "A", "active victim interaction not ruled out".into());
            caveats.push(Caveat::ActiveInteractionRequired);
        }
    } else {
        set(Metric::UI, "N", "no victim interaction".into());
    }

    let inferred = ev.impact.level == ImpactLevel::Inferred;
    if inferred {
        caveats.push(Caveat::InferredImpact);
    }
    let capped = inferred || claim_type == ClaimType::ValidationIssue;
    if claim_type == ClaimType::ValidationIssue {
        caveats.push(Caveat::ValidationIssue { feature: ev.candidate.control.clone().unwrap_or_default() });
    }
    let i = &ev.impact;
    let note = if capped { " (capped: inferred impact or validation issue)" } else { "" };
    for (m, e) in [(Metric::VC, i.confidentiality), (Metric::VI, i.integrity), (Metric::VA, i.availability)] {
        set(m, effect(e, capped, false), format!("observed {e:?}{note}"));
    }
    for (m, e) in [
        (Metric::SC, i.subsequent.confidentiality),
        (Metric::SI, i.subsequent.integrity),
        (Metric::SA, i.subsequent.availability),
    ] {
        // Subsequent-system impact needs the consequence exercised, not just possible.
        let unexercised = !i.exercised_fired();
        let why = if unexercised && e != Effect::None && !capped {
            " (not exercised on that system)".to_string()
        } else {
            note.to_string()
        };
        set(m, effect(e, false, capped || unexercised), format!("subsequent {e:?}{why}"));
    }

    if ctx.environment == vf_core::scope::Environment::Lab
        && ev.intent.iter().any(|s| matches!(s, vf_core::evidence::IntentSignal::LabGroundTruth { intended: false }))
        && !crate::gates::has_app_derived_unintended(ev)
    {
        caveats.push(Caveat::LabGroundTruth);
    }

    caveats.sort();
    caveats.dedup();
    let parts: Vec<String> = metrics.iter().map(|(m, v)| format!("{m:?}:{v}")).collect();
    let score = crate::cvss4::score(&format!("CVSS:4.0/{}", parts.join("/")))
        .expect("severity() only produces valid CVSS 4.0 base vectors");
    Rating { metrics, score, decided_by: why, caveats, claim_type }
}
