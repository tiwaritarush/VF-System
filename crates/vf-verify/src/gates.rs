//! The gate pipeline G1–G11 (evidence spec §2). `run()` is the only producer of [`Finding`].

use std::collections::BTreeSet;

use serde::Serialize;
use vf_core::evidence::{Authority, Candidate, EvidenceSet, GateId, ImpactLevel, IntentSignal, Limitation};
use vf_core::pcf::ClaimType;
use vf_core::scope::{Environment, Roles, ScopeFile};

use crate::limits::{self, LimitState};
use crate::severity::{Rating, severity};

/// What the gates need from the signed scope. Nothing here comes from a model.
#[derive(Debug, Clone)]
pub struct GateContext {
    pub scope_id: String,
    pub environment: Environment,
    pub excluded_types: BTreeSet<String>,
    pub roles: Roles,
}

impl GateContext {
    pub fn from_scope(scope: &ScopeFile) -> Self {
        Self {
            scope_id: scope.scope.id.clone(),
            environment: scope.scope.environment,
            excluded_types: scope.excluded_types(),
            roles: scope.roles.clone(),
        }
    }
}

/// A verified finding. Private fields, no public constructor, no `Deserialize`: only [`run`] makes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    candidate_id: String,
    claim: String,
    attacker_principal: String,
    rating: Rating,
}

impl Finding {
    pub fn candidate_id(&self) -> &str {
        &self.candidate_id
    }
    pub fn claim(&self) -> &str {
        &self.claim
    }
    pub fn claim_type(&self) -> ClaimType {
        self.rating.claim_type
    }
    pub fn attacker_principal(&self) -> &str {
        &self.attacker_principal
    }
    pub fn rating(&self) -> &Rating {
        &self.rating
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    Finding(Finding),
    /// Inconclusive: stays a lead.
    Lead {
        gate: GateId,
        reason: String,
        blocked_by: Vec<String>,
    },
    /// The boundary held: logged as coverage.
    Refuted {
        reason: String,
    },
    /// Unrealistic attacker.
    Void {
        rule: String,
    },
    /// Out of scope.
    Dropped {
        reason: String,
    },
    DesignQuestion {
        reason: String,
    },
    /// Excluded vulnerability type.
    Note {
        excluded_type: String,
    },
}

impl Outcome {
    pub fn is_finding(&self) -> bool {
        matches!(self, Self::Finding(_))
    }
}

fn lead(gate: GateId, reason: impl Into<String>) -> Outcome {
    Outcome::Lead { gate, reason: reason.into(), blocked_by: Vec::new() }
}

/// An app-derived signal says "unintended": a stricter door denies, or the UI doesn't offer the action.
pub fn has_app_derived_unintended(ev: &EvidenceSet) -> bool {
    ev.intent.iter().any(|s| {
        matches!(s, IntentSignal::StrictestDoor { denied: true, .. } | IntentSignal::UiPolicy { offered: false })
    })
}

/// Run every gate in order. The first failure ends the run.
pub fn run(ev: &EvidenceSet, ctx: &GateContext) -> Outcome {
    if ev.scope_id != ctx.scope_id || ev.environment != ctx.environment {
        return Outcome::Dropped { reason: "evidence doesn't belong to this scope".into() };
    }
    for gate in GateId::ALL {
        let blocked_by = limits::blockers(ev, gate);
        if !blocked_by.is_empty() {
            return Outcome::Lead { gate, reason: "blocked by unresolved questions or sub-tests".into(), blocked_by };
        }
        if let Some(stop) = check(gate, ev, ctx) {
            return stop;
        }
    }
    Outcome::Finding(Finding {
        candidate_id: ev.candidate.id.clone(),
        claim: ev.candidate.claim.clone(),
        attacker_principal: ev.candidate.attacker.principal.clone(),
        rating: severity(ev, ctx),
    })
}

/// One gate. `None` means pass.
fn check(gate: GateId, ev: &EvidenceSet, ctx: &GateContext) -> Option<Outcome> {
    let c = &ev.candidate;
    match gate {
        GateId::G1 => (!(ev.scope_check.all_requests_in_scope && ev.scope_check.classes_allowed)).then(|| {
            Outcome::Dropped { reason: "a request was out of scope or used a class the scope doesn't allow".into() }
        }),
        GateId::G2 => g2_attacker_model(ev),
        GateId::G3 => {
            (!ev.oracles.baseline.fired).then(|| lead(gate, "baseline broken: the owner doesn't see normal behavior"))
        }
        GateId::G4 => (!ev.oracles.crossing.fired)
            .then(|| Outcome::Refuted { reason: "the boundary held: crossing oracle didn't fire".into() }),
        GateId::G5 => ev
            .oracles
            .negative_control
            .fired
            .then(|| lead(gate, "negative control also saw it: may be public; re-run as an anonymous candidate")),
        GateId::G6 => (ev.impact.level == ImpactLevel::BoundaryOnly)
            .then(|| lead(gate, "boundary only: no protected data or action observed")),
        GateId::G7 => {
            let r = &ev.replay;
            (r.clean_session_runs < 2 || r.successes == 0 || r.attempts == 0)
                .then(|| lead(gate, "not reproduced in two clean sessions"))
        }
        GateId::G8 => g8_intent(ev, ctx),
        GateId::G9 => {
            ctx.excluded_types.contains(&c.vuln_type).then(|| Outcome::Note { excluded_type: c.vuln_type.clone() })
        }
        GateId::G10 => {
            let cl = &ev.cleanup;
            (!cl.verified || (cl.credentials_obtained && !cl.credentials_rotated))
                .then(|| lead(gate, "cleanup not verified, or obtained credentials not rotated"))
        }
        GateId::G11 => None,
    }
}

/// The attacker-model checks that need only the candidate (G2 rules 1 and 2). The executor runs this
/// before sending any traffic, so an absurd claim costs zero requests. `run()` applies it again at G2.
pub fn preflight(c: &Candidate) -> Option<Outcome> {
    use vf_core::evidence::Capability as Cap;
    let victim_secret = c.preconditions.iter().find(|p| p.is_victim_secret());
    // Authority the attacker already starts with, from its declared preconditions.
    let start = match (victim_secret, &c.victim) {
        (Some(_), Some(v)) => Authority::Account { principal: v.clone() },
        _ if c.preconditions.contains(&Cap::GrantedWrite) => {
            Authority::Write { resource: c.asset.resource.clone(), owner: c.asset.owner.clone() }
        }
        _ if c.preconditions.contains(&Cap::GrantedRead) => {
            Authority::Read { resource: c.asset.resource.clone(), owner: c.asset.owner.clone() }
        }
        _ => Authority::None,
    };
    if start.dominates(&c.claimed) {
        return Some(Outcome::Void {
            rule: format!("precondition dominance: starting with {start} already gives the claimed {}", c.claimed),
        });
    }
    victim_secret.map(|s| Outcome::Void { rule: format!("victim secret in preconditions: {s:?}") })
}

fn g2_attacker_model(ev: &EvidenceSet) -> Option<Outcome> {
    if let Some(void) = preflight(&ev.candidate) {
        return Some(void);
    }
    if limits::state(ev, Limitation::SameOrganization) == Some(LimitState::Confirmed) {
        return Some(Outcome::Void {
            rule: "attacker model misdeclared: attacker and owner are in the same organization".into(),
        });
    }
    // Lineage, ID reachability and feature state reframe rather than fail; severity() applies them.
    None
}

fn g8_intent(ev: &EvidenceSet, ctx: &GateContext) -> Option<Outcome> {
    let design = |reason: &str| Some(Outcome::DesignQuestion { reason: reason.into() });
    for lim in [Limitation::PublicByDesign, Limitation::DocumentedBehavior, Limitation::SharedWithAttacker] {
        if limits::state(ev, lim) == Some(LimitState::Confirmed) {
            return design(&format!("sub-test confirmed {lim:?}"));
        }
    }
    let lab = ctx.environment == Environment::Lab;
    let says_intended = ev.intent.iter().any(|s| match s {
        IntentSignal::UiPolicy { offered } => *offered,
        IntentSignal::LabGroundTruth { intended } => lab && *intended,
        _ => false,
    });
    if says_intended {
        return design("an app-derived signal (or lab ground truth) says this is intended");
    }
    if has_app_derived_unintended(ev) {
        return None;
    }
    if lab && ev.intent.iter().any(|s| matches!(s, IntentSignal::LabGroundTruth { intended: false })) {
        return None;
    }
    design("no app-derived intent signal: docs-only or no intent evidence")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::severity::{Caveat, severity_rank};
    use vf_core::evidence::{Capability, CredentialUse, Metric, OpenQuestion, Origin, SubTestRecord, SubTestStatus};
    use vf_core::scope::ScopeFile;

    const SCOPE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");
    const BOLA: &str = include_str!("../../../docs/specs/examples/evidence.bola-observed.json");
    const MAGIC: &str = include_str!("../../../docs/specs/examples/evidence.magic-link-race.json");

    fn ctx() -> GateContext {
        GateContext::from_scope(&ScopeFile::load(SCOPE).unwrap())
    }
    fn bola() -> EvidenceSet {
        EvidenceSet::load(BOLA).unwrap()
    }
    fn finding(o: &Outcome) -> &Finding {
        match o {
            Outcome::Finding(f) => f,
            other => panic!("expected a finding, got {other:?}"),
        }
    }
    fn sub_index(ev: &EvidenceSet, lim: Limitation) -> usize {
        ev.subtests.iter().position(|s| s.limitation == lim).unwrap()
    }

    #[test]
    fn spec_example_bola_is_a_finding_with_the_expected_vector() {
        let o = run(&bola(), &ctx());
        let f = finding(&o);
        assert_eq!(f.rating().vector(), "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N");
        assert_eq!(f.claim_type(), ClaimType::AccessViolation);
        assert!(f.rating().caveats.is_empty());
    }

    #[test]
    fn spec_example_magic_link_race_is_void_by_precondition_dominance() {
        let o = run(&EvidenceSet::load(MAGIC).unwrap(), &ctx());
        assert!(matches!(&o, Outcome::Void { rule } if rule.starts_with("precondition dominance")), "{o:?}");
    }

    #[test]
    fn a_victim_secret_voids_even_without_dominance() {
        let mut ev = EvidenceSet::load(MAGIC).unwrap();
        ev.candidate.victim = None;
        assert!(matches!(run(&ev, &ctx()), Outcome::Void { rule } if rule.starts_with("victim secret")));
    }

    #[test]
    fn granted_access_dominates_the_same_claim() {
        let mut ev = bola();
        ev.candidate.preconditions.push(Capability::GrantedRead);
        assert!(matches!(run(&ev, &ctx()), Outcome::Void { .. }));
    }

    #[test]
    fn boundary_only_is_never_a_finding() {
        let mut ev = bola();
        ev.impact.level = ImpactLevel::BoundaryOnly;
        assert!(matches!(run(&ev, &ctx()), Outcome::Lead { gate: GateId::G6, .. }));
    }

    #[test]
    fn crossing_not_fired_is_refuted() {
        let mut ev = bola();
        ev.oracles.crossing.fired = false;
        assert!(matches!(run(&ev, &ctx()), Outcome::Refuted { .. }));
    }

    #[test]
    fn negative_control_firing_keeps_it_a_lead() {
        let mut ev = bola();
        ev.oracles.negative_control.fired = true;
        assert!(matches!(run(&ev, &ctx()), Outcome::Lead { gate: GateId::G5, .. }));
    }

    #[test]
    fn one_clean_session_is_not_enough() {
        let mut ev = bola();
        ev.replay.clean_session_runs = 1;
        assert!(matches!(run(&ev, &ctx()), Outcome::Lead { gate: GateId::G7, .. }));
    }

    #[test]
    fn out_of_scope_is_dropped_and_wrong_scope_too() {
        let mut ev = bola();
        ev.scope_check.all_requests_in_scope = false;
        assert!(matches!(run(&ev, &ctx()), Outcome::Dropped { .. }));
        let mut ev = bola();
        ev.scope_id = "another-scope".into();
        assert!(matches!(run(&ev, &ctx()), Outcome::Dropped { .. }));
    }

    #[test]
    fn id_source_not_run_or_missing_sets_ac_high_with_caveat() {
        let mut ev = bola();
        let i = sub_index(&ev, Limitation::IdSourceUnknown);
        ev.subtests[i].status = SubTestStatus::NotRun { reason: "portal down".into() };
        let o = run(&ev, &ctx());
        let f = finding(&o);
        assert_eq!(f.rating().get(Metric::AC), "H");
        assert!(f.rating().caveats.contains(&Caveat::IdSourceNotDemonstrated));
        ev.subtests.remove(i);
        assert_eq!(finding(&run(&ev, &ctx())).rating().get(Metric::AC), "H", "required and missing = limiting");
    }

    #[test]
    fn same_organization_not_run_blocks_g2() {
        let mut ev = bola();
        let i = sub_index(&ev, Limitation::SameOrganization);
        ev.subtests[i].status = SubTestStatus::NotRun { reason: "x".into() };
        let o = run(&ev, &ctx());
        assert!(
            matches!(&o, Outcome::Lead { gate: GateId::G2, blocked_by, .. } if blocked_by == &["subtest:SameOrganization"]),
            "{o:?}"
        );
    }

    #[test]
    fn same_organization_confirmed_voids() {
        let mut ev = bola();
        let i = sub_index(&ev, Limitation::SameOrganization);
        ev.subtests[i].status =
            SubTestStatus::Executed { result: vf_core::evidence::SubTestResult::Confirmed, ledger_ref: "a".repeat(64) };
        assert!(matches!(run(&ev, &ctx()), Outcome::Void { .. }));
    }

    #[test]
    fn model_subtests_that_did_not_run_have_no_effect() {
        let base = run(&bola(), &ctx());
        for status in [SubTestStatus::NotRun { reason: "x".into() }, SubTestStatus::Rejected { reason: "x".into() }] {
            for lim in Limitation::ALL {
                let mut ev = bola();
                ev.subtests.push(SubTestRecord {
                    id: "model.extra".into(),
                    origin: Origin::Model { name: "m".into(), version: "1".into() },
                    kind: vf_core::evidence::SubTestKind::DslExperiment,
                    limitation: lim,
                    status: status.clone(),
                });
                assert_eq!(run(&ev, &ctx()), base, "{lim:?} {status:?}");
            }
        }
    }

    #[test]
    fn a_library_subtest_not_running_never_makes_the_rating_less_limited() {
        let ctx = ctx();
        let before = severity(&bola(), &ctx);
        for i in 0..bola().subtests.len() {
            let mut ev = bola();
            if matches!(ev.subtests[i].origin, Origin::Library { .. }) {
                ev.subtests[i].status = SubTestStatus::NotRun { reason: "x".into() };
                let after = severity(&ev, &ctx);
                for m in before.metrics.keys() {
                    assert!(
                        severity_rank(*m, after.get(*m)) <= severity_rank(*m, before.get(*m)),
                        "{m:?} got less limited when sub-test {i} didn't run"
                    );
                }
            }
        }
    }

    #[test]
    fn owner_minted_credentials_are_reframed_as_delegated_authority() {
        let mut ev = bola();
        ev.lineage = vec![CredentialUse {
            principal: "B_member".into(),
            principal_role: "member".into(),
            created_by: "principal:B_owner".into(),
            creator_role: "owner".into(),
        }];
        let o = run(&ev, &ctx());
        let f = finding(&o);
        assert_eq!(f.claim_type(), ClaimType::DelegatedAuthority);
        assert_eq!(f.rating().get(Metric::PR), "H");
        assert_eq!(f.rating().caveats[0], Caveat::DelegatedAuthority { creator: "B_owner".into() });
    }

    #[test]
    fn unconfirmed_feature_state_becomes_a_validation_issue_first_in_caveats() {
        let mut ev = bola();
        ev.candidate.control = Some("scoped_keys".into());
        ev.impact.confidentiality = vf_core::evidence::Effect::High;
        let o = run(&ev, &ctx());
        let f = finding(&o);
        assert_eq!(f.claim_type(), ClaimType::ValidationIssue);
        assert_eq!(f.rating().get(Metric::VC), "L", "validation issue caps impact");
        assert!(matches!(f.rating().caveats[0], Caveat::ValidationIssue { .. }));
    }

    #[test]
    fn inferred_impact_is_capped_and_has_no_subsequent_impact() {
        let mut ev = bola();
        ev.impact.level = ImpactLevel::Inferred;
        ev.impact.integrity = vf_core::evidence::Effect::High;
        ev.impact.subsequent.integrity = vf_core::evidence::Effect::High;
        let f = finding(&run(&ev, &ctx())).clone();
        assert_eq!((f.rating().get(Metric::VI), f.rating().get(Metric::SI)), ("L", "N"));
        assert!(f.rating().caveats.contains(&Caveat::InferredImpact));
    }

    #[test]
    fn docs_only_intent_is_a_design_question() {
        let mut ev = bola();
        ev.intent = vec![IntentSignal::Declared { intended: false }];
        assert!(matches!(run(&ev, &ctx()), Outcome::DesignQuestion { .. }));
    }

    #[test]
    fn ui_offering_the_action_is_a_design_question_even_with_a_strict_door() {
        let mut ev = bola();
        ev.intent.push(IntentSignal::UiPolicy { offered: true });
        assert!(matches!(run(&ev, &ctx()), Outcome::DesignQuestion { .. }));
    }

    #[test]
    fn lab_ground_truth_is_a_stand_in_only_in_lab_scopes() {
        let mut ev = bola();
        ev.intent = vec![IntentSignal::LabGroundTruth { intended: false }];
        let f = finding(&run(&ev, &ctx())).clone();
        assert!(f.rating().caveats.contains(&Caveat::LabGroundTruth));

        let mut auth_ctx = ctx();
        auth_ctx.environment = Environment::Authorized;
        ev.environment = Environment::Authorized;
        assert!(matches!(run(&ev, &auth_ctx), Outcome::DesignQuestion { .. }));
    }

    #[test]
    fn excluded_types_become_notes() {
        let mut ev = bola();
        ev.candidate.vuln_type = "version_disclosure".into();
        assert!(matches!(run(&ev, &ctx()), Outcome::Note { .. }));
    }

    #[test]
    fn unrotated_credentials_hold_the_finding() {
        let mut ev = bola();
        ev.cleanup.credentials_obtained = true;
        assert!(matches!(run(&ev, &ctx()), Outcome::Lead { gate: GateId::G10, .. }));
    }

    #[test]
    fn an_open_question_blocks_its_gate_until_resolved() {
        let mut ev = bola();
        ev.open_questions.push(OpenQuestion {
            id: "q1".into(),
            text: "Is the invoice note meant to be shared with partner tenants?".into(),
            blocks: GateId::G8,
            resolution: None,
        });
        assert!(matches!(run(&ev, &ctx()), Outcome::Lead { gate: GateId::G8, .. }));
        ev.open_questions[0].resolution =
            Some(vf_core::evidence::Resolution { answer: "no".into(), source: "API reference, invoices".into() });
        assert!(run(&ev, &ctx()).is_finding());
    }

    #[test]
    fn severity_is_deterministic() {
        let (ev, c) = (bola(), ctx());
        assert_eq!(severity(&ev, &c), severity(&ev, &c));
    }

    #[test]
    fn unreliable_replay_sets_attack_requirements() {
        let mut ev = bola();
        ev.replay.attempts = 50;
        ev.replay.successes = 3;
        let f = finding(&run(&ev, &ctx())).clone();
        assert_eq!(f.rating().get(Metric::AT), "P");
        assert!(matches!(
            f.rating().caveats.last(),
            Some(Caveat::AttackRequirements { successes: 3, attempts: 50, .. })
        ));
    }
}
