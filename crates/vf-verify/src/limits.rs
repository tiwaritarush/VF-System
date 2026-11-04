//! Sub-test limitations: which are required, and what each one's effective state is (ADR 0002).

use std::collections::BTreeSet;

use vf_core::evidence::{
    AttackerKind, EvidenceSet, Feeds, GateId, LibraryVersion, Limitation, Origin, SubTestResult, SubTestStatus,
};

/// The effective state of one limitation after applying the rule for sub-tests that didn't run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitState {
    /// An executed sub-test confirmed it.
    Confirmed,
    /// An executed sub-test ruled it out, and none confirmed it.
    RuledOut,
    /// A library sub-test for it didn't run, or it's required and missing. Gate inputs block;
    /// severity and claim-type inputs take the most limiting value.
    Unknown,
}

/// Library sub-tests the candidate must have, by library version (evidence spec §3).
pub fn required(ev: &EvidenceSet) -> BTreeSet<Limitation> {
    let c = &ev.candidate;
    let mut req = BTreeSet::new();
    if c.is_object_level() {
        req.insert(Limitation::IdSourceUnknown);
    }
    if c.attacker.kind == AttackerKind::OtherTenant {
        req.insert(Limitation::SameOrganization);
    }
    if c.control.is_some() {
        req.insert(Limitation::FeatureNotEnabled);
    }
    if ev.subtest_library >= LibraryVersion::V1 {
        if c.is_object_level() {
            req.insert(Limitation::PublicByDesign);
            req.insert(Limitation::SharedWithAttacker);
        }
        req.insert(Limitation::DocumentedBehavior);
        if c.attacker.kind == AttackerKind::VictimAssisted {
            req.insert(Limitation::ActiveInteractionRequired);
        }
    }
    req
}

/// Effective state of `lim`, or `None` if nothing about it has any effect.
///
/// - Executed results apply whatever their origin; if executed results disagree, `Confirmed` wins.
/// - A library sub-test that didn't run, or a required one that's missing, is `Unknown`.
/// - A model sub-test that didn't run or was rejected has no effect at all.
pub fn state(ev: &EvidenceSet, lim: Limitation) -> Option<LimitState> {
    let records: Vec<_> = ev.subtests.iter().filter(|s| s.limitation == lim).collect();
    let executed = |r: SubTestResult| {
        records.iter().any(|s| matches!(s.status, SubTestStatus::Executed { result, .. } if result == r))
    };
    if executed(SubTestResult::Confirmed) {
        return Some(LimitState::Confirmed);
    }
    if executed(SubTestResult::RuledOut) {
        return Some(LimitState::RuledOut);
    }
    let library_not_run = records
        .iter()
        .any(|s| matches!(s.origin, Origin::Library { .. }) && matches!(s.status, SubTestStatus::NotRun { .. }));
    if library_not_run || required(ev).contains(&lim) {
        return Some(LimitState::Unknown);
    }
    None
}

/// True if the limitation is confirmed or can't be ruled out. Used for severity and claim-type inputs.
pub fn limiting(ev: &EvidenceSet, lim: Limitation) -> bool {
    matches!(state(ev, lim), Some(LimitState::Confirmed | LimitState::Unknown))
}

/// What blocks `gate` before it runs: unresolved Open Questions for it, and library sub-tests
/// feeding it that didn't run.
pub fn blockers(ev: &EvidenceSet, gate: GateId) -> Vec<String> {
    let mut out: Vec<String> = ev
        .open_questions
        .iter()
        .filter(|q| q.blocks == gate && q.resolution.is_none())
        .map(|q| format!("question:{}", q.id))
        .collect();
    for lim in Limitation::ALL {
        if lim.feeds() == Feeds::Gate(gate) && state(ev, lim) == Some(LimitState::Unknown) {
            out.push(format!("subtest:{lim:?}"));
        }
    }
    out
}
