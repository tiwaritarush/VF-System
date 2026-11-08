//! Plays (PLAN §0c "One boundary per play"): exactly **one protected asset + one principal pair** (plus the
//! doors being compared). Breadth comes from running many plays across the ledger, never from one play
//! spreading across many surfaces. Each Tier 2+ play passes R2 before it's scheduled.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vf_core::scope::{AttackerRole, FeatureState, Principal, ScopeFile};
use vf_rank::{Feature, Ranked};
use vf_recon::AssetGraph;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    /// Another tenant's principal against the victim's object.
    CrossTenant,
    /// A lower-privilege member of the same tenant against a higher one's object or function.
    Privilege,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayState {
    Ready,
    /// R2 failed; the readiness requests say what's missing.
    Blocked,
    Running,
    Done,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Play {
    pub id: String,
    /// The one protected asset (a graph key).
    pub asset: String,
    pub entry: String,
    pub boundary: Boundary,
    pub attacker: Option<String>,
    pub victim: Option<String>,
    /// Other doors to the same resource, to compare with.
    pub doors: Vec<String>,
    pub ev: f64,
    pub budget: u32,
    pub state: PlayState,
    /// What R2 found missing, as requests to a person.
    pub readiness: Vec<String>,
    pub outcome: Option<String>,
    /// Why it was proposed (a ranked asset, or a lead's sibling).
    pub reason: String,
}

fn id(asset: &str, boundary: Boundary) -> String {
    hex::encode(Sha256::digest(format!("{asset}\u{1f}{boundary:?}").as_bytes()))[..12].to_string()
}

fn with_role(scope: &ScopeFile, r: AttackerRole) -> impl Iterator<Item = &Principal> {
    scope.principal.iter().filter(move |p| p.attacker_roles.contains(&r))
}

/// A principal pair for a boundary: the attacker and a victim it isn't.
pub fn pair(scope: &ScopeFile, b: Boundary) -> (Option<String>, Option<String>) {
    let victims: Vec<&Principal> = with_role(scope, AttackerRole::Victim).collect();
    match b {
        Boundary::CrossTenant => {
            for a in with_role(scope, AttackerRole::OtherTenant) {
                if let Some(v) = victims.iter().find(|v| v.tenant != a.tenant && v.tenant != "none") {
                    return (Some(a.name.clone()), Some(v.name.clone()));
                }
            }
            (None, victims.first().map(|v| v.name.clone()))
        }
        Boundary::Privilege => {
            let order = &scope.roles.order;
            let rank = |r: &str| order.iter().position(|x| x == r).unwrap_or(usize::MAX);
            for a in with_role(scope, AttackerRole::LowPrivilegeMember) {
                if let Some(v) = victims
                    .iter()
                    .filter(|v| v.tenant == a.tenant && rank(&v.role) < rank(&a.role))
                    .min_by_key(|v| rank(&v.role))
                {
                    return (Some(a.name.clone()), Some(v.name.clone()));
                }
            }
            (None, victims.first().map(|v| v.name.clone()))
        }
    }
}

/// The boundary a ranked asset puts at risk: an object read is a tenant boundary; a write, a self-update or
/// privilege fields are a privilege boundary.
pub fn boundary_for(r: &Ranked) -> Option<Boundary> {
    let f = |x: Feature| r.features.contains(&x);
    if f(Feature::Content) || !f(Feature::Api) || f(Feature::AuthFlow) {
        return None;
    }
    if f(Feature::SelfUpdate)
        || f(Feature::PrivilegeFields)
        || f(Feature::Destructive)
        || (f(Feature::Write) && !f(Feature::ObjectInPath))
    {
        return Some(Boundary::Privilege);
    }
    if f(Feature::ObjectInPath)
        || f(Feature::SecretFields)
        || f(Feature::Bulk)
        || f(Feature::Stream)
        || f(Feature::Write)
    {
        return Some(Boundary::CrossTenant);
    }
    None
}

/// Resource name stem (`invoices` → `invoice`).
fn stem(s: &str) -> String {
    s.trim_end_matches('s').to_ascii_lowercase()
}

/// R2, for one play (PLAN §0c "Readiness"): contract pre-read done for its surface, its principal pair
/// exists, the feature state of the control it tests is confirmed, the infrastructure it needs exists.
pub fn r2(scope: &ScopeFile, g: &AssetGraph, p: &mut Play) {
    let mut missing = Vec::new();
    let origin = g.assets.get(&p.asset).map(|a| a.origin.clone()).unwrap_or_default();
    let template = g.assets.get(&p.asset).map(|a| a.template.clone()).unwrap_or_default();
    match &scope.documentation {
        Some(d) if !d.reviewed.is_empty() => {}
        _ => missing.push(format!(
            "contract pre-read: read the product docs and role semantics for {origin} and record them under [documentation] in the scope"
        )),
    }
    match (&p.attacker, &p.victim, p.boundary) {
        (Some(_), Some(_), _) => {}
        (None, _, Boundary::CrossTenant) => {
            let t = p.victim.as_ref().and_then(|v| scope.principal(v)).map(|v| v.tenant.clone()).unwrap_or_else(|| "A".into());
            missing.push(format!("need a member of a tenant other than {t} (attacker role other_tenant) for {}", p.asset));
        }
        (None, _, Boundary::Privilege) => missing.push(format!(
            "need a low-privilege member (attacker role low_privilege_member) in the same tenant as a higher-role victim, for {}",
            p.asset
        )),
        (_, None, _) => missing.push("need a victim principal (attacker role victim) that owns test data".into()),
    }
    // A feature whose name shares the resource's stem is the control under test: its state must be known.
    let segs: BTreeSet<String> =
        template.split('/').filter(|s| !s.is_empty() && !s.starts_with('{')).map(stem).collect();
    for acct in &scope.account {
        let victim_tenant = p.victim.as_ref().and_then(|v| scope.principal(v)).map(|v| v.tenant.clone());
        if victim_tenant.as_deref() != Some(acct.tenant.as_str()) {
            continue;
        }
        for (name, state) in &acct.features {
            let related = name.split('_').any(|w| segs.contains(&stem(w)));
            if related && *state == FeatureState::Unknown {
                missing.push(format!(
                    "confirm whether {name} is enabled for tenant {} (it's the control {} tests)",
                    acct.tenant, p.asset
                ));
            }
        }
    }
    let needs_infra =
        segs.iter().any(|s| ["webhook", "callback", "notification", "email", "integration"].contains(&s.as_str()));
    if needs_infra && scope.infrastructure.is_none() {
        missing.push(format!(
            "{} needs vf's own listener (callbacks, webhook receiver): add [infrastructure] to the scope",
            p.asset
        ));
    }
    p.state = if missing.is_empty() { PlayState::Ready } else { PlayState::Blocked };
    p.readiness = missing;
}

/// One play per ranked asset that has a boundary at risk, in rank order, with R2 applied.
pub fn plan(
    scope: &ScopeFile,
    g: &AssetGraph,
    ranked: &[Ranked],
    entry_of: impl Fn(&str) -> Option<String>,
) -> Vec<Play> {
    let mut out = Vec::new();
    for r in ranked {
        let Some(b) = boundary_for(r) else { continue };
        let Some(a) = g.assets.get(&r.key) else { continue };
        let (attacker, victim) = pair(scope, b);
        let resource = a.template.split('/').rfind(|s| !s.is_empty() && !s.starts_with('{')).map(stem);
        let doors: Vec<String> = g
            .assets
            .values()
            .filter(|x| {
                x.key() != r.key
                    && x.origin == a.origin
                    && x.method == a.method
                    && x.template.split('/').rfind(|s| !s.is_empty() && !s.starts_with('{')).map(stem) == resource
            })
            .map(|x| x.key())
            .collect();
        let mut p = Play {
            id: id(&r.key, b),
            asset: r.key.clone(),
            entry: entry_of(&a.origin).unwrap_or_default(),
            boundary: b,
            attacker,
            victim,
            doors,
            ev: r.ev,
            budget: 40,
            state: PlayState::Ready,
            readiness: vec![],
            outcome: None,
            reason: format!("ranked: EV {:.3}", r.ev),
        };
        r2(scope, g, &mut p);
        out.push(p);
    }
    out
}
