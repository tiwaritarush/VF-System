//! The Method Engine (PLAN §0b ⑤): a **Campaign Plan** of plays, each one boundary (one protected asset,
//! one principal pair), ordered by the Brain's learned value per unit of cost, with a reserve for
//! exploration. It's **receding-horizon**: after every play the outcome goes into the model and the rest
//! is re-planned. Every play goes through the same executor and gates; planning changes what is tried
//! first, never what counts as proof.
//!
//! The baseline it must beat is the fixed order: the same plays, in the order recon found them.

use std::collections::BTreeMap;

use serde::Serialize;
use vf_brain::technique::bind;
use vf_core::scope::ScopeFile;
use vf_exec::{Approver, Executor, RunConfig, RunReport};
use vf_rank::{Outcome, Ranker};
use vf_recon::AssetGraph;
use vf_verify::Outcome as Gate;

/// A play the Brain can run with no model: a Technique Library template bound to this app.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Play {
    /// The protected asset: the weaker door's read-by-id.
    pub asset: String,
    pub binding: BTreeMap<String, String>,
}

/// The cross-tenant-read plays this app offers (one per resource with a weaker and a stricter door).
pub fn plays(scope: &ScopeFile, g: &AssetGraph, app: &str) -> Vec<Play> {
    let origin = scope
        .scope
        .in_rules
        .iter()
        .find_map(|r| r.url.as_deref())
        .and_then(|u| url::Url::parse(u).ok())
        .map(|u| vf_recon::graph::origin_of(&u));
    vf_coverage::techniques::bind_cross_tenant_read(scope, g, app)
        .into_iter()
        .filter_map(|b| {
            let door = scope.door(&b["api"])?;
            let base = url::Url::parse(&door.base).ok()?;
            let collection = b["collection_quoted"].trim_start_matches('"');
            let o = origin.clone().unwrap_or_else(|| vf_recon::graph::origin_of(&base));
            let asset =
                vf_recon::graph::key(&o, "GET", &format!("{}{collection}/{{id}}", base.path().trim_end_matches('/')));
            Some(Play { asset, binding: b })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Planned {
    pub play: Play,
    pub p: f64,
    pub ev: f64,
}

/// The plan: plays by learned EV (P × impact ÷ cost from the Brain's ranker), the last `explore` slots of
/// the first `budget` filled by a Thompson draw instead.
pub fn plan(plays: &[Play], g: &AssetGraph, ranker: &Ranker, budget: usize, explore: usize, seed: u64) -> Vec<Planned> {
    let ranked = ranker.rank(g);
    let by_key: BTreeMap<&str, &vf_rank::Ranked> = ranked.iter().map(|r| (r.key.as_str(), r)).collect();
    let mut out: Vec<Planned> = plays
        .iter()
        .map(|p| {
            let r = by_key.get(p.asset.as_str());
            Planned { play: p.clone(), p: r.map(|r| r.p).unwrap_or(0.0), ev: r.map(|r| r.ev).unwrap_or(0.0) }
        })
        .collect();
    out.sort_by(|a, b| b.ev.total_cmp(&a.ev).then(a.play.asset.cmp(&b.play.asset)));
    if explore > 0 && budget > explore && out.len() > budget {
        let draw = ranker.rank_explore(g, seed);
        let order: BTreeMap<&str, usize> = draw.iter().enumerate().map(|(i, r)| (r.key.as_str(), i)).collect();
        let mut rest = out.split_off(budget - explore);
        rest.sort_by_key(|p| order.get(p.play.asset.as_str()).copied().unwrap_or(usize::MAX));
        out.extend(rest);
    }
    out
}

/// The fixed-order baseline: the same plays as recon found them.
pub fn fixed_order(plays: &[Play]) -> Vec<Play> {
    let mut v = plays.to_vec();
    v.sort_by(|a, b| a.asset.cmp(&b.asset));
    v
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Result {
    pub plays: usize,
    pub verified: usize,
    pub requests: u32,
    pub found: Vec<String>,
}

/// Run one play through the executor and gates.
pub async fn run_play(
    exec: &mut Executor<'_>,
    scope: &ScopeFile,
    template: &str,
    p: &Play,
    approver: &mut dyn Approver,
    n: usize,
) -> (bool, u32) {
    let Ok(text) = bind(template, &p.binding) else { return (false, 0) };
    let Ok(test) = vf_brain::worker::accept_test(&text, scope) else { return (false, 0) };
    let mut cfg = RunConfig { campaign_key: [5; 32], run_nonce: format!("m{n}"), approver, lab_intent: None, ui: None };
    let before = exec.requests();
    let verified = match exec.run(&test, &[], &mut cfg).await {
        Ok(RunReport::Gated { outcome, .. }) => matches!(outcome, Gate::Finding(_)),
        _ => false,
    };
    (verified, exec.requests() - before)
}

/// What a campaign plays against: the app's scope and Asset Graph, and the template its plays bind.
pub struct Target<'a> {
    pub scope: &'a ScopeFile,
    pub graph: &'a AssetGraph,
    pub template: &'a str,
}

/// Execute a plan within `budget` plays, receding-horizon: after each play its outcome goes into the
/// ranker and the remaining plays are re-planned.
pub async fn execute_planned(
    exec: &mut Executor<'_>,
    t: &Target<'_>,
    all: &[Play],
    ranker: &mut Ranker,
    budget: usize,
    approver: &mut dyn Approver,
) -> Result {
    let (scope, g, template) = (t.scope, t.graph, t.template);
    let mut r = Result::default();
    let mut left: Vec<Play> = all.to_vec();
    for n in 0..budget.min(all.len()) {
        let next = plan(&left, g, ranker, budget - n, 1, n as u64 + 17).into_iter().next().map(|p| p.play);
        let Some(p) = next else { break };
        left.retain(|x| x.asset != p.asset);
        let (ok, req) = run_play(exec, scope, template, &p, approver, n).await;
        ranker.observe(g, &p.asset, if ok { Outcome::Verified } else { Outcome::Refuted });
        r.plays += 1;
        r.requests += req;
        if ok {
            r.verified += 1;
            r.found.push(p.asset.clone());
        }
    }
    r
}

/// Execute the fixed-order baseline within `budget` plays.
pub async fn execute_fixed(
    exec: &mut Executor<'_>,
    scope: &ScopeFile,
    template: &str,
    all: &[Play],
    budget: usize,
    approver: &mut dyn Approver,
) -> Result {
    let mut r = Result::default();
    for (n, p) in fixed_order(all).into_iter().take(budget).enumerate() {
        let (ok, req) = run_play(exec, scope, template, &p, approver, 1000 + n).await;
        r.plays += 1;
        r.requests += req;
        if ok {
            r.verified += 1;
            r.found.push(p.asset.clone());
        }
    }
    r
}
