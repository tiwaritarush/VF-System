//! Phase 4c exit check (maturity L2 → L3).
//!
//! **L2**: engines on the ranked list, no hand-written tests. With a full budget, the Method Engine finds
//! every planted flaw of a generated app it has never seen, and nothing on its fixed twin.
//!
//! **L3**: plans beat a fixed-order baseline on held-out apps. The Brain learns on training apps (seeds
//! 1–8), from the verifier only. On ten held-out apps (seeds 101–110) with a budget of half the plays,
//! the receding-horizon plan finds more verified findings per request than the same plays in fixed order.

use std::sync::Arc;

use vf_core::scope::ScopeFile;
use vf_exec::{Executor, LabAutoApprove};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_method::{Play, Result as Run, execute_fixed, execute_planned, plays};
use vf_policy::{Approver, Kernel, RequestIntent};
use vf_rank::Ranker;
use vf_recon::{AssetGraph, Options, Recon, Store};

struct NoOne;
impl Approver for NoOne {
    fn approve(&mut self, _: &RequestIntent, _: &str) -> Option<String> {
        None
    }
}

struct App {
    scope: ScopeFile,
    kernel: Kernel,
    client: Client,
    ledger: Ledger,
    graph: AssetGraph,
    plays: Vec<Play>,
    broken: Vec<String>,
}

async fn app(seed: u64, variant: genlab::Variant) -> App {
    let g = genlab::App::generate(seed);
    let broken = g.broken().iter().map(|s| s.to_string()).collect();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let generated = g.clone();
    tokio::spawn(async move { axum::serve(l, genlab::router(generated, variant)).await.unwrap() });
    let scope = ScopeFile::load(&g.scope(port)).unwrap();
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&g.vault()).unwrap())).unwrap();
    let lp = std::env::temp_dir().join(format!("vf-l3-{}-{seed}-{variant:?}-{port}.jsonl", std::process::id()));
    let mut ledger = Ledger::create(&lp).unwrap();
    let db = lp.with_extension("sqlite");
    let _ = std::fs::remove_file(&db);
    let graph = {
        let mut n = NoOne;
        let mut r =
            Recon::new(&mut kernel, &mut client, &mut ledger, &mut n, Store::open(&db).unwrap(), Options::default())
                .unwrap();
        r.run().await.unwrap();
        r.graph.clone()
    };
    let p = plays(&scope, &graph, &format!("genlab-{seed}"));
    App { scope, kernel, client, ledger, graph, plays: p, broken }
}

fn template() -> String {
    let h1 = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lab/twinlab/vf-tests/h1-invoice-bola.vft.toml"
    ))
    .unwrap();
    vf_brain::technique::distill(&h1, "cross-tenant-read").unwrap().0
}

async fn planned(a: &mut App, ranker: &mut Ranker, budget: usize) -> Run {
    let t = template();
    let mut exec = Executor::new(&mut a.kernel, &mut a.client, &mut a.ledger);
    let target = vf_method::Target { scope: &a.scope, graph: &a.graph, template: &t };
    execute_planned(&mut exec, &target, &a.plays, ranker, budget, &mut LabAutoApprove).await
}

async fn fixed(a: &mut App, budget: usize) -> Run {
    let t = template();
    let mut exec = Executor::new(&mut a.kernel, &mut a.client, &mut a.ledger);
    execute_fixed(&mut exec, &a.scope, &t, &a.plays, budget, &mut LabAutoApprove).await
}

#[tokio::test(flavor = "multi_thread")]
async fn plans_beat_fixed_order_on_held_out_apps() {
    // Train: every play on every training app; the ranker learns from the verifier's outcomes only.
    let mut brain = Ranker::default();
    for seed in 1..=8 {
        let mut a = app(seed, genlab::Variant::Vulnerable).await;
        assert_eq!(a.plays.len(), 6, "seed {seed}: one play per resource");
        let r = planned(&mut a, &mut brain, 6).await;
        assert_eq!(r.verified, a.broken.len(), "seed {seed}: with the full budget every planted flaw is found");
    }
    let undocumented = brain.weights.w[&vf_rank::Feature::Undocumented];
    assert!(
        undocumented > 0.3 + 0.5,
        "the Brain learned that undocumented legacy endpoints break more often ({undocumented})"
    );

    // L2 on an app never seen, and its fixed twin.
    let mut fresh = brain.clone();
    let mut a = app(201, genlab::Variant::Vulnerable).await;
    let r = planned(&mut a, &mut fresh, 6).await;
    assert_eq!(r.verified, a.broken.len(), "every planted flaw, no hand-written test");
    let mut twin = app(201, genlab::Variant::Fixed).await;
    let r = planned(&mut twin, &mut brain.clone(), 6).await;
    assert_eq!(r.verified, 0, "nothing on the fixed twin");

    // L3: held-out apps, half the plays' budget each.
    let (mut p_found, mut p_req, mut f_found, mut f_req, mut wins, mut losses) = (0, 0u32, 0, 0u32, 0, 0);
    for seed in 101..=110 {
        let mut a = app(seed, genlab::Variant::Vulnerable).await;
        let p = planned(&mut a, &mut brain.clone(), 3).await;
        let mut b = app(seed, genlab::Variant::Vulnerable).await;
        let f = fixed(&mut b, 3).await;
        eprintln!(
            "seed {seed}: {} broken; plan {}/{} req, fixed order {}/{} req",
            a.broken.len(),
            p.verified,
            p.requests,
            f.verified,
            f.requests
        );
        (p_found, p_req, f_found, f_req) =
            (p_found + p.verified, p_req + p.requests, f_found + f.verified, f_req + f.requests);
        wins += usize::from(p.verified > f.verified);
        losses += usize::from(p.verified < f.verified);
    }
    let (pr, fr) = (p_found as f64 / f64::from(p_req), f_found as f64 / f64::from(f_req));
    eprintln!(
        "plan: {p_found} verified in {p_req} requests ({pr:.4}/req); fixed order: {f_found} in {f_req} ({fr:.4}/req); {wins} wins, {losses} losses"
    );
    assert!(pr > fr && p_found > f_found, "plans beat the fixed-order baseline on held-out apps");
    assert!(wins > losses);
}
