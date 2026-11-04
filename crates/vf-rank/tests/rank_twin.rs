//! Phase 3c exit check (ranking): after recon of the twin lab, the planted-bug assets (`assets.toml`) rank in
//! the top 10% of everything recon found, from signals recon can see without testing anything. Then live
//! learning: verified outcomes move similar assets up, and refuted ones move them down.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use vf_core::scope::ScopeFile;
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::{Approver, Kernel, RequestIntent};
use vf_rank::{Outcome, Ranker};
use vf_recon::{AssetGraph, Options, Recon, Store};

struct NoOne;
impl Approver for NoOne {
    fn approve(&mut self, _: &RequestIntent, _: &str) -> Option<String> {
        None
    }
}

fn lab() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

pub async fn recon(variant: twinlab::Variant) -> (AssetGraph, u16) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(variant)).await.unwrap() });
    let text = std::fs::read_to_string(lab().join("vf-tests/scope.toml")).unwrap().replace("8081", &port.to_string());
    let scope = ScopeFile::load(&text).unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for p in &scope.principal {
        match (&p.auth.vault_ref, &p.auth.login) {
            (Some(r), Some(_)) => {
                vault.push_str(&format!("[credential.\"{r}\"]\nusername = \"{0}\"\npassword = \"pw-{0}\"\n", p.name))
            }
            (Some(r), None) if p.name == "A_key_by_owner" => {
                vault.push_str(&format!("[credential.\"{r}\"]\nbearer = \"vfk_seed_a_owner_minted_member\"\n"))
            }
            (Some(r), None) => vault.push_str(&format!("[credential.\"{r}\"]\nbearer = \"lab-{}\"\n", p.name)),
            _ => {}
        }
    }
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let tag = format!("{}-{:?}-{port}", std::process::id(), variant);
    let lp = std::env::temp_dir().join(format!("vf-rank-{tag}.jsonl"));
    let db = std::env::temp_dir().join(format!("vf-rank-{tag}.sqlite"));
    let _ = std::fs::remove_file(&db);
    let mut ledger = Ledger::create(&lp).unwrap();
    let mut no_one = NoOne;
    let mut r =
        Recon::new(&mut kernel, &mut client, &mut ledger, &mut no_one, Store::open(&db).unwrap(), Options::default())
            .unwrap();
    r.run().await.unwrap();
    (r.graph.clone(), port)
}

/// Ground-truth bug assets as graph keys, with their scenarios.
fn bug_keys(port: u16) -> Vec<(String, String)> {
    let truth: toml::Value = toml::from_str(&std::fs::read_to_string(lab().join("assets.toml")).unwrap()).unwrap();
    truth["asset"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| {
            let bugs = a.get("bug")?.as_array()?.iter().filter_map(|b| b.as_str()).collect::<Vec<_>>().join(",");
            let host = a["host"].as_str().unwrap();
            let origin =
                if host == "main" { format!("http://127.0.0.1:{port}") } else { format!("http://{host}:{port}") };
            Some((format!("{} {origin}{}", a["method"].as_str().unwrap(), a["path"].as_str().unwrap()), bugs))
        })
        .collect()
}

/// The rank (1-based) of the asset whose key has the same shape.
fn rank_of(ranked: &[vf_rank::Ranked], key: &str) -> Option<usize> {
    let want = vf_recon::graph::shape(key);
    ranked.iter().position(|r| vf_recon::graph::shape(&r.key) == want).map(|i| i + 1)
}

#[tokio::test(flavor = "multi_thread")]
async fn planted_bug_assets_rank_in_the_top_ten_percent() {
    let (g, port) = recon(twinlab::Variant::Vulnerable).await;
    let ranker = Ranker::default();
    let ranked = ranker.rank(&g);
    let n = ranked.len();
    let cutoff = n.div_ceil(10);
    for (i, r) in ranked.iter().take(25).enumerate() {
        eprintln!("{:>3} {:.4} {} {:?}", i + 1, r.ev, r.key, r.features);
    }
    let bugs = bug_keys(port);
    let mut report = Vec::new();
    for (k, s) in &bugs {
        report.push((s.clone(), rank_of(&ranked, k)));
    }
    eprintln!("{n} assets, top 10% = {cutoff}: {report:?}");
    for (s, r) in &report {
        let r = r.unwrap_or_else(|| panic!("{s} not in the graph"));
        assert!(r <= cutoff, "{s} ranked {r} of {n} (top 10% is {cutoff})");
    }
    // Every page, static file and document ranks below every API endpoint.
    let first_content = ranked.iter().position(|r| r.features.contains(&vf_rank::Feature::Content)).unwrap();
    assert!(ranked[first_content..].iter().all(|r| r.features.contains(&vf_rank::Feature::Content)));

    // Live: a verified finding on one older-version object endpoint lifts the other ones that share its
    // signals; refuted outcomes on the credential-resource writes push those down.
    let mut live = Ranker::default();
    let p_before = |r: &Ranker, k: &str| r.rank(&g).iter().find(|x| x.key == k).map(|x| x.p).unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let (h1, h2) = (format!("GET {base}/api/v1/invoices/{{id}}"), format!("DELETE {base}/api/v1/projects/{{id}}"));
    let h2_before = p_before(&live, &h2);
    live.observe(&g, &h1, Outcome::Verified);
    assert!(p_before(&live, &h2) > h2_before, "a verified older-version bug raises the other older-version endpoint");
    let hook = format!("PUT {base}/api/v1/webhooks/{{id}}/secret");
    let hook_before = p_before(&live, &hook);
    for k in [format!("PUT {base}/api/v1/webhooks/{{id}}"), format!("POST {base}/api/v1/webhooks/{{id}}/ping")] {
        live.observe(&g, &k, Outcome::Refuted);
    }
    assert!(p_before(&live, &hook) < hook_before, "refuted siblings lower it");
    assert_eq!(live.weights.observations, 3);

    // Exploration: Thompson draws are reproducible per seed, and across draws the low-EV API surface
    // still reaches the top of the list sometimes.
    let a = ranker.rank_explore(&g, 7).iter().map(|r| r.key.clone()).collect::<Vec<_>>();
    let b = ranker.rank_explore(&g, 7).iter().map(|r| r.key.clone()).collect::<Vec<_>>();
    assert_eq!(a, b);
    let top_ev: std::collections::BTreeSet<String> = ranked.iter().take(cutoff).map(|r| r.key.clone()).collect();
    let explored: std::collections::BTreeSet<String> =
        (0..50).flat_map(|seed| ranker.rank_explore(&g, seed).into_iter().take(cutoff).map(|r| r.key)).collect();
    let newcomers = explored.difference(&top_ev).count();
    assert!(newcomers >= 3, "exploration reaches beyond the EV top {cutoff}: {newcomers}");
    assert!(explored.iter().all(|k| !g.assets[k].template.starts_with("/help/")), "but not into help pages");
}
