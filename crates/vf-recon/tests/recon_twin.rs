//! Phase 3c exit check (recall): recon finds ≥ 95% of the twin lab's planted assets (`lab/twinlab/assets.toml`:
//! API endpoints, pages, static files and subdomains) with nothing but the signed scope, through the kernel;
//! it resumes after an interruption without starting over; and a second pass over an unchanged app diffs
//! empty.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use vf_core::scope::ScopeFile;
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::{Approver, Kernel, RequestIntent};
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

async fn twin() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap() });
    port
}

fn setup(port: u16) -> (Kernel, Client, ScopeFile) {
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
    let client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    (kernel, client, scope)
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vf-recon-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// (found, total, misses) against the ground truth.
fn recall(g: &AssetGraph, port: u16) -> (usize, usize, Vec<String>) {
    let truth: toml::Value = toml::from_str(&std::fs::read_to_string(lab().join("assets.toml")).unwrap()).unwrap();
    let mut misses = Vec::new();
    let assets = truth["asset"].as_array().unwrap();
    for a in assets {
        let host = a["host"].as_str().unwrap();
        let origin = if host == "main" { format!("http://127.0.0.1:{port}") } else { format!("http://{host}:{port}") };
        let (method, shape) = (a["method"].as_str().unwrap(), vf_recon::graph::shape(a["path"].as_str().unwrap()));
        if !g.assets.values().any(|x| x.origin == origin && x.method == method && x.shape() == shape) {
            misses.push(format!("{method} {origin}{shape}"));
        }
    }
    (assets.len() - misses.len(), assets.len(), misses)
}

#[tokio::test(flavor = "multi_thread")]
async fn recon_finds_the_planted_surface_resumes_and_watches_for_change() {
    let port = twin().await;
    let (mut kernel, mut client, scope) = setup(port);
    let lp = tmp("ledger.jsonl");
    let mut ledger = Ledger::create(&lp).unwrap();
    let db = tmp("recon.sqlite");
    let mut no_one = NoOne;

    // An interrupted run: 40 requests, then the process "dies".
    {
        let store = Store::open(&db).unwrap();
        let opts = Options { max_requests: 40, ..Options::default() };
        let mut r = Recon::new(&mut kernel, &mut client, &mut ledger, &mut no_one, store, opts).unwrap();
        let s = r.run().await.unwrap();
        assert_eq!(s.requests, 40);
    }
    // Resumed from the checkpoint: it continues, it doesn't start over.
    let store = Store::open(&db).unwrap();
    let mut r = Recon::new(&mut kernel, &mut client, &mut ledger, &mut no_one, store, Options::default()).unwrap();
    let s = r.run().await.unwrap();
    let g = r.graph.clone();
    let mut per: std::collections::BTreeMap<(String, vf_recon::Kind), usize> = Default::default();
    for a in g.assets.values() {
        *per.entry((a.origin.clone(), a.kind)).or_default() += 1;
    }
    eprintln!("per origin: {per:?}");
    let (found, total, misses) = recall(&g, port);
    eprintln!(
        "recon: {} hosts, {} assets, {} requests; recall {found}/{total}; missed {misses:?}",
        s.hosts, s.assets, s.requests
    );
    assert!(found * 100 >= total * 95, "recall {found}/{total}: missed {misses:#?}");
    assert!(s.requests < 600, "{} requests", s.requests);

    // Every in-scope subdomain is its own host; each was reached and fingerprinted.
    for h in ["status", "admin", "docs", "api"] {
        let o = format!("http://{h}.twin.localhost:{port}");
        assert!(g.hosts.get(&o).is_some_and(|x| x.alive), "{o}: {:?}", g.hosts.keys());
    }
    assert!(g.hosts[&format!("http://127.0.0.1:{port}")].components.iter().any(|c| c.starts_with("lodash 4.17.15")));
    // What the app's own documents say is kept: methods and body fields from the bundle, the OpenAPI
    // document's coverage, robots.txt's exclusions, and what each principal's reads return.
    let a = |k: &str| g.assets.get(k).unwrap_or_else(|| panic!("{k}"));
    let base = format!("http://127.0.0.1:{port}");
    assert!(a(&format!("POST {base}/api/v1/keys")).params.contains("role_id"));
    assert!(a(&format!("GET {base}/api/v2/invoices/{{id}}")).documented);
    assert!(a(&format!("GET {base}/api/v1/export/projects")).robots_disallowed);
    assert!(a(&format!("GET {base}/api/v1/webhooks")).response_fields.contains("signing_secret"));
    assert_eq!(a(&format!("GET {base}/api/v1/activity")).kind, vf_recon::Kind::Stream);
    // Nothing outside the scope was requested: the ledger's requests are all in scope.
    let text = std::fs::read_to_string(&lp).unwrap();
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["kind"] == "request" {
            let u = url::Url::parse(v["body"]["url"].as_str().unwrap()).unwrap();
            assert!(scope.is_in_scope(&u), "{u}");
            assert!(!u.path().starts_with("/lab/"), "{u}");
        }
    }
    vf_ledger::verify_file(&lp).unwrap();

    // Change watch: the same app again, nothing new.
    r.store.rearm().unwrap();
    let again = r.run().await.unwrap();
    assert!(again.diff.as_ref().is_some_and(|d| d.is_empty()), "{:?}", again.diff);
    assert_eq!(r.store.snapshots().unwrap().len(), 3);
}
