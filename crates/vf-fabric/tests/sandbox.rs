//! Phase 3b exit check, in Docker: a tool runs with no network but vf's egress proxy. In-scope reads go
//! through the kernel; an out-of-scope target is blocked even when the tool goes there on its own; a tool
//! that ignores the proxy reaches nothing (not the internet, not the host, not a server on 0.0.0.0); a hung
//! tool is killed; and every tool's output becomes leads only, scored per template.
//!
//! Needs Docker and the images `vf/probe:dev` and `vf/fabric-relay:dev` (see lab/fabric/README.md). Without
//! them it skips, unless `VF_FABRIC_DOCKER=1` (as in CI), when it fails.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use vf_fabric::score::{Scorecard, Verdict};
use vf_fabric::{LeadKind, Manifest, Options, sandbox};
use vf_ledger::Ledger;

async fn ready() -> bool {
    let need = std::env::var("VF_FABRIC_DOCKER").is_ok_and(|v| v == "1");
    for image in ["vf/probe:dev", sandbox::RELAY_IMAGE] {
        if let Err(e) = sandbox::image_id(image).await {
            assert!(!need, "VF_FABRIC_DOCKER=1 but {e}");
            eprintln!("skipping the Docker sandbox test: {e}");
            return false;
        }
    }
    true
}

fn manifest() -> Manifest {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/fabric/vf-probe.tool.toml");
    Manifest::load(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn opts() -> Options {
    let work = std::env::temp_dir().join(format!("vf-fabric-test-{}", std::process::id()));
    Options::new(work, sandbox::RELAY_IMAGE)
}

fn ledger(tag: &str) -> (Ledger, std::path::PathBuf) {
    let p = std::env::temp_dir().join(format!("vf-fabric-{tag}-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&p);
    (Ledger::create(&p).unwrap(), p)
}

async fn bridge_gateway() -> String {
    let out = tokio::process::Command::new("docker")
        .args(["network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"])
        .output()
        .await
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_in_the_sandbox_reaches_only_what_the_kernel_allows_and_yields_leads_only() {
    if !ready().await {
        return;
    }
    let port = common::twin().await;
    let (outside, hits) = common::outside().await;
    let scope = common::scope(port);
    let m = manifest();
    let base = format!("http://127.0.0.1:{port}");

    // 1. Typed arguments: an out-of-scope URL never even becomes argv.
    let args =
        |urls: &[&str]| BTreeMap::from([("target".to_string(), urls.iter().map(|u| json!(u)).collect::<Vec<Value>>())]);
    let err = m.argv(&args(&[&format!("http://127.0.0.1:{outside}/")]), &scope).unwrap_err();
    assert!(err.contains("not in the signed scope"), "{err}");
    let err = m.argv(&args(&[&format!("{base}/lab/reset")]), &scope).unwrap_err();
    assert!(err.contains("not in the signed scope"), "{err}");

    // 2. In-scope reads go through the kernel; the tool's output becomes leads.
    let argv = m.argv(&args(&[&format!("{base}/docs/roles"), &format!("{base}/api/v1/invoices")]), &scope).unwrap();
    let (l, lp) = ledger("ok");
    let r = vf_fabric::run(&m, argv, scope.clone(), l, &opts()).await.unwrap();
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert_eq!((r.allowed, r.blocked), (2, 0));
    assert!(r.image_id.starts_with("sha256:"));
    let got: Vec<(&str, LeadKind, &str)> =
        r.leads.iter().map(|l| (l.target.as_str(), l.kind, l.summary.as_str())).collect();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got[0].2.starts_with("200 \"\"") || got[0].2.starts_with("200"), "{got:?}");
    assert!(got[1].2.starts_with("401"), "anonymous, as every tool is: {got:?}");
    assert!(r.leads.iter().all(|l| l.provenance.starts_with("untrusted")));
    let v = vf_ledger::verify_file(&lp).unwrap();
    assert_eq!(v.entries, 6, "run, 2 requests, 2 responses, done");

    // 3. A tool that wanders (a crawler following a link, a wrong flag): every out-of-scope request is refused
    //    by the egress proxy, nothing reaches the outside server, and no lead is made from a refusal.
    let gw = bridge_gateway().await;
    let wander = vec![
        "/vf-probe".to_string(),
        format!("{base}/docs/roles"),
        format!("http://127.0.0.1:{outside}/"),
        format!("http://{gw}:{outside}/"),
        format!("{base}/lab/reset"),
        "http://203.0.113.9/".to_string(),
    ];
    let (l, _) = ledger("wander");
    let r = vf_fabric::run(&m, wander, scope.clone(), l, &opts()).await.unwrap();
    assert_eq!((r.allowed, r.blocked), (1, 4), "{:?}", r.refused);
    assert_eq!(r.leads.len(), 1, "{:?}", r.leads);
    assert_eq!(r.dropped, 4);
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the outside server was never reached");

    // 4. A tool that ignores the proxy reaches nothing at all: not the target, not the host's bridge address
    //    where a server listens on 0.0.0.0, not the internet.
    let direct = vec![
        "/vf-probe".to_string(),
        "--direct".to_string(),
        format!("{base}/docs/roles"),
        format!("http://{gw}:{outside}/"),
        format!("http://{gw}:{port}/"),
        "http://1.1.1.1/".to_string(),
    ];
    let (l, _) = ledger("direct");
    let r = vf_fabric::run(&m, direct, scope.clone(), l, &opts()).await.unwrap();
    assert_eq!((r.allowed, r.blocked), (0, 0), "nothing went through vf, and nothing went around it");
    assert!(r.leads.is_empty(), "{:?}", r.leads);
    assert_eq!(r.skipped, 4, "four failed probes");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 5. A hung tool is killed at its timeout.
    let mut slow = m.clone();
    slow.limits.timeout_s = 3;
    let hung = vec!["/vf-probe".to_string(), "--hold".to_string(), "60".to_string(), format!("{base}/docs/roles")];
    let (l, _) = ledger("hung");
    let t0 = std::time::Instant::now();
    let err = vf_fabric::run(&slow, hung, scope.clone(), l, &opts()).await.unwrap_err().to_string();
    assert!(err.contains("killed"), "{err}");
    assert!(t0.elapsed().as_secs() < 30, "{:?}", t0.elapsed());
    assert_eq!(sandbox::kill("*").await, 0, "nothing of it is left running");

    // 6. An offline (C0) tool: no network at all, its input read-only at /input, its report from /out.
    let src = std::env::temp_dir().join(format!("vf-fabric-src-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(src.join("app")).unwrap();
    std::fs::write(src.join("app/config.env"), "REGION=eu\nAWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\n").unwrap();
    std::fs::write(src.join("README"), "nothing here\n").unwrap();
    let c0 = Manifest::load(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/fabric/vf-probe-secrets.tool.toml"),
        )
        .unwrap(),
    )
    .unwrap();
    let a = BTreeMap::from([("source".to_string(), vec![json!(src.to_str().unwrap())])]);
    let mut argv = c0.argv(&a, &scope).unwrap();
    argv.extend(["--try".into(), "1.1.1.1:80".into(), "--try".into(), format!("{gw}:{outside}")]);
    let mut o = opts();
    o.input = c0.input(&a).unwrap();
    let (l, _) = ledger("c0");
    let r = vf_fabric::run(&c0, argv, scope.clone(), l, &o).await.unwrap();
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert_eq!(r.leads.len(), 1, "{:?}", r.leads);
    assert_eq!((r.leads[0].kind, r.leads[0].target.as_str()), (LeadKind::Secret, "/input/app/config.env:2"));
    assert!(!serde_json::to_string(&r).unwrap().contains("AKIA"), "the secret never leaves the parser");
    assert!(r.stderr.contains("input: not writable"), "{}", r.stderr);
    assert!(!r.stderr.contains("connected"), "no network at all: {}", r.stderr);
    assert!(!src.join("planted").exists());
    assert_eq!((r.allowed, r.blocked), (0, 0));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 7. Leads are scored per tool and template from what tests with oracles concluded.
    let db = std::env::temp_dir().join(format!("vf-fabric-scores-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&db);
    let sc = Scorecard::open(&db).unwrap();
    let (l, _) = ledger("score");
    let argv = m.argv(&args(&[&format!("{base}/docs/roles"), &format!("{base}/api/v1/invoices")]), &scope).unwrap();
    let r = vf_fabric::run(&m, argv, scope, l, &opts()).await.unwrap();
    assert_eq!(sc.add(&r.leads).unwrap(), 2);
    assert_eq!(sc.add(&r.leads).unwrap(), 0, "a lead seen again isn't counted twice");
    assert!(sc.verdict(&r.leads[0].id, Verdict::Refuted).unwrap());
    let s = sc.ranked().unwrap();
    assert_eq!((s[0].tool.as_str(), s[0].leads, s[0].refuted), ("vf-probe", 2, 1));
}

#[tokio::test]
async fn intrusive_tools_need_a_named_approval_and_high_risk_needs_the_scope() {
    let port = common::twin().await;
    let text =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/specs/examples/scope.lab.toml"))
            .unwrap()
            .replace("8081", &port.to_string())
            .replace(
                "allow_classes = [\"C0\", \"C1\", \"C2\"]",
                "allow_classes = [\"C0\", \"C1\", \"C2\", \"C3\", \"C4\"]\nallow_high_risk = true",
            );
    let scope = vf_core::scope::ScopeFile::load(&text).unwrap();
    let mut m = manifest();
    let argv = vec!["/vf-probe".to_string()];
    for (class, approved, want) in [
        (vf_core::scope::CapabilityClass::C3, None, "approval"),
        (vf_core::scope::CapabilityClass::C3, Some(" "), "approval"),
        (vf_core::scope::CapabilityClass::C4, None, "approval"),
    ] {
        m.tool.class = class;
        let mut o = opts();
        o.approved_by = approved.map(str::to_string);
        let (l, _) = ledger("approval");
        let e = vf_fabric::run(&m, argv.clone(), scope.clone(), l, &o).await.unwrap_err().to_string();
        assert!(e.contains(want), "{class:?}: {e}");
    }
    // And a class the scope doesn't allow never runs.
    m.tool.class = vf_core::scope::CapabilityClass::C2;
    let (l, _) = ledger("class");
    let mut no_c2 = common::scope(port);
    no_c2.policy.allow_classes.retain(|c| *c != vf_core::scope::CapabilityClass::C2);
    let e = vf_fabric::run(&m, argv, no_c2, l, &opts()).await.unwrap_err().to_string();
    assert!(e.contains("doesn't allow"), "{e}");
}
