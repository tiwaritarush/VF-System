//! Real third-party tools, built from their pinned commits (`vf fabric build`), in the sandbox against the
//! twin lab: no network but vf's scoped egress proxy, every request through the kernel, every output a lead.
//!
//! Needs Docker and the images: `vf/fabric-relay:dev` and `vf-tools/<tool>:<version>` for httpx, katana,
//! ffuf and gitleaks (built with `vf fabric build lab/fabric/catalog/<tool>.tool.toml --yes`). Skips without
//! them, unless `VF_FABRIC_REAL=1`, when it fails.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use vf_fabric::{LeadKind, Manifest, Options, sandbox};
use vf_ledger::Ledger;

fn catalog(tool: &str) -> Manifest {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../lab/fabric/catalog/{tool}.tool.toml"));
    Manifest::load(&std::fs::read_to_string(p).unwrap()).unwrap()
}

async fn ready(tools: &[&Manifest]) -> bool {
    let need = std::env::var("VF_FABRIC_REAL").is_ok_and(|v| v == "1");
    let images = tools.iter().map(|m| m.tool.image.clone()).chain([sandbox::RELAY_IMAGE.to_string()]);
    for image in images {
        if let Err(e) = sandbox::image_id(&image).await {
            assert!(!need, "VF_FABRIC_REAL=1 but {e}");
            eprintln!("skipping the real-tool sandbox test: {e}");
            return false;
        }
    }
    true
}

fn opts() -> Options {
    let work = std::env::temp_dir().join(format!("vf-fabric-real-{}", std::process::id()));
    Options::new(work, sandbox::RELAY_IMAGE)
}

fn ledger(tag: &str) -> (Ledger, std::path::PathBuf) {
    let p = std::env::temp_dir().join(format!("vf-fabric-real-{tag}-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&p);
    (Ledger::create(&p).unwrap(), p)
}

fn args(pairs: &[(&str, Vec<Value>)]) -> BTreeMap<String, Vec<Value>> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn real_tools_run_sandboxed_against_the_twin_and_yield_leads_only() {
    let (httpx, katana, ffuf, gitleaks) = (catalog("httpx"), catalog("katana"), catalog("ffuf"), catalog("gitleaks"));
    let grype = catalog("grype");
    if !ready(&[&httpx, &katana, &ffuf, &gitleaks, &grype]).await {
        return;
    }
    let port = common::twin().await;
    let (outside, hits) = common::outside().await;
    let scope = common::scope(port);
    let base = format!("http://127.0.0.1:{port}");

    // httpx: probes in-scope URLs through the proxy; an out-of-scope URL never becomes argv.
    let bad = args(&[("target", vec![json!(format!("http://127.0.0.1:{outside}/"))])]);
    assert!(httpx.argv(&bad, &scope).unwrap_err().contains("not in the signed scope"));
    let a = args(&[("target", vec![json!(format!("{base}/docs/roles")), json!(format!("{base}/api/v1/invoices"))])]);
    let (l, lp) = ledger("httpx");
    let r = vf_fabric::run(&httpx, httpx.argv(&a, &scope).unwrap(), scope.clone(), l, &opts()).await.unwrap();
    eprintln!(
        "httpx: exit {:?}, allowed {}, blocked {}, skipped {}, dropped {}, leads {:?}\nstderr: {}",
        r.exit,
        r.allowed,
        r.blocked,
        r.skipped,
        r.dropped,
        r.leads.iter().map(|l| (&l.target, &l.summary)).collect::<Vec<_>>(),
        r.stderr
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    // httpx tries HTTPS first: the scope says http://, so that tunnel is refused (fail closed) and the
    // plain-HTTP probes go through the kernel.
    assert_eq!(r.allowed, 2, "{:?}", r.refused);
    assert!(r.refused.iter().all(|x| x == &format!("127.0.0.1:{port}")), "{:?}", r.refused);
    assert_eq!(r.leads.len(), 2, "{:?}", r.leads);
    assert!(r.leads.iter().all(|l| l.provenance.starts_with("untrusted") && l.target.starts_with(&base)));
    assert!(vf_ledger::verify_file(&lp).unwrap().entries >= 4);

    // katana: crawls the twin; whatever it follows out of scope is refused by the proxy, never reached.
    let a = args(&[("target", vec![json!(format!("{base}/"))]), ("depth", vec![json!(2)])]);
    let (l, _) = ledger("katana");
    let r = vf_fabric::run(&katana, katana.argv(&a, &scope).unwrap(), scope.clone(), l, &opts()).await.unwrap();
    eprintln!(
        "katana: exit {:?}, allowed {}, blocked {}, {} leads, refused {:?}",
        r.exit,
        r.allowed,
        r.blocked,
        r.leads.len(),
        r.refused
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(r.leads.len() >= 3, "the crawler finds the twin's pages: {:?}", r.leads);
    assert!(r.leads.iter().all(|l| l.target.starts_with(&base)), "leads are in scope only");
    assert!(r.leads.iter().all(|l| !l.target.contains("/lab/")), "the scope's out-rule holds");

    // ffuf: content discovery with its baked-in wordlist. A local lab takes 50 req/s; the catalog's 5/s is
    // for real targets.
    let mut ffuf = ffuf;
    ffuf.limits.rate = 50;
    let a = args(&[
        ("rate", vec![json!(50)]),
        ("url", vec![json!(format!("{base}/FUZZ"))]),
        ("wordlist", vec![json!("/wordlists/common.txt")]),
        ("match", vec![json!("200,204,301,302,307,401,403,405")]),
    ]);
    let (l, _) = ledger("ffuf");
    let r = vf_fabric::run(&ffuf, ffuf.argv(&a, &scope).unwrap(), scope.clone(), l, &opts()).await.unwrap();
    eprintln!(
        "ffuf: exit {:?}, allowed {}, blocked {}, leads {:?}",
        r.exit,
        r.allowed,
        r.blocked,
        r.leads.iter().map(|l| &l.target).collect::<Vec<_>>()
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(r.allowed > 100, "every word went through the kernel: {}", r.allowed);
    assert!(!r.leads.is_empty(), "something on the twin answers");
    assert!(r.leads.iter().all(|l| l.target.starts_with(&base)));

    // gitleaks (C0): offline, read-only input, the secret itself never leaves the parser.
    let src = std::env::temp_dir().join(format!("vf-fabric-real-src-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(src.join("app")).unwrap();
    std::fs::write(src.join("app/config.env"), "REGION=eu\nAWS_ACCESS_KEY_ID=AKIAQWERTYUIOPASDFGH\n").unwrap();
    let a = args(&[("source", vec![json!(src.to_str().unwrap())])]);
    let mut o = opts();
    o.input = gitleaks.input(&a).unwrap();
    let (l, _) = ledger("gitleaks");
    let r = vf_fabric::run(&gitleaks, gitleaks.argv(&a, &scope).unwrap(), scope.clone(), l, &o).await.unwrap();
    eprintln!(
        "gitleaks: exit {:?}, leads {:?}",
        r.exit,
        r.leads.iter().map(|l| (&l.target, l.kind)).collect::<Vec<_>>()
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(r.leads.iter().any(|l| l.kind == LeadKind::Secret && l.target.contains("config.env")), "{:?}", r.leads);
    assert!(!serde_json::to_string(&r).unwrap().contains("AKIAQWERTYUIOPASDFGH"), "the secret never leaves the parser");
    assert_eq!((r.allowed, r.blocked), (0, 0), "no network at all");

    // grype (C0): offline, with the vulnerability database baked in at build time; a lockfile pinning an old
    // lodash gives dependency leads, never findings.
    let deps = std::env::temp_dir().join(format!("vf-fabric-real-deps-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&deps);
    std::fs::create_dir_all(&deps).unwrap();
    std::fs::write(
        deps.join("package-lock.json"),
        r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz","integrity":"sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A=="}}}"#,
    )
    .unwrap();
    let a = args(&[("source", vec![json!(deps.to_str().unwrap())])]);
    let mut o = opts();
    o.input = grype.input(&a).unwrap();
    let (l, _) = ledger("grype");
    let r = vf_fabric::run(&grype, grype.argv(&a, &scope).unwrap(), scope.clone(), l, &o).await.unwrap();
    let ids: Vec<&str> = r.leads.iter().map(|l| l.summary.as_str()).collect();
    eprintln!("grype: exit {:?}, {} leads {:?}", r.exit, r.leads.len(), ids);
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(
        r.leads.iter().any(|l| l.summary.contains("GHSA-35jh-r3h4-6jhm") || l.summary.contains("CVE-2021-23337")),
        "{ids:?}"
    );
    assert_eq!((r.allowed, r.blocked), (0, 0), "no network at all");
    let _ = std::fs::remove_dir_all(&deps);

    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing outside the scope was ever reached");
    let _ = std::fs::remove_dir_all(&src);
}
