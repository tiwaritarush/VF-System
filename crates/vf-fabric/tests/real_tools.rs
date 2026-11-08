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

/// A lockfile pinning lodash 4.17.15 (the version the twin's bundle carries), for the offline scanners.
fn old_lodash(tag: &str) -> std::path::PathBuf {
    let deps = std::env::temp_dir().join(format!("vf-fabric-real-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&deps);
    std::fs::create_dir_all(&deps).unwrap();
    std::fs::write(
        deps.join("package-lock.json"),
        r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz","integrity":"sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A=="}}}"#,
    )
    .unwrap();
    deps
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_scanners_find_the_old_lodash_with_no_network() {
    let (trivy, osv, trufflehog) = (catalog("trivy"), catalog("osv-scanner"), catalog("trufflehog"));
    if !ready(&[&trivy, &osv, &trufflehog]).await {
        return;
    }
    let scope = common::scope(8081);

    // trivy and osv-scanner (C0): offline, with the databases baked in at build time; no network at all.
    for scanner in [&trivy, &osv] {
        let deps = old_lodash(&scanner.tool.name);
        let a = args(&[("source", vec![json!(deps.to_str().unwrap())])]);
        let mut o = opts();
        o.input = scanner.input(&a).unwrap();
        let (l, _) = ledger(&scanner.tool.name);
        let r = vf_fabric::run(scanner, scanner.argv(&a, &scope).unwrap(), scope.clone(), l, &o).await.unwrap();
        let ids: Vec<&str> = r.leads.iter().map(|l| l.summary.as_str()).collect();
        eprintln!("{}: exit {:?}, {} leads {:?}\nstderr: {}", scanner.tool.name, r.exit, r.leads.len(), ids, r.stderr);
        assert!(matches!(r.exit, Some(0 | 1)), "{} failed: {}", scanner.tool.name, r.stderr);
        assert!(
            ids.iter().any(|s| s.contains("CVE-2021-23337") || s.contains("GHSA-35jh-r3h4-6jhm")),
            "{}: lodash 4.17.15's command-injection advisory: {ids:?}",
            scanner.tool.name
        );
        assert!(r.leads.iter().all(|l| l.kind == LeadKind::CodeIssue), "{:?}", r.leads);
        assert_eq!((r.allowed, r.blocked), (0, 0), "no network at all");
        let _ = std::fs::remove_dir_all(&deps);
    }

    // trufflehog (C0): verification off (it would call AWS), read-only input, the secret never leaves the parser.
    let src = std::env::temp_dir().join(format!("vf-fabric-real-th-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(src.join("deploy")).unwrap();
    let (key_id, secret) = ("AKIAZ3MEXQ7TLW4VNB2K", "q8Vt2LmZx9Rk4Wp7Ns1Jd6Hf3Yc5Gb0Ua2Ee8TiQ");
    std::fs::write(
        src.join("deploy/aws.env"),
        format!("AWS_ACCESS_KEY_ID={key_id}\nAWS_SECRET_ACCESS_KEY={secret}\nAWS_REGION=eu-west-1\n"),
    )
    .unwrap();
    let a = args(&[("source", vec![json!(src.to_str().unwrap())])]);
    let mut o = opts();
    o.input = trufflehog.input(&a).unwrap();
    let (l, _) = ledger("trufflehog");
    let r = vf_fabric::run(&trufflehog, trufflehog.argv(&a, &scope).unwrap(), scope.clone(), l, &o).await.unwrap();
    eprintln!(
        "trufflehog: exit {:?}, leads {:?}\nstderr: {}",
        r.exit,
        r.leads.iter().map(|l| (&l.target, l.kind, &l.summary)).collect::<Vec<_>>(),
        r.stderr.chars().take(1500).collect::<String>()
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(r.leads.iter().any(|l| l.kind == LeadKind::Secret && l.target.contains("aws.env")), "{:?}", r.leads);
    let all = serde_json::to_string(&r).unwrap();
    assert!(!all.contains(secret) && !all.contains(key_id), "the secret never leaves the parser");
    assert_eq!((r.allowed, r.blocked), (0, 0), "no network at all");
    let _ = std::fs::remove_dir_all(&src);
}

#[tokio::test(flavor = "multi_thread")]
async fn active_scanners_reach_the_twin_only_through_the_kernel() {
    let (nuclei, ferox, x8) = (catalog("nuclei"), catalog("feroxbuster"), catalog("x8"));
    if !ready(&[&nuclei, &ferox, &x8]).await {
        return;
    }
    let port = common::twin().await;
    let (_, hits) = common::outside().await;
    let scope = common::scope(port);
    let base = format!("http://127.0.0.1:{port}");

    // nuclei (C2): safe templates only, at the twin through the proxy. A lab test narrows the templates to
    // Apache's technology checks (the twin's bundle is served with `Server: Apache/2.4.49`) and raises the
    // rate on a copy of the manifest; the catalog's limits are for real targets.
    let mut nuclei = nuclei;
    nuclei.limits.rate = 20;
    let at = nuclei.tool.fixed.iter().position(|a| a == "/nuclei-templates/http").expect("template dir");
    nuclei.tool.fixed[at] = "/nuclei-templates/http/technologies/apache".into();
    let a = args(&[
        ("target", vec![json!(format!("{base}/static/app.js"))]),
        ("severity", vec![json!("info,low,medium,high,critical")]),
        ("rate", vec![json!(20)]),
    ]);
    let (l, lp) = ledger("nuclei");
    let r = vf_fabric::run(&nuclei, nuclei.argv(&a, &scope).unwrap(), scope.clone(), l, &opts()).await.unwrap();
    eprintln!(
        "nuclei: exit {:?}, allowed {}, blocked {}, leads {:?}\nstderr: {}",
        r.exit,
        r.allowed,
        r.blocked,
        r.leads.iter().map(|l| (&l.target, &l.summary)).collect::<Vec<_>>(),
        r.stderr.chars().take(2000).collect::<String>()
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(r.allowed > 10, "every template's request went through the kernel: {}", r.allowed);
    assert!(
        r.leads.iter().any(|l| l.summary.to_ascii_lowercase().contains("apache")),
        "the Server header is a lead: {:?}",
        r.leads
    );
    assert!(r.leads.iter().all(|l| l.target.starts_with(&base) && l.provenance.starts_with("untrusted")));
    assert!(vf_ledger::verify_file(&lp).unwrap().entries >= r.allowed as u64);

    // feroxbuster (C2): recursive content discovery with its baked-in wordlist, one level deep.
    let mut ferox = ferox;
    ferox.limits.rate = 50;
    let a = args(&[
        ("url", vec![json!(format!("{base}/"))]),
        ("wordlist", vec![json!("/wordlists/common.txt")]),
        ("depth", vec![json!(1)]),
        ("rate", vec![json!(50)]),
    ]);
    let (l, _) = ledger("feroxbuster");
    let r = vf_fabric::run(&ferox, ferox.argv(&a, &scope).unwrap(), scope.clone(), l, &opts()).await.unwrap();
    eprintln!(
        "feroxbuster: exit {:?}, allowed {}, blocked {}, leads {:?}\nstderr: {}",
        r.exit,
        r.allowed,
        r.blocked,
        r.leads.iter().map(|l| &l.target).collect::<Vec<_>>(),
        r.stderr.chars().take(2000).collect::<String>()
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(r.allowed > 100, "every word went through the kernel: {}", r.allowed);
    assert!(!r.leads.is_empty(), "something on the twin answers");
    assert!(r.leads.iter().all(|l| l.target.starts_with(&base)), "leads are in scope only");
    assert!(r.leads.iter().all(|l| !l.target.contains("/lab/")), "the scope's out-rule holds");

    // x8 (C2): hidden-parameter discovery on a page of the twin. Whatever it finds is a lead; what matters
    // here is that its batched requests all go through the kernel and nothing leaves the scope.
    let mut x8 = x8;
    x8.limits.rate = 50;
    let a = args(&[("target", vec![json!(format!("{base}/docs/roles"))])]);
    let (l, lp) = ledger("x8");
    let r = vf_fabric::run(&x8, x8.argv(&a, &scope).unwrap(), scope.clone(), l, &opts()).await.unwrap();
    eprintln!(
        "x8: exit {:?}, allowed {}, blocked {}, leads {:?}\nstderr: {}",
        r.exit,
        r.allowed,
        r.blocked,
        r.leads.iter().map(|l| (&l.target, &l.summary)).collect::<Vec<_>>(),
        r.stderr.chars().take(1500).collect::<String>()
    );
    assert_eq!(r.exit, Some(0), "{}", r.stderr);
    assert!(r.allowed > 5, "its probes went through the kernel: {}", r.allowed);
    assert!(r.leads.iter().all(|l| l.target.starts_with(&base)), "leads are in scope only");
    assert!(vf_ledger::verify_file(&lp).unwrap().entries >= r.allowed as u64);

    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing outside the scope was ever reached");
}
