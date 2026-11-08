//! The report reads well for every twin-lab finding: four caveat-first lines in order, the lab banner,
//! a score that matches the bundle's vector, and a VRT category where vf has a mapping.

use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use sha2::{Digest, Sha256};
use vf_core::dsl::TestFile;
use vf_core::scope::ScopeFile;
use vf_exec::suite::{GroundTruth, Suite};
use vf_exec::{Executor, LabAutoApprove, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_pcf::{BundleInput, build, open};
use vf_policy::{Kernel, signing};
use vf_verify::Outcome;

const NAMES: &[&str] =
    &["A_owner", "A_admin", "A_member", "A_member2", "B_owner", "B_member", "C_owner", "C_member", "A_key_by_owner"];

fn lab() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

/// B_member logs in through the Session Keeper (a username and password); the rest use fixed lab tokens.
fn cred(name: &str) -> String {
    if name == "B_member" {
        "username = \"B_member\"\npassword = \"pw-B_member\"\n".into()
    } else {
        format!("bearer = \"{}\"\n", token(name))
    }
}

fn token(name: &str) -> String {
    if name == "A_key_by_owner" { "vfk_seed_a_owner_minted_member".into() } else { format!("lab-{name}") }
}

#[tokio::test]
async fn caveat_first_report_for_every_twin_finding() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap() });

    let dir = lab().join("vf-tests");
    let scope_text = std::fs::read_to_string(dir.join("scope.toml"))
        .unwrap()
        .replace("8081", &port.to_string())
        .replace("9911", &vf_infra::free_local_port().to_string());
    let scope = ScopeFile::load(&scope_text).unwrap();
    let infra = vf_infra::Infra::start(scope.infrastructure.as_ref().unwrap()).await.unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for n in NAMES {
        vault.push_str(&format!("[credential.\"vf://twinlab-vuln/{n}\"]\n{}", cred(n)));
    }
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let path = std::env::temp_dir().join(format!("vf-report-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut ledger = Ledger::create(&path).unwrap();
    let (key, public) = signing::keygen().unwrap();
    let kb_path = std::env::temp_dir().join(format!("vf-report-kb-{}.sqlite", std::process::id()));
    let kb = vf_kb::build(&lab().join("../kb"), &kb_path).unwrap();

    let suite: Suite = toml::from_str(&std::fs::read_to_string(dir.join("suite.toml")).unwrap()).unwrap();
    let gt = GroundTruth::parse(&std::fs::read_to_string(lab().join("ground_truth.toml")).unwrap()).unwrap();
    let load = |f: &str| TestFile::load_toml(&std::fs::read_to_string(dir.join(f)).unwrap()).unwrap();
    let mut bundles = Vec::new();
    let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger).with_infra(&infra);
    for (n, case) in suite.case.iter().enumerate() {
        let (test, subs) = (load(&case.test), case.subtests.iter().map(|s| load(s)).collect::<Vec<_>>());
        let mut cfg = RunConfig {
            campaign_key: [n as u8; 32],
            run_nonce: format!("rp{n}"),
            approver: &mut LabAutoApprove,
            lab_intent: gt.intended(&case.scenario),
            ui: None,
        };
        let report = exec.run(&test, &subs, &mut cfg).await.unwrap();
        if let RunReport::Gated { outcome: Outcome::Finding(f), evidence } = &report {
            let (first, last) = exec.last_ledger_range().unwrap();
            let bytes = build(&BundleInput {
                test: &test,
                subtests: &subs,
                evidence,
                finding: f,
                scope: &scope,
                scope_sha256: hex::encode(Sha256::digest(scope_text.as_bytes())),
                ledger: vf_ledger::read_range(exec.ledger_path(), first, last).unwrap(),
                signing_key: &key,
                kb: {
                    let c = vf_kb::classify(&kb, &test.test.vuln_type, evidence.cleanup.credentials_obtained).unwrap();
                    Some((c.snapshot.clone(), serde_json::to_value(&c).unwrap()))
                },
            })
            .unwrap();
            let b = open(&bytes, std::slice::from_ref(&public), false).unwrap();
            bundles.push((format!("{}.pcf", case.test.split('-').next().unwrap().to_uppercase()), b));
        }
    }
    assert_eq!(bundles.len(), 12);

    for (name, b) in &bundles {
        let md = vf_report::finding_markdown(b, name);
        // The four lines, in this order, before anything else but the title and the lab banner.
        let at = |needle: &str| md.find(needle).unwrap_or_else(|| panic!("{name}: no {needle:?} in\n{md}"));
        let (c, p, v, d) =
            (at("**Claim:**"), at("**Exact principal:**"), at("**Caveat:**"), at("**Decision needed:**"));
        assert!(c < p && p < v && v < d && d < at("| Severity |"), "{name}: caveat-first order");
        assert!(at("Lab finding: not for submission") < c, "{name}: lab banner first");
        assert!(
            md.contains("**Decision needed:** Lab finding: not for submission. On an authorized target: "),
            "{name}"
        );
        // The severity line carries the computed score for the bundle's vector.
        let s = vf_verify::cvss4::score(&b.manifest.cvss4_vector).unwrap();
        assert!(md.contains(&format!("**{s} {}**", s.rating())), "{name}: score in report");
        assert!(
            md.contains(&format!("ledger entries {}..={}", b.manifest.ledger.first_seq, b.manifest.ledger.last_seq))
        );
        // Phase 2b exit check: every finding is tagged CWE / OWASP / ASVS / NIST, from the KB snapshot it records.
        for row in
            ["| CWE | CWE-", "| OWASP Top 10 2021 | [A", "| ASVS 4.0.3 | V", "| NIST SP 800-53 | ", "| WSTG | [WSTG-"]
        {
            assert!(md.contains(row), "{name}: no {row:?} in\n{md}");
        }
        assert_eq!(
            b.manifest.kb_snapshot.as_deref(),
            Some(kb.snapshot().unwrap().as_str()),
            "{name}: the PCF records the snapshot"
        );
        // No credential material in the report.
        assert!(!md.contains("lab-A_") && !md.contains("vfk_seed") && !md.contains("vf://"), "{name}: no secrets");
    }

    let get = |s: &str| &bundles.iter().find(|(n, _)| n == &format!("{s}.pcf")).unwrap().1;
    // H1 reads another tenant's note by its numeric id: iterable IDOR, view.
    let h1 = vf_report::vrt_for(get("H1")).unwrap();
    assert_eq!(h1.id, "broken_access_control.idor.view_sensitive_information_iterable_object_identifiers");
    // F5 is the owner-minted key: the principal line names the credential's creator.
    let f5 = vf_report::finding_markdown(get("F5"), "F5.pcf");
    assert!(f5.contains("credential created by A_owner"), "{f5}");
    assert!(f5.contains("On an authorized target: Decide the framing: report as delegated-authority"), "{f5}");
    // Decisions follow the strongest framing: validation issue, inferred impact, unknown ID source.
    let decided = |s: &str| vf_report::decision(get(s));
    assert!(decided("F4C").contains("Downgrade or drop"), "{}", decided("F4C"));
    assert!(decided("F6").contains("exercise the consequence"), "{}", decided("F6"));
    // With the forgery shown, impact is observed: only the lab's stand-in intent is left to confirm.
    assert!(decided("F6F").contains("Confirm intent"), "{}", decided("F6F"));
    let f6f = vf_report::finding_markdown(get("F6F"), "F6F.pcf");
    assert!(f6f.contains("SI:L") && f6f.contains("- Impact: observed"), "{f6f}");

    // The whole report: summary table first, findings by score, highest first.
    let report = vf_report::report_markdown("Twin lab", &bundles);
    assert!(report.starts_with("# Twin lab\n\n> 12 of 12 findings are lab findings"), "{report}");
    let scores: Vec<u8> = report
        .lines()
        .filter(|l| l.starts_with("| Severity | **"))
        .map(|l| {
            let x = l.trim_start_matches("| Severity | **").split(' ').next().unwrap();
            let (a, b) = x.split_once('.').unwrap();
            a.parse::<u8>().unwrap() * 10 + b.parse::<u8>().unwrap()
        })
        .collect();
    assert_eq!(scores.len(), 12);
    assert!(scores.windows(2).all(|w| w[0] >= w[1]), "sorted by score: {scores:?}");
    std::fs::write(std::env::temp_dir().join("vf-report-sample.md"), &report).unwrap();
}
