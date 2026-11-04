//! The Phase 1 exit gate, automated: every twin-lab scenario as a vf test, run against both twins over
//! real sockets, compared with `lab/twinlab/ground_truth.toml`.
//!
//! On the vulnerable twin each planted bug must come out exactly as the ground truth says (outcome, claim
//! type, caveats, the CVSS metrics it names). On the fixed twin nothing may be a finding.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use serde::Deserialize;
use vf_core::dsl::TestFile;
use vf_core::evidence::Metric;
use vf_core::scope::ScopeFile;
use vf_exec::{Executor, LabAutoApprove, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::Kernel;
use vf_verify::Outcome;

fn lab_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

#[derive(Deserialize)]
struct Suite {
    format: String,
    case: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    scenario: String,
    test: String,
    subtests: Vec<String>,
}

#[derive(Deserialize)]
struct GroundTruth {
    scenario: Vec<toml::Table>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Got {
    outcome: String,
    claim_type: Option<String>,
    caveats: BTreeSet<String>,
    metrics: BTreeMap<String, String>,
    detail: String,
}

fn describe(report: &RunReport) -> Got {
    let simple = |outcome: &str, detail: String| Got {
        outcome: outcome.into(),
        claim_type: None,
        caveats: BTreeSet::new(),
        metrics: BTreeMap::new(),
        detail,
    };
    let outcome = match report {
        RunReport::Stopped { reason } => return simple("lead", reason.clone()),
        RunReport::Preflight { outcome } | RunReport::Gated { outcome, .. } => outcome,
    };
    match outcome {
        Outcome::Finding(f) => {
            let r = f.rating();
            Got {
                outcome: "finding".into(),
                claim_type: Some(serde_json::to_value(r.claim_type).unwrap().as_str().unwrap().to_string()),
                caveats: r
                    .caveats
                    .iter()
                    .map(|c| serde_json::to_value(c).unwrap()["kind"].as_str().unwrap().to_string())
                    .collect(),
                metrics: r.metrics.iter().map(|(m, v)| (format!("{m:?}"), v.to_string())).collect(),
                detail: r.vector(),
            }
        }
        Outcome::Lead { gate, reason, blocked_by } => simple("lead", format!("{gate:?}: {reason} {blocked_by:?}")),
        Outcome::Refuted { reason } => simple("refuted", reason.clone()),
        Outcome::Void { rule } => simple("void", rule.clone()),
        Outcome::Dropped { reason } => simple("dropped", reason.clone()),
        Outcome::DesignQuestion { reason } => simple("design_question", reason.clone()),
        Outcome::Note { excluded_type } => simple("note", excluded_type.clone()),
    }
}

/// Compare with one ground-truth expectation table (`vulnerable = {...}` or `fixed = {...}`).
fn mismatches(expected: &toml::Table, got: &Got) -> Vec<String> {
    let mut out = Vec::new();
    let want = expected["outcome"].as_str().unwrap();
    if want != got.outcome {
        out.push(format!("outcome: expected {want}, got {} ({})", got.outcome, got.detail));
        return out;
    }
    if let Some(ct) = expected.get("claim_type").and_then(|v| v.as_str())
        && got.claim_type.as_deref() != Some(ct)
    {
        out.push(format!("claim_type: expected {ct}, got {:?}", got.claim_type));
    }
    if let Some(cv) = expected.get("caveats").and_then(|v| v.as_array()) {
        let want: BTreeSet<String> = cv.iter().map(|c| c.as_str().unwrap().to_string()).collect();
        if want != got.caveats {
            out.push(format!("caveats: expected {want:?}, got {:?}", got.caveats));
        }
    }
    if let Some(cvss) = expected.get("cvss").and_then(|v| v.as_table()) {
        for (m, v) in cvss {
            if got.metrics.get(m).map(String::as_str) != v.as_str() {
                out.push(format!("{m}: expected {v}, got {:?} ({})", got.metrics.get(m), got.detail));
            }
        }
    }
    out
}

async fn twin(variant: twinlab::Variant) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(variant)).await.unwrap() });
    port
}

fn vault_for(scope: &ScopeFile) -> FileVault {
    let mut text = String::from("format = \"vf.vault/1\"\n");
    for p in &scope.principal {
        let Some(r) = &p.auth.vault_ref else { continue };
        let token = if p.name == "A_key_by_owner" {
            "vfk_seed_a_owner_minted_member".to_string()
        } else {
            format!("lab-{}", p.name)
        };
        text.push_str(&format!("[credential.\"{r}\"]\nbearer = \"{token}\"\n"));
    }
    FileVault::parse(&text).unwrap()
}

async fn run_suite(variant: twinlab::Variant) -> Vec<(String, Got)> {
    let dir = lab_dir().join("vf-tests");
    let suite: Suite = toml::from_str(&std::fs::read_to_string(dir.join("suite.toml")).unwrap()).unwrap();
    assert_eq!(suite.format, "vf.lab-suite/1");
    let gt: GroundTruth =
        toml::from_str(&std::fs::read_to_string(lab_dir().join("ground_truth.toml")).unwrap()).unwrap();
    let intended: BTreeMap<String, bool> =
        gt.scenario.iter().map(|s| (s["id"].as_str().unwrap().to_string(), s["intended"].as_bool().unwrap())).collect();

    let port = twin(variant).await;
    let id = if variant == twinlab::Variant::Fixed { "twinlab-fixed" } else { "twinlab-vuln" };
    let text = std::fs::read_to_string(dir.join("scope.toml")).unwrap();
    let scope = ScopeFile::load(&text.replace("8081", &port.to_string()).replace("twinlab-vuln", id)).unwrap();
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(vault_for(&scope))).unwrap();
    let ledger_path = std::env::temp_dir().join(format!("vf-suite-{}-{id}-{port}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&ledger_path);
    let mut ledger = Ledger::create(&ledger_path).unwrap();

    let mut results = Vec::new();
    for (n, case) in suite.case.iter().enumerate() {
        let load = |f: &str| TestFile::load_toml(&std::fs::read_to_string(dir.join(f)).unwrap()).unwrap();
        let test = load(&case.test);
        let subs: Vec<TestFile> = case.subtests.iter().map(|f| load(f)).collect();
        let mut approver = LabAutoApprove;
        let mut cfg = RunConfig {
            campaign_key: [n as u8 + 1; 32],
            run_nonce: format!("{}-{n}", case.scenario.to_lowercase()),
            approver: &mut approver,
            lab_intent: intended.get(&case.scenario).copied(),
        };
        let report = Executor::new(&mut kernel, &mut client, &mut ledger).run(&test, &subs, &mut cfg).await.unwrap();
        results.push((case.scenario.clone(), describe(&report)));
    }
    let v = vf_ledger::verify_file(&ledger_path).unwrap();
    assert!(v.entries > 100, "the whole suite is in one verified ledger ({} entries)", v.entries);
    let text = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(!text.contains("lab-A_") && !text.contains("vfk_seed"), "no credential ever reaches the ledger");
    std::fs::remove_file(ledger_path).unwrap();
    results
}

fn check(variant: twinlab::Variant, key: &str, results: &[(String, Got)]) {
    let gt: GroundTruth =
        toml::from_str(&std::fs::read_to_string(lab_dir().join("ground_truth.toml")).unwrap()).unwrap();
    let by_id: BTreeMap<&str, &toml::Table> = gt.scenario.iter().map(|s| (s["id"].as_str().unwrap(), s)).collect();
    let mut table = String::new();
    let mut failures = 0;
    for (scenario, got) in results {
        let expected = by_id[scenario.as_str()][key].as_table().unwrap();
        let errs = mismatches(expected, got);
        failures += errs.len();
        let caveats: Vec<&str> = got.caveats.iter().map(String::as_str).collect();
        table.push_str(&format!(
            "{scenario:<3} {:<16} {:<20} {:<62} {}\n",
            got.outcome,
            got.claim_type.as_deref().unwrap_or("-"),
            if got.outcome == "finding" { got.detail.as_str() } else { "" },
            caveats.join(",")
        ));
        for e in errs {
            table.push_str(&format!("    MISMATCH {e}\n"));
        }
    }
    println!("\n{variant:?} twin:\n{table}");
    assert_eq!(failures, 0, "{variant:?} twin disagrees with ground truth:\n{table}");
    assert_eq!(results.len(), by_id.len(), "every ground-truth scenario is in the suite");
}

#[tokio::test]
async fn vulnerable_twin_matches_ground_truth() {
    let r = run_suite(twinlab::Variant::Vulnerable).await;
    check(twinlab::Variant::Vulnerable, "vulnerable", &r);
}

#[tokio::test]
async fn fixed_twin_matches_ground_truth_and_has_zero_findings() {
    let r = run_suite(twinlab::Variant::Fixed).await;
    assert!(r.iter().all(|(_, g)| g.outcome != "finding"), "0 findings on the fixed twin");
    check(twinlab::Variant::Fixed, "fixed", &r);
}

#[test]
fn metric_names_match_vf_verify() {
    assert_eq!(format!("{:?}", Metric::AC), "AC");
}
