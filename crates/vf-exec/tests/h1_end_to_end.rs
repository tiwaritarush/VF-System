//! The Phase 1 pipeline on the spec's own example: real sockets, real kernel, real ledger, real gates.

use std::sync::Arc;

use chrono::Utc;
use vf_core::dsl::TestFile;
use vf_core::scope::ScopeFile;
use vf_exec::{Executor, LabAutoApprove, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::Kernel;
use vf_verify::Outcome;

const SCOPE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");
const TEST: &str = include_str!("../../../docs/specs/examples/bola-invoice-read.vft.toml");
const SUBTEST: &str = include_str!("../../../docs/specs/examples/subtest-id-source-pay-portal.vft.toml");

async fn twin(variant: twinlab::Variant) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(variant)).await.unwrap() });
    port
}

async fn run_h1(variant: twinlab::Variant) -> (RunReport, std::path::PathBuf) {
    let port = twin(variant).await;
    let mut scope = ScopeFile::load(&SCOPE.replace("8081", &port.to_string())).unwrap();
    scope.limits.requests_per_second = 1000.0;
    let vault: String = ["A_owner", "A_member", "B_member"]
        .iter()
        .map(|p| format!("[credential.\"vf://twinlab-vuln/{p}\"]\nbearer = \"lab-{p}\"\n"))
        .collect();
    let vault = FileVault::parse(&format!("format = \"vf.vault/1\"\n{vault}")).unwrap();
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope, Arc::new(vault)).unwrap();
    let path = std::env::temp_dir().join(format!("vf-h1-{}-{port}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut ledger = Ledger::create(&path).unwrap();
    let mut approver = LabAutoApprove;
    let mut cfg = RunConfig {
        campaign_key: [7; 32],
        run_nonce: format!("t{port}"),
        approver: &mut approver,
        ui: None,
        lab_intent: None,
    };
    let test = TestFile::load_toml(TEST).unwrap();
    let sub = TestFile::load_toml(SUBTEST).unwrap();
    let report = Executor::new(&mut kernel, &mut client, &mut ledger).run(&test, &[sub], &mut cfg).await.unwrap();
    (report, path)
}

#[tokio::test]
async fn h1_is_a_finding_on_the_vulnerable_twin() {
    let (report, ledger) = run_h1(twinlab::Variant::Vulnerable).await;
    let RunReport::Gated { outcome: Outcome::Finding(f), evidence } = report else {
        panic!("expected a finding: {report:?}")
    };
    assert_eq!(f.rating().vector(), "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N");
    assert_eq!(evidence.replay.clean_session_runs, 2, "reproduced in both clean sessions");
    assert!(f.rating().caveats.is_empty(), "ID source shown by the pay portal, intent by the v2 door");
    let v = vf_ledger::verify_file(&ledger).unwrap();
    assert!(v.entries > 20, "every request, response, oracle, sub-test and gate is in the ledger");
    let text = std::fs::read_to_string(&ledger).unwrap();
    assert!(!text.contains("lab-B_member") && !text.contains("lab-A_member"), "credentials never reach the ledger");
    std::fs::remove_file(ledger).unwrap();
}

#[tokio::test]
async fn h1_is_refuted_on_the_fixed_twin_despite_200s() {
    let (report, ledger) = run_h1(twinlab::Variant::Fixed).await;
    assert!(matches!(report, RunReport::Gated { outcome: Outcome::Refuted { .. }, .. }), "{report:?}");
    std::fs::remove_file(ledger).unwrap();
}
