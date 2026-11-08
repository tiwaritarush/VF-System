//! Impact has to be earned. The F6F test forges a webhook delivery with the secret the member read; these
//! variants check what happens when the proof doesn't hold, and that vf never sends a target credential to its
//! own listener.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use vf_core::dsl::TestFile;
use vf_core::evidence::ImpactLevel;
use vf_core::scope::ScopeFile;
use vf_exec::{Executor, LabAutoApprove, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::Kernel;
use vf_verify::Outcome;

fn lab_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

struct Lab {
    scope: ScopeFile,
    infra: vf_infra::Infra,
    ledger_path: PathBuf,
}

async fn lab(tag: &str) -> Lab {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap() });
    let text = std::fs::read_to_string(lab_dir().join("vf-tests/scope.toml")).unwrap();
    let scope = ScopeFile::load(
        &text.replace("8081", &port.to_string()).replace("9911", &vf_infra::free_local_port().to_string()),
    )
    .unwrap();
    let infra = vf_infra::Infra::start(scope.infrastructure.as_ref().unwrap()).await.unwrap();
    let ledger_path = std::env::temp_dir().join(format!("vf-infra-impact-{}-{tag}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&ledger_path);
    Lab { scope, infra, ledger_path }
}

async fn run(lab: &Lab, test: &TestFile) -> RunReport {
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for p in &lab.scope.principal {
        match (&p.auth.vault_ref, &p.auth.login) {
            (Some(r), Some(_)) => {
                vault.push_str(&format!("[credential.\"{r}\"]\nusername = \"{0}\"\npassword = \"pw-{0}\"\n", p.name))
            }
            (Some(r), None) => vault.push_str(&format!("[credential.\"{r}\"]\nbearer = \"lab-{}\"\n", p.name)),
            _ => {}
        }
    }
    let mut kernel = Kernel::new(lab.scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(lab.scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let mut ledger = Ledger::create(&lab.ledger_path).unwrap();
    let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger).with_infra(&lab.infra);
    let mut cfg = RunConfig {
        campaign_key: [5; 32],
        run_nonce: "imp".into(),
        approver: &mut LabAutoApprove,
        lab_intent: Some(false),
        ui: None,
    };
    exec.run(test, &[], &mut cfg).await.unwrap()
}

fn f6f(edit: impl Fn(String) -> String) -> TestFile {
    let text = std::fs::read_to_string(lab_dir().join("vf-tests/f6f-forged-delivery.vft.toml")).unwrap();
    TestFile::load_toml(&edit(text)).unwrap()
}

fn finding(r: &RunReport) -> &vf_core::evidence::EvidenceSet {
    match r {
        RunReport::Gated { outcome: Outcome::Finding(_), evidence } => evidence,
        other => panic!("expected a finding, got {other:?}"),
    }
}

#[tokio::test]
async fn a_forged_delivery_makes_impact_observed_and_no_credential_reaches_the_listener() {
    let lab = lab("observed").await;
    let r = run(&lab, &f6f(|t| t)).await;
    let ev = finding(&r);
    assert_eq!(ev.impact.level, ImpactLevel::Observed);
    assert!(ev.impact.exercised_fired());
    assert!(ev.cleanup.credentials_obtained && ev.cleanup.credentials_rotated && ev.cleanup.verified);

    let recs = lab.infra.store().all();
    let deliveries: Vec<_> = recs.iter().filter(|r| r.receiver.is_some()).collect();
    // Per session: the genuine delivery (verified), the forgery (verified), the post-rotation one (not).
    assert_eq!(
        deliveries.iter().map(|r| r.verified).collect::<Vec<_>>(),
        [Some(true), Some(true), Some(false)].repeat(2)
    );
    for r in &recs {
        assert!(
            !r.headers.iter().any(|(k, _)| k == "authorization" || k == "cookie"),
            "no credential sent to vf's own listener"
        );
    }
    let ledger = std::fs::read_to_string(&lab.ledger_path).unwrap();
    assert!(ledger.contains(r#""infrastructure":true"#) && ledger.contains(r#""signed":true"#));
    assert!(!ledger.contains("lab-A_"), "no credential in the ledger");
}

#[tokio::test]
async fn a_forgery_with_the_wrong_key_leaves_impact_inferred() {
    let lab = lab("wrong-key").await;
    let r = run(&lab, &f6f(|t| t.replace(r#"key = "{leaked}""#, r#"key = "{canary:rotated}""#))).await;
    let ev = finding(&r);
    assert_eq!(ev.impact.level, ImpactLevel::Inferred, "the endpoint refused the forgery: not observed");
    assert!(ev.impact.exercised.as_ref().is_some_and(|o| !o.fired));
    let detail = vf_exec::suite::summarize(&r).detail;
    assert!(detail.contains("/VI:L/") && detail.contains("/SI:N/"), "capped, no subsequent-system impact: {detail}");
}

#[tokio::test]
async fn a_receiver_that_cant_verify_genuine_deliveries_proves_nothing() {
    let lab = lab("no-baseline").await;
    // The stand-in checks the wrong header, so even the app's own delivery fails: the channel isn't shown to work.
    let r = run(&lab, &f6f(|t| t.replacen(r#"header = "X-Twinlab-Signature""#, r#"header = "X-Other-Signature""#, 1)))
        .await;
    assert_eq!(finding(&r).impact.level, ImpactLevel::Inferred);
}

#[tokio::test]
async fn an_unrotated_credential_holds_the_finding() {
    let lab = lab("no-rotation").await;
    // Drop the check that the leaked secret is dead, and make the rotation step fail.
    let r = run(
        &lab,
        &f6f(|t| {
            t.replace(
                "/webhooks/{hook}/secret\"\njson = { signing_secret = \"{canary:rotated}\" }",
                "/webhooks/nope/secret\"\njson = { signing_secret = \"{canary:rotated}\" }",
            )
        }),
    )
    .await;
    match &r {
        RunReport::Gated { outcome: Outcome::Lead { .. }, evidence } => {
            assert!(evidence.cleanup.credentials_obtained && !evidence.cleanup.credentials_rotated);
        }
        other => panic!("expected the finding held as a lead, got {other:?}"),
    }
}
