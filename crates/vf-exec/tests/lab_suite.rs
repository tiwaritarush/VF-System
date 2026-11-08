//! The Phase 1 exit gate, automated: every twin-lab scenario as a vf test, run against both twins over
//! real sockets, compared with `lab/twinlab/ground_truth.toml`.
//!
//! On the vulnerable twin each planted bug must come out exactly as the ground truth says (outcome, claim
//! type, caveats, the CVSS metrics it names). On the fixed twin nothing may be a finding.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use vf_core::scope::ScopeFile;
use vf_exec::suite::{CaseResult, GroundTruth, render, run_suite};
use vf_exec::{Executor, LabAutoApprove};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;

use vf_policy::Kernel;

fn lab_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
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
        if p.auth.login.is_some() {
            // Session Keeper: the app identity and its lab password.
            let user = p.attributes.get("username").cloned().unwrap_or_else(|| p.name.clone());
            text.push_str(&format!("[credential.\"{r}\"]\nusername = \"{user}\"\npassword = \"pw-{user}\"\n"));
            continue;
        }
        let token = if p.name == "A_key_by_owner" {
            "vfk_seed_a_owner_minted_member".to_string()
        } else {
            format!("lab-{}", p.name)
        };
        text.push_str(&format!("[credential.\"{r}\"]\nbearer = \"{token}\"\n"));
    }
    FileVault::parse(&text).unwrap()
}

async fn run(variant: twinlab::Variant) -> Vec<CaseResult> {
    run_with(variant, false).await
}

async fn run_with(variant: twinlab::Variant, app_intent_only: bool) -> Vec<CaseResult> {
    let dir = lab_dir().join("vf-tests");
    let gt = GroundTruth::parse(&std::fs::read_to_string(lab_dir().join("ground_truth.toml")).unwrap()).unwrap();
    let gt = if app_intent_only { gt.without_intent() } else { gt };
    let port = twin(variant).await;
    let (id, key) = match variant {
        twinlab::Variant::Fixed => ("twinlab-fixed", "fixed"),
        twinlab::Variant::Vulnerable => ("twinlab-vuln", "vulnerable"),
    };
    let text = std::fs::read_to_string(dir.join("scope.toml")).unwrap();
    let listener = vf_infra::free_local_port().to_string();
    let scope = ScopeFile::load(
        &text.replace("8081", &port.to_string()).replace("9911", &listener).replace("twinlab-vuln", id),
    )
    .unwrap();
    let infra = vf_infra::Infra::start(scope.infrastructure.as_ref().unwrap()).await.unwrap();
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(vault_for(&scope))).unwrap();
    let ledger_path = std::env::temp_dir().join(format!("vf-suite-{}-{id}-{port}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&ledger_path);
    let mut ledger = Ledger::create(&ledger_path).unwrap();
    let episodes_path = ledger_path.with_extension("episodes.jsonl");
    let _ = std::fs::remove_file(&episodes_path);
    let mut episodes = vf_brain::EpisodeLog::open(&episodes_path).unwrap();
    let results = {
        let mut exec =
            Executor::new(&mut kernel, &mut client, &mut ledger).with_episodes(&mut episodes).with_infra(&infra);
        run_suite(&mut exec, &dir, &gt, key, &mut LabAutoApprove, [9; 32], "suite").await.unwrap()
    };

    // One episode per case, each outcome pointing at the ledger entry where the gates decided it.
    let eps = vf_brain::read_all(&episodes_path).unwrap();
    assert_eq!(eps.len(), results.len());
    let ledger_text = std::fs::read_to_string(&ledger_path).unwrap();
    for (e, r) in eps.iter().zip(&results) {
        assert_eq!(e.outcome.kind, r.summary.outcome);
        assert_eq!(e.policy, "suite_order");
        let decided = e.outcome.ledger_ref.as_ref().expect("every outcome is tied to the ledger");
        assert!(ledger_text.contains(&format!("\"hash\":\"{decided}\"")), "{} points at a real ledger entry", e.chosen);
    }
    let preflight = eps.iter().find(|e| e.chosen == "lab.t2.magic-link-race").unwrap();
    assert_eq!((preflight.outcome.kind.as_str(), preflight.cost.requests), ("void", 0), "preflight costs nothing");
    std::fs::remove_file(&episodes_path).unwrap();
    println!("\n{variant:?} twin:\n{}", render(&results));

    let v = vf_ledger::verify_file(&ledger_path).unwrap();
    assert!(v.entries > 100, "the whole suite is in one verified ledger ({} entries)", v.entries);
    let text = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(!text.contains("lab-A_") && !text.contains("vfk_seed"), "no credential ever reaches the ledger");
    std::fs::remove_file(ledger_path).unwrap();
    results
}

#[tokio::test]
async fn vulnerable_twin_matches_ground_truth() {
    let r = run(twinlab::Variant::Vulnerable).await;
    assert_eq!(r.iter().filter(|c| c.summary.outcome == "finding").count(), 12, "every planted bug is found");
    assert!(r.iter().all(|c| c.mismatches.is_empty()), "vulnerable twin disagrees with ground truth:\n{}", render(&r));
}

#[tokio::test]
async fn fixed_twin_matches_ground_truth_and_has_zero_findings() {
    let r = run(twinlab::Variant::Fixed).await;
    assert!(r.iter().all(|c| c.summary.outcome != "finding"), "0 findings on the fixed twin:\n{}", render(&r));
    assert!(r.iter().all(|c| c.mismatches.is_empty()), "fixed twin disagrees with ground truth:\n{}", render(&r));
}

/// Phase 4 exit check: with no lab ground truth at all, intent comes only from the app (its UI read as each
/// principal, its stricter doors, the public flags it serves, its reviewed docs). The intended traps are
/// design questions; every bug whose intent the app itself shows is still a finding; what the app's own
/// signals don't settle is a design question too, never a guessed finding.
#[tokio::test]
async fn intent_mined_from_the_app_classifies_the_traps_without_lab_ground_truth() {
    let r = run_with(twinlab::Variant::Vulnerable, true).await;
    let out = |s: &str| r.iter().filter(|c| c.scenario == s).map(|c| c.summary.outcome.clone()).collect::<Vec<_>>();
    for trap in ["T1", "T3"] {
        assert_eq!(out(trap), ["design_question"], "{trap}: intended by design, said so by the app");
    }
    assert_eq!(out("T2"), ["void"]);
    // Bugs the UI, a stricter door or the flow graph shows aren't intended: still findings, no lab help.
    for bug in ["H1", "H2", "H3", "F1", "F2", "F3", "F5", "B1"] {
        assert!(out(bug).iter().all(|o| o == "finding"), "{bug}: {:?}\n{}", out(bug), render(&r));
    }
    for c in r.iter().filter(|c| c.summary.outcome == "finding") {
        assert!(!c.summary.caveats.iter().any(|x| x == "lab_ground_truth"), "{}: no lab intent was given", c.scenario);
    }
    // F4 (what a requested key turns into) and F6 (a secret field in a list): the app's own signals don't
    // say, so vf asks rather than guesses.
    for open in ["F4", "F6"] {
        assert!(out(open).iter().all(|o| o == "design_question"), "{open}: {:?}", out(open));
    }
}
