//! Phase 3 exit check: the twin lab's bugs, found with no hand-written test. vf replays benign usage
//! (`usage.toml`), builds the Access Lattice and the Flow Graph, writes a test for every contradiction, and
//! runs those tests through the ordinary executor and gates. The stricter door is the intent signal; no lab
//! ground truth is used.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use vf_core::scope::ScopeFile;
use vf_exec::{Executor, LabAutoApprove, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_model::analyze::analyze;
use vf_model::generate::generate;
use vf_model::usage::UsageFile;
use vf_model::{Discovery, Model};
use vf_policy::Kernel;
use vf_verify::Outcome;

fn lab() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab/vf-tests")
}

struct Found {
    test: String,
    outcome: String,
    caveats: Vec<String>,
}

async fn discover(variant: twinlab::Variant) -> (Model, Vec<Found>, usize) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(variant)).await.unwrap() });
    let text = std::fs::read_to_string(lab().join("scope.toml"))
        .unwrap()
        .replace("8081", &port.to_string())
        .replace("9911", &vf_infra::free_local_port().to_string());
    let scope = ScopeFile::load(&text).unwrap();
    let infra = vf_infra::Infra::start(scope.infrastructure.as_ref().unwrap()).await.unwrap();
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
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let path = std::env::temp_dir().join(format!("vf-discover-{}-{port}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut ledger = Ledger::create(&path).unwrap();
    let usage = UsageFile::load(&std::fs::read_to_string(lab().join("usage.toml")).unwrap(), &scope).unwrap();

    let model = {
        let mut approver = LabAutoApprove;
        let mut d = Discovery::new(&mut kernel, &mut client, &mut ledger, &mut approver, [8; 32], "disc");
        d.run(&usage).await.unwrap()
    };
    let a = analyze(&model, &scope);
    let mut found = Vec::new();
    let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger).with_infra(&infra);
    for (n, c) in a.candidates.iter().enumerate() {
        let Some((test, sub)) = generate(c, &model, &usage, &scope) else { continue };
        test.check().unwrap_or_else(|e| panic!("generated test {} is invalid:\n{e}", test.test.id));
        // What `vf discover` writes is an ordinary test file that loads back as the same test.
        let text = toml::to_string(&test).unwrap();
        let back = vf_core::dsl::TestFile::load_toml(&text).unwrap_or_else(|e| panic!("{text}\n{e}"));
        assert_eq!(serde_json::to_value(&back).unwrap(), serde_json::to_value(&test).unwrap());
        let subs: Vec<_> = sub.into_iter().collect();
        let mut cfg = RunConfig {
            campaign_key: [9; 32],
            run_nonce: format!("g{n}"),
            approver: &mut LabAutoApprove,
            lab_intent: None,
        };
        let report = exec.run(&test, &subs, &mut cfg).await.unwrap();
        let s = vf_exec::suite::summarize(&report);
        let caveats = match &report {
            RunReport::Gated { outcome: Outcome::Finding(f), .. } => {
                f.rating().caveats.iter().map(|c| format!("{c:?}")).collect()
            }
            _ => vec![],
        };
        println!("{:<58} {:<16} {} {}", test.test.id, s.outcome, s.detail, caveats.join(","));
        found.push(Found { test: test.test.id.clone(), outcome: s.outcome, caveats });
    }
    drop(exec);
    let ledger_text = std::fs::read_to_string(&path).unwrap();
    assert!(!ledger_text.contains("lab-A_") && !ledger_text.contains("pw-B_member"), "no credential in the ledger");
    vf_ledger::verify_file(&path).unwrap();
    (model, found, a.candidates.len())
}

#[tokio::test]
async fn the_lattice_finds_the_twin_bugs_with_no_hand_written_test() {
    let (model, found, candidates) = discover(twinlab::Variant::Vulnerable).await;
    println!("{} cells, {} requests, {candidates} candidates", model.cells.len(), model.requests);
    let finding = |id: &str| {
        found.iter().find(|f| f.test == id).unwrap_or_else(|| {
            panic!("no generated test {id}: {:?}", found.iter().map(|f| &f.test).collect::<Vec<_>>())
        })
    };
    // H1: another tenant reads an invoice through v1; v2 and the invoice list deny them.
    assert_eq!(finding("disc.invoice.read-note.api-v1.othertenant").outcome, "finding");
    // F1: a member reads a project's internal notes through the export; the project page hides them.
    assert_eq!(finding("disc.project.read-internal-notes.export.lowprivilegemember").outcome, "finding");
    // F2: a member reads an event of a project it isn't in, by id; the event list hides it. Its id is
    // never listed, so the attack complexity is high.
    let f2 = finding("disc.event.read-message.api-v1.lowprivilegemember");
    assert_eq!(f2.outcome, "finding");
    assert!(f2.caveats.iter().any(|c| c.contains("IdSourceNotDemonstrated")), "{:?}", f2.caveats);
    // H2: a member deletes a project through v1; v2 refuses them.
    assert_eq!(finding("disc.project.delete.api-v1.lowprivilegemember").outcome, "finding");
    let findings = found.iter().filter(|f| f.outcome == "finding").count();
    assert_eq!(findings, 4, "exactly the four bugs the lattice can see, nothing else");
}

#[tokio::test]
async fn nothing_on_the_fixed_twin() {
    let (_, found, _) = discover(twinlab::Variant::Fixed).await;
    assert!(found.iter().all(|f| f.outcome != "finding"), "0 findings on the fixed twin");
}
