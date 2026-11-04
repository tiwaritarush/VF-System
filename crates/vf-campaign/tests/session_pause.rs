//! A dead session pauses only that principal's work (PLAN §0c "Session Keeper"): B_owner's login needs a
//! second factor and no one is there to give it, so its jobs wait; a job that doesn't use B_owner still runs;
//! resume puts the waiting jobs back in the queue.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use chrono::Utc;
use vf_campaign::{JobSpec, JobState, Queue, work};
use vf_core::scope::ScopeFile;
use vf_exec::{Executor, LabAutoApprove};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::Kernel;

fn lab() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

#[tokio::test]
async fn a_principal_without_a_session_pauses_only_its_own_jobs() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap() });
    let dir = lab().join("vf-tests");
    let text = std::fs::read_to_string(dir.join("scope.toml")).unwrap().replace("8081", &port.to_string()).replace(
        r#"auth = { kind = "bearer", vault_ref = "vf://twinlab-vuln/B_owner" }"#,
        r#"auth = { kind = "bearer", vault_ref = "vf://twinlab-vuln/B_owner", login = "password" }"#,
    );
    let scope = ScopeFile::load(&text).unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for p in &scope.principal {
        match (&p.auth.vault_ref, &p.auth.login) {
            (Some(r), Some(_)) => {
                vault.push_str(&format!("[credential.\"{r}\"]\nusername = \"{0}\"\npassword = \"pw-{0}\"\n", p.name))
            }
            (Some(r), None) => vault.push_str(&format!("[credential.\"{r}\"]\nbearer = \"lab-{}\"\n", p.name)),
            _ => {}
        }
    }
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let tmp = std::env::temp_dir().join(format!("vf-session-pause-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let mut ledger = Ledger::create(&tmp.join("ledger.jsonl")).unwrap();

    // H1 with B_owner as the invoice owner, twice; H2 (no B_owner) in between.
    let h1 = std::fs::read_to_string(dir.join("h1-invoice-bola.vft.toml"))
        .unwrap()
        .replace(r#"value = "A_member" }"#, r#"value = "B_owner" }"#)
        .replace(
            r#"attacker = { type = "principal", value = "B_member" }"#,
            r#"attacker = { type = "principal", value = "A_member" }"#,
        );
    std::fs::write(tmp.join("h1-b-owner.vft.toml"), &h1).unwrap();
    let mut q = Queue::open(&tmp.join("q.sqlite"), &scope.scope.id).unwrap();
    let job = |test: std::path::PathBuf, label: &str| JobSpec {
        test,
        subtests: vec![],
        lab_intent: Some(false),
        label: Some(label.into()),
    };
    let a = q.enqueue(&job(tmp.join("h1-b-owner.vft.toml"), "H1 as B_owner")).unwrap();
    let b = q.enqueue(&job(dir.join("h2-project-delete-bfla.vft.toml"), "H2")).unwrap();
    let c = q.enqueue(&job(tmp.join("h1-b-owner.vft.toml"), "H1 as B_owner again")).unwrap();

    let ran = {
        let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger);
        work(&mut q, &mut exec, &mut LabAutoApprove, [6; 32], "sp", None, &AtomicBool::new(false)).await.unwrap()
    };
    assert_eq!(ran, 2, "the first B_owner job ran and stopped at the login; H2 ran; the second B_owner job didn't");
    let state = |q: &Queue, id: i64| q.jobs().unwrap().into_iter().find(|j| j.id == id).unwrap();
    assert_eq!(state(&q, a).state, JobState::Paused);
    assert!(state(&q, a).error.unwrap().contains("second factor"));
    assert_eq!(state(&q, b).state, JobState::Done, "other principals' work goes on");
    assert_eq!(state(&q, c).state, JobState::Paused);
    assert!(state(&q, c).error.unwrap().contains("waiting for a session for B_owner"));

    // Resume re-queues the waiting jobs.
    assert_eq!(q.resume(&mut ledger).unwrap(), vec![a, c]);
    assert!([a, c].iter().all(|id| state(&q, *id).state == JobState::Queued));
    let _ = std::fs::remove_dir_all(&tmp);
}
