//! A campaign over the twin-lab suite that "crashes" mid-run: finished jobs are never re-run, the job in
//! flight is marked interrupted and only re-queued on resume, and the end result matches a clean run.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use chrono::Utc;
use vf_campaign::{JobSpec, JobState, Queue, work};
use vf_core::scope::ScopeFile;
use vf_exec::suite::{GroundTruth, Suite};
use vf_exec::{Executor, LabAutoApprove};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::Kernel;

fn lab() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

async fn twin() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap() });
    port
}

#[tokio::test]
async fn finished_jobs_survive_a_crash_and_interrupted_ones_wait_for_resume() {
    let dir = lab().join("vf-tests");
    let port = twin().await;
    let scope = ScopeFile::load(
        &std::fs::read_to_string(dir.join("scope.toml"))
            .unwrap()
            .replace("8081", &port.to_string())
            .replace("9911", &vf_infra::free_local_port().to_string()),
    )
    .unwrap();
    let infra = vf_infra::Infra::start(scope.infrastructure.as_ref().unwrap()).await.unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for p in &scope.principal {
        if let (Some(r), Some(_)) = (&p.auth.vault_ref, &p.auth.login) {
            vault.push_str(&format!("[credential.\"{r}\"]\nusername = \"{0}\"\npassword = \"pw-{0}\"\n", p.name));
        } else if let Some(r) = &p.auth.vault_ref {
            let t = if p.name == "A_key_by_owner" {
                "vfk_seed_a_owner_minted_member".into()
            } else {
                format!("lab-{}", p.name)
            };
            vault.push_str(&format!("[credential.\"{r}\"]\nbearer = \"{t}\"\n"));
        }
    }
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let tmp = std::env::temp_dir();
    let (db, lp) = (
        tmp.join(format!("vf-campaign-{}.sqlite", std::process::id())),
        tmp.join(format!("vf-campaign-{}.jsonl", std::process::id())),
    );
    for p in [&db, &lp] {
        let _ = std::fs::remove_file(p);
    }
    let mut ledger = Ledger::create(&lp).unwrap();

    let suite: Suite = toml::from_str(&std::fs::read_to_string(dir.join("suite.toml")).unwrap()).unwrap();
    let gt = GroundTruth::parse(&std::fs::read_to_string(lab().join("ground_truth.toml")).unwrap()).unwrap();
    let mut q = Queue::open(&db, &scope.scope.id).unwrap();
    for c in &suite.case {
        q.enqueue(&JobSpec {
            test: dir.join(&c.test),
            subtests: c.subtests.iter().map(|s| dir.join(s)).collect(),
            lab_intent: gt.intended(&c.scenario),
            label: Some(c.scenario.clone()),
        })
        .unwrap();
    }
    let total = suite.case.len();
    let stop = AtomicBool::new(false);

    // First process: five jobs, then one more is claimed and the process "dies" mid-job.
    {
        let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger).with_infra(&infra);
        assert_eq!(work(&mut q, &mut exec, &mut LabAutoApprove, [3; 32], "p1", Some(5), &stop).await.unwrap(), 5);
    }
    let in_flight = q.claim().unwrap().unwrap().id;
    drop(q);

    // Second process: the in-flight job is interrupted, not silently retried.
    let mut q = Queue::open(&db, &scope.scope.id).unwrap();
    assert_eq!(q.recovered, vec![in_flight]);
    {
        let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger).with_infra(&infra);
        let ran = work(&mut q, &mut exec, &mut LabAutoApprove, [3; 32], "p2", None, &stop).await.unwrap();
        assert_eq!(ran, total - 6, "only the never-started jobs ran");
    }
    let state_of = |q: &Queue, id: i64| q.jobs().unwrap().into_iter().find(|j| j.id == id).unwrap().state;
    assert_eq!(state_of(&q, in_flight), JobState::Interrupted);

    // The operator resumes it.
    assert_eq!(q.resume(&mut ledger).unwrap(), vec![in_flight]);
    {
        let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger).with_infra(&infra);
        assert_eq!(work(&mut q, &mut exec, &mut LabAutoApprove, [3; 32], "p3", None, &stop).await.unwrap(), 1);
    }
    let jobs = q.jobs().unwrap();
    assert!(jobs.iter().all(|j| j.state == JobState::Done), "{jobs:?}");
    let findings = jobs.iter().filter(|j| j.outcome.as_ref().unwrap()["outcome"] == "finding").count();
    assert_eq!(findings, 12, "the same result as a clean run of the suite");
    assert_eq!(jobs.iter().find(|j| j.id == in_flight).unwrap().attempts, 2);

    // A third open finds nothing to do: finished work is never repeated.
    drop(q);
    let mut q = Queue::open(&db, &scope.scope.id).unwrap();
    assert!(q.recovered.is_empty());
    let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger).with_infra(&infra);
    assert_eq!(work(&mut q, &mut exec, &mut LabAutoApprove, [3; 32], "p4", None, &stop).await.unwrap(), 0);
    drop(exec);
    assert!(std::fs::read_to_string(&lp).unwrap().contains("cleanup was not verified"));
    assert!(Queue::open(&db, "another-scope").is_err(), "a campaign is bound to its scope");
    for p in [&db, &lp] {
        let _ = std::fs::remove_file(p);
    }
}
