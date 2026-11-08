//! Phase 2 exit check: "a second person reproduces every finding with their own accounts".
//!
//! The operator runs the twin-lab suite and bundles every finding. A triager, with a different scope,
//! different principal names, their own vault and their own ledger, verifies each bundle and replays it:
//! every finding reproduces on the vulnerable twin and none on the fixed twin. A tampered bundle and an
//! untrusted signer are rejected.

use std::collections::BTreeMap;
use std::io::Read;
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
use vf_pcf::{BundleInput, Verdict, build, open, replay};
use vf_policy::{Kernel, signing};
use vf_verify::Outcome;

const NAMES: &[&str] =
    &["A_owner", "A_admin", "A_member", "A_member2", "B_owner", "B_member", "C_owner", "C_member", "A_key_by_owner"];

fn lab() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

async fn twin(v: twinlab::Variant) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(v)).await.unwrap() });
    port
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

/// The suite scope as someone else would write it: their own scope id and their own principal names.
fn triager_scope(port: u16) -> (ScopeFile, FileVault) {
    let mut text =
        std::fs::read_to_string(lab().join("vf-tests/scope.toml")).unwrap().replace("8081", &port.to_string());
    text = text.replace("twinlab-vuln", "triager-lab").replace("9911", &vf_infra::free_local_port().to_string());
    for n in NAMES {
        text = text
            .replace(&format!("\nname = \"{n}\"\n"), &format!("\nname = \"tri_{n}\"\n"))
            .replace(&format!("vf://triager-lab/{n}\""), &format!("vf://triager-lab/tri_{n}\""))
            .replace(&format!("principal:{n}\""), &format!("principal:tri_{n}\""));
    }
    let scope = ScopeFile::load(&text).unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for n in NAMES {
        vault.push_str(&format!("[credential.\"vf://triager-lab/tri_{n}\"]\n{}", cred(n)));
    }
    (scope, FileVault::parse(&vault).unwrap())
}

struct Run {
    kernel: Kernel,
    client: Client,
    ledger: Ledger,
    /// Each party runs its own listener.
    infra: vf_infra::Infra,
}

async fn setup(scope: &ScopeFile, vault: FileVault, tag: &str) -> Run {
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let path = std::env::temp_dir().join(format!("vf-pcf-{}-{tag}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let infra = vf_infra::Infra::start(scope.infrastructure.as_ref().unwrap()).await.unwrap();
    Run {
        kernel,
        client: Client::new(scope.clone(), Arc::new(vault)).unwrap(),
        ledger: Ledger::create(&path).unwrap(),
        infra,
    }
}

#[tokio::test]
async fn every_finding_reproduces_for_someone_else_and_none_on_the_fixed_twin() {
    let dir = lab().join("vf-tests");
    let (operator_key, operator_pub) = signing::keygen().unwrap();

    // 1. The operator's run: every suite case on the vulnerable twin, a bundle per finding.
    let vuln = twin(twinlab::Variant::Vulnerable).await;
    let scope_text = std::fs::read_to_string(dir.join("scope.toml"))
        .unwrap()
        .replace("8081", &vuln.to_string())
        .replace("9911", &vf_infra::free_local_port().to_string());
    let scope = ScopeFile::load(&scope_text).unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for n in NAMES {
        vault.push_str(&format!("[credential.\"vf://twinlab-vuln/{n}\"]\n{}", cred(n)));
    }
    let mut op = setup(&scope, FileVault::parse(&vault).unwrap(), "operator").await;
    let suite: Suite = toml::from_str(&std::fs::read_to_string(dir.join("suite.toml")).unwrap()).unwrap();
    let gt = GroundTruth::parse(&std::fs::read_to_string(lab().join("ground_truth.toml")).unwrap()).unwrap();
    let load = |f: &str| TestFile::load_toml(&std::fs::read_to_string(dir.join(f)).unwrap()).unwrap();
    let mut bundles = Vec::new();
    {
        let mut exec = Executor::new(&mut op.kernel, &mut op.client, &mut op.ledger).with_infra(&op.infra);
        for (n, case) in suite.case.iter().enumerate() {
            let (test, subs) = (load(&case.test), case.subtests.iter().map(|s| load(s)).collect::<Vec<_>>());
            let mut cfg = RunConfig {
                campaign_key: [n as u8; 32],
                run_nonce: format!("op{n}"),
                approver: &mut LabAutoApprove,
                lab_intent: gt.intended(&case.scenario),
                ui: None,
            };
            let report = exec.run(&test, &subs, &mut cfg).await.unwrap();
            if let RunReport::Gated { outcome: Outcome::Finding(f), evidence } = &report {
                let (first, last) = exec.last_ledger_range().unwrap();
                let ledger = vf_ledger::read_range(exec.ledger_path(), first, last).unwrap();
                let bytes = build(&BundleInput {
                    test: &test,
                    subtests: &subs,
                    evidence,
                    finding: f,
                    scope: &scope,
                    scope_sha256: hex::encode(Sha256::digest(scope_text.as_bytes())),
                    ledger,
                    signing_key: &operator_key,
                    kb: None,
                })
                .unwrap();
                bundles.push((case.scenario.clone(), bytes));
            }
        }
    }
    assert_eq!(bundles.len(), 12, "one bundle per finding");
    let again = build_twice_is_identical(&bundles[0].1);
    assert!(again, "bundles are deterministic tar files");

    // 2. The triager: different scope, names, vault and ledger. Every finding reproduces.
    let trusted = vec![operator_pub.clone()];
    let (tri_scope, tri_vault) = triager_scope(vuln);
    let mut tri = setup(&tri_scope, tri_vault, "triager").await;
    {
        let mut exec = Executor::new(&mut tri.kernel, &mut tri.client, &mut tri.ledger).with_infra(&tri.infra);
        for (n, (scenario, bytes)) in bundles.iter().enumerate() {
            let b = open(bytes, &trusted, false).unwrap();
            let r = replay(&b, &mut exec, &BTreeMap::new(), &mut LabAutoApprove, [77; 32], &format!("tri{n}"))
                .await
                .unwrap();
            assert_eq!(r.verdict, Verdict::Reproduced, "{scenario}: {:?} bound {:?}", r.verdict, r.bound);
            assert!(
                r.bound.values().all(|p| p.starts_with("tri_")),
                "{scenario} ran with the triager's own principals"
            );
            if scenario == "F5" {
                assert_eq!(
                    r.bound["attacker"], "tri_A_key_by_owner",
                    "lineage kept: the owner-minted key, not a member login"
                );
            }
        }
    }

    // 3. The same bundles against the fixed twin: nothing reproduces.
    let fixed = twin(twinlab::Variant::Fixed).await;
    let (fx_scope, fx_vault) = triager_scope(fixed);
    let mut fx = setup(&fx_scope, fx_vault, "triager-fixed").await;
    let mut exec = Executor::new(&mut fx.kernel, &mut fx.client, &mut fx.ledger).with_infra(&fx.infra);
    for (n, (scenario, bytes)) in bundles.iter().enumerate() {
        let b = open(bytes, &trusted, false).unwrap();
        let r =
            replay(&b, &mut exec, &BTreeMap::new(), &mut LabAutoApprove, [78; 32], &format!("fx{n}")).await.unwrap();
        assert_eq!(r.verdict, Verdict::NotReproduced, "{scenario} on the fixed twin");
    }

    // 4. Tampering and trust.
    let (_, other_pub) = signing::keygen().unwrap();
    assert!(open(&bundles[0].1, &[other_pub], false).is_err(), "an untrusted signer is rejected");
    assert!(open(&bundles[0].1, &[], true).is_ok_and(|b| !b.signer_trusted), "unless explicitly allowed, and flagged");
    let tampered = tamper(&bundles[0].1, "evidence.json");
    let err = open(&tampered, &trusted, false).unwrap_err().to_string();
    assert!(err.contains("evidence.json doesn't match its hash"), "{err}");
}

fn build_twice_is_identical(bytes: &[u8]) -> bool {
    // Re-pack the same files and compare: deterministic headers mean identical archives.
    let mut entries = Vec::new();
    let mut a = tar::Archive::new(bytes);
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let p = e.path().unwrap().to_string_lossy().into_owned();
        let mut d = Vec::new();
        e.read_to_end(&mut d).unwrap();
        assert_eq!((e.header().mtime().unwrap(), e.header().uid().unwrap(), e.header().mode().unwrap()), (0, 0, 0o644));
        entries.push((p, d));
    }
    let mut sorted = entries.clone();
    sorted.sort();
    entries == sorted
}

/// Flip one byte of a file inside the bundle, keeping the tar valid.
fn tamper(bytes: &[u8], target: &str) -> Vec<u8> {
    let mut out = tar::Builder::new(Vec::new());
    let mut a = tar::Archive::new(bytes);
    for e in a.entries().unwrap() {
        let mut e = e.unwrap();
        let p = e.path().unwrap().to_string_lossy().into_owned();
        let mut d = Vec::new();
        e.read_to_end(&mut d).unwrap();
        if p == target {
            let i = d.iter().position(|b| *b == b'a').unwrap();
            d[i] = b'b';
        }
        let mut h = tar::Header::new_ustar();
        h.set_size(d.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        out.append_data(&mut h, &p, d.as_slice()).unwrap();
    }
    out.into_inner().unwrap()
}
