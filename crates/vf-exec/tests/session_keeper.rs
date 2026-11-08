//! Session Keeper, end to end on the twin: principals log in through the scope's declared recipe, a session
//! the app revokes mid-run is re-established and the request resent, a second factor goes to a person (and
//! without one the principal's work stops), and no password, code or session token reaches the ledger.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use vf_core::dsl::TestFile;
use vf_core::scope::ScopeFile;
use vf_exec::{Approver, Executor, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::{Kernel, RequestIntent};
use vf_verify::Outcome;

fn lab_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

/// The twin on its own thread and runtime, so a test approver can call it synchronously.
fn twin() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            l.set_nonblocking(true).unwrap();
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap();
        });
    });
    port
}

/// A lab-control call, outside vf (lab endpoints are out of scope).
fn lab_call(port: u16, method: &str, path: &str) -> String {
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(c, "{method} {path} HTTP/1.1\r\nHost: lab\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default()
}

/// Approves lab writes; optionally revokes every session at the first approval; answers a second factor by
/// reading the code from the user's lab mailbox, the way a person would read it off their phone.
struct Operator {
    port: u16,
    revoke_once: AtomicBool,
    answers_second_factor: bool,
    asked: Vec<String>,
}

impl Approver for Operator {
    fn approve(&mut self, _: &RequestIntent, _: &str) -> Option<String> {
        if self.revoke_once.swap(false, Ordering::SeqCst) {
            lab_call(self.port, "POST", "/lab/sessions/expire");
        }
        Some("operator (lab test)".into())
    }
    fn lab_only(&self) -> bool {
        true
    }
    fn ask_human(&mut self, principal: &str, _question: &str) -> Option<String> {
        self.asked.push(principal.to_string());
        if !self.answers_second_factor {
            return None;
        }
        let inbox: serde_json::Value =
            serde_json::from_str(&lab_call(self.port, "GET", &format!("/lab/mailbox/{principal}"))).unwrap();
        inbox.as_array()?.iter().rev().find_map(|m| m["mfa_code"].as_str().map(String::from))
    }
}

struct Run {
    report: RunReport,
    ledger: String,
    failure: Option<String>,
    asked: Vec<String>,
}

async fn run_h1(owner: &str, attacker: &str, revoke: bool, answers: bool) -> Run {
    let port = twin();
    let text = std::fs::read_to_string(lab_dir().join("vf-tests/scope.toml")).unwrap();
    // B_owner logs in too here (its login asks for a second factor).
    let text = text.replace(
        r#"auth = { kind = "bearer", vault_ref = "vf://twinlab-vuln/B_owner" }"#,
        r#"auth = { kind = "bearer", vault_ref = "vf://twinlab-vuln/B_owner", login = "password" }"#,
    );
    let scope = ScopeFile::load(&text.replace("8081", &port.to_string())).unwrap();
    assert!(scope.principal("B_owner").unwrap().auth.login.is_some());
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
    let test = std::fs::read_to_string(lab_dir().join("vf-tests/h1-invoice-bola.vft.toml")).unwrap();
    let test = TestFile::load_toml(
        &test
            .replace(
                r#"owner = { type = "principal", value = "A_member" }"#,
                &format!(r#"owner = {{ type = "principal", value = "{owner}" }}"#),
            )
            .replace(
                r#"attacker = { type = "principal", value = "B_member" }"#,
                &format!(r#"attacker = {{ type = "principal", value = "{attacker}" }}"#),
            ),
    )
    .unwrap();
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let path = std::env::temp_dir()
        .join(format!("vf-session-{}-{owner}-{attacker}-{revoke}-{answers}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut ledger = Ledger::create(&path).unwrap();
    let mut op = Operator { port, revoke_once: AtomicBool::new(revoke), answers_second_factor: answers, asked: vec![] };
    let (report, failure) = {
        let mut exec = Executor::new(&mut kernel, &mut client, &mut ledger);
        let mut cfg = RunConfig {
            campaign_key: [4; 32],
            run_nonce: "sk".into(),
            approver: &mut op,
            lab_intent: Some(false),
            ui: None,
        };
        let report = exec.run(&test, &[], &mut cfg).await.unwrap();
        (report, exec.session_failure().map(String::from))
    };
    let ledger_text = std::fs::read_to_string(&path).unwrap();
    vf_ledger::verify_file(&path).unwrap();
    for secret in ["pw-B_member", "pw-B_owner", "lsess_", "lab-B_member"] {
        assert!(!ledger_text.contains(secret), "{secret} reached the ledger");
    }
    Run { report, ledger: ledger_text, failure, asked: op.asked }
}

fn notes(ledger: &str, action: &str) -> usize {
    ledger
        .lines()
        .filter(|l| l.contains(r#""event":"session""#) && l.contains(&format!(r#""action":"{action}""#)))
        .count()
}

#[tokio::test]
async fn each_clean_session_logs_in_and_a_revoked_session_is_re_established() {
    // B_member (password login) owns the invoice; the first approved write happens right after it logged in,
    // and the approver revokes every session then: the app answers 401, vf logs in again and resends.
    let r = run_h1("B_member", "A_member", true, false).await;
    assert!(matches!(&r.report, RunReport::Gated { outcome: Outcome::Finding(_), .. }), "{:?}", r.report);
    assert_eq!(notes(&r.ledger, "rejected_by_app"), 1, "the revoked session was noticed once");
    assert_eq!(notes(&r.ledger, "logged_in"), 3, "a login per clean session, plus the re-login");
    assert!(r.ledger.contains(r#""role":"session""#) && r.ledger.contains(r#""login":"password""#));
    assert!(r.asked.is_empty(), "no second factor for B_member");
}

#[tokio::test]
async fn a_second_factor_comes_from_a_person() {
    let r = run_h1("B_owner", "A_member", false, true).await;
    assert!(matches!(&r.report, RunReport::Gated { outcome: Outcome::Finding(_), .. }), "{:?}", r.report);
    assert_eq!(r.asked, vec!["B_owner", "B_owner"], "asked once per clean session");
    assert_eq!(notes(&r.ledger, "asked_a_person"), 2);
    assert!(r.ledger.contains("session-second-factor"));
}

#[tokio::test]
async fn without_a_person_the_principal_waits_and_vf_never_answers_it() {
    let r = run_h1("B_owner", "A_member", false, false).await;
    match &r.report {
        RunReport::Stopped { reason } => assert!(reason.contains("B_owner needs a second factor"), "{reason}"),
        other => panic!("expected a stop, got {other:?}"),
    }
    assert_eq!(r.failure.as_deref(), Some("B_owner"), "the executor names whose session is dead");
    assert!(!r.ledger.contains("session-second-factor"), "no second-factor request was attempted");
}
