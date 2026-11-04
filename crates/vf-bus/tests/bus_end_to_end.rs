//! The bus on the twin lab: a HAR exported from a "browser" session, imported with attribution and no
//! credentials stored, then replayed as other principals through the kernel.

use std::sync::Arc;

use chrono::Utc;
use serde_json::{Value, json};
use vf_bus::har::import_har;
use vf_bus::history::{Filter, History};
use vf_bus::replay::{Mutation, Replayer};
use vf_core::scope::ScopeFile;
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::{DenyWrites, Kernel, LabAutoApprove};

const SCOPE: &str = include_str!("../../../lab/twinlab/vf-tests/scope.toml");

async fn twin(v: twinlab::Variant) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(v)).await.unwrap() });
    port
}

/// What a person's browser would have done as A_member, captured as HAR (with the live token in it).
async fn browse_and_export(port: u16) -> String {
    let http = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}/api/v1");
    let created: Value = http
        .post(format!("{base}/invoices"))
        .bearer_auth("lab-A_member")
        .json(&json!({"note": "browser-note-7781", "amount": 42}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = created["id"].as_u64().unwrap();
    let detail = http.get(format!("{base}/invoices/{id}")).bearer_auth("lab-A_member").send().await.unwrap();
    let detail_status = detail.status().as_u16();
    let detail_body = detail.text().await.unwrap();
    let entry = |method: &str, url: String, auth: Option<&str>, post: Option<String>, status: u16, body: String| {
        let mut headers = vec![json!({"name": "Accept", "value": "application/json"})];
        if let Some(a) = auth {
            headers.push(json!({"name": "Authorization", "value": a}));
            headers.push(json!({"name": "Cookie", "value": "theme=dark"}));
        }
        let mut req = json!({"method": method, "url": url, "headers": headers});
        if let Some(p) = post {
            req["postData"] = json!({"mimeType": "application/json", "text": p});
        }
        json!({"request": req, "response": {"status": status, "headers": [{"name": "Set-Cookie", "value": "sid=abc123; HttpOnly"}], "content": {"text": body}}})
    };
    json!({"log": {"version": "1.2", "entries": [
        entry("POST", format!("{base}/invoices"), Some("Bearer lab-A_member"),
              Some(json!({"note": "browser-note-7781", "amount": 42}).to_string()), 201, created.to_string()),
        entry("GET", format!("{base}/invoices/{id}"), Some("Bearer lab-A_member"), None, detail_status, detail_body),
        entry("GET", format!("{base}/invoices"), Some("Bearer someone-elses-token"), None, 200, "[]".into()),
        entry("GET", "https://fonts.example.com/inter.woff2".into(), None, None, 200, "".into()),
    ]}})
    .to_string()
}

struct Setup {
    scope: ScopeFile,
    kernel: Kernel,
    client: Client,
    vault: FileVault,
    ledger: Ledger,
    ledger_path: std::path::PathBuf,
    db_path: std::path::PathBuf,
}

fn setup(port: u16, tag: &str) -> Setup {
    let scope =
        ScopeFile::load(&SCOPE.replace(", login = \"password\"", "").replace("8081", &port.to_string())).unwrap();
    let vault_text: String = ["A_owner", "A_member", "B_member"]
        .iter()
        .map(|p| format!("[credential.\"vf://twinlab-vuln/{p}\"]\nbearer = \"lab-{p}\"\n"))
        .collect();
    let vault_src = format!("format = \"vf.vault/1\"\n{vault_text}");
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault_src).unwrap())).unwrap();
    let dir = std::env::temp_dir();
    let ledger_path = dir.join(format!("vf-bus-{}-{tag}.jsonl", std::process::id()));
    let db_path = dir.join(format!("vf-bus-{}-{tag}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&ledger_path);
    let _ = std::fs::remove_file(&db_path);
    Setup {
        ledger: Ledger::create(&ledger_path).unwrap(),
        vault: FileVault::parse(&vault_src).unwrap(),
        scope,
        kernel,
        client,
        ledger_path,
        db_path,
    }
}

#[tokio::test]
async fn har_import_attributes_principals_and_stores_no_credentials() {
    let port = twin(twinlab::Variant::Vulnerable).await;
    let s = setup(port, "import");
    let har = browse_and_export(port).await;
    let mut h = History::open(&s.db_path).unwrap();
    let rep = import_har(&har, &s.scope, &s.vault, &mut h).unwrap();
    assert_eq!((rep.imported, rep.out_of_scope, rep.unattributed), (3, 1, 1), "{rep:?}");

    let mine = h.query(&Filter { principal: Some("A_member".into()), ..Default::default() }).unwrap();
    assert_eq!(mine.len(), 2);
    let detail = h.query(&Filter { template: Some("/invoices/{id}".into()), ..Default::default() }).unwrap();
    assert_eq!(
        (detail.len(), detail[0].resource.as_deref(), detail[0].door.as_deref()),
        (1, Some("invoices"), Some("api-v1"))
    );
    assert_eq!(h.query(&Filter { param: Some("amount".into()), ..Default::default() }).unwrap().len(), 1);
    assert!(
        detail[0]
            .req_headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie"))
    );
    drop(h);

    let bytes = std::fs::read(&s.db_path).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    for secret in ["lab-A_member", "someone-elses-token", "abc123"] {
        assert!(!text.contains(secret), "{secret} reached the history store");
    }
    std::fs::remove_file(&s.db_path).unwrap();
    std::fs::remove_file(&s.ledger_path).unwrap();
}

async fn replay_detail_as(variant: twinlab::Variant, tag: &str) -> (vf_bus::replay::Replay, vf_bus::replay::Replay) {
    let port = twin(variant).await;
    let mut s = setup(port, tag);
    let har = browse_and_export(port).await;
    let mut h = History::open(&s.db_path).unwrap();
    import_har(&har, &s.scope, &s.vault, &mut h).unwrap();
    let id = h.query(&Filter { template: Some("/invoices/{id}".into()), ..Default::default() }).unwrap()[0].id;
    let mut r = Replayer {
        kernel: &mut s.kernel,
        client: &mut s.client,
        ledger: &mut s.ledger,
        history: &mut h,
        scope: &s.scope,
    };
    let as_b = r.replay(id, "B_member", &[], &mut DenyWrites).await.unwrap();
    let anon = r.strip_auth(id, &mut DenyWrites).await.unwrap();
    assert_eq!(anon.replayed.status, 401);
    assert_eq!(as_b.replayed.parent, Some(id));
    assert!(vf_ledger::verify_file(&s.ledger_path).unwrap().entries >= 4);
    drop(h);
    std::fs::remove_file(&s.db_path).unwrap();
    std::fs::remove_file(&s.ledger_path).unwrap();
    (as_b, anon)
}

#[tokio::test]
async fn replay_as_other_tenant_is_a_lead_on_the_vulnerable_twin() {
    let (as_b, _) = replay_detail_as(twinlab::Variant::Vulnerable, "vuln").await;
    assert!(as_b.comparison.same_body, "B got A's exact invoice");
    assert!(as_b.comparison.shared_values.contains(&"browser-note-7781".to_string()));
}

#[tokio::test]
async fn replay_on_the_fixed_twin_shows_why_status_is_not_proof() {
    let (as_b, _) = replay_detail_as(twinlab::Variant::Fixed, "fixed").await;
    assert!(as_b.comparison.same_status, "the fixed twin also answers 200");
    assert!(!as_b.comparison.same_body && as_b.comparison.shared_values.is_empty());
}

#[tokio::test]
async fn mutations_are_writes_and_need_approval() {
    let port = twin(twinlab::Variant::Vulnerable).await;
    let mut s = setup(port, "mutate");
    let har = browse_and_export(port).await;
    let mut h = History::open(&s.db_path).unwrap();
    import_har(&har, &s.scope, &s.vault, &mut h).unwrap();
    let post = h
        .query(&Filter { template: Some("/invoices".into()), principal: Some("A_member".into()), ..Default::default() })
        .unwrap()[0]
        .id;
    let mut r = Replayer {
        kernel: &mut s.kernel,
        client: &mut s.client,
        ledger: &mut s.ledger,
        history: &mut h,
        scope: &s.scope,
    };
    let m = [Mutation::Body { name: "amount".into(), value: json!(-1) }];
    assert!(matches!(
        r.replay(post, "A_member", &m, &mut DenyWrites).await,
        Err(vf_bus::replay::BusError::NotApproved)
    ));
    let done = r.replay(post, "A_member", &m, &mut LabAutoApprove).await.unwrap();
    assert_eq!(done.replayed.status, 201);
    let body: Value = serde_json::from_slice(&done.replayed.resp_body).unwrap();
    assert_eq!(body["amount"], json!(-1), "the mutated field was sent");
    drop(h);
    std::fs::remove_file(&s.db_path).unwrap();
    std::fs::remove_file(&s.ledger_path).unwrap();
}
