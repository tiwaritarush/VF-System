//! "Twins differ only by the fix": the same benign request sequence gives byte-identical responses.
//!
//! The corpus exercises every endpoint without touching a planted bug. If a change makes the twins
//! diverge outside a fix point, this fails.

mod common;

use common::Lab;
use serde_json::{Value, json};
use twinlab::Variant;

struct Step {
    method: &'static str,
    path: String,
    as_: Option<&'static str>,
    body: Option<Value>,
}

fn step(method: &'static str, path: &str, as_: Option<&'static str>, body: Option<Value>) -> Step {
    Step { method, path: path.to_string(), as_, body }
}

fn corpus() -> Vec<Step> {
    vec![
        step("GET", "/api/v1/invoices", None, None),
        step("GET", "/api/v1/invoices", Some("A_owner"), None),
        step("POST", "/api/v1/invoices", Some("A_member"), Some(json!({"note": "mine", "amount": 3}))),
        step("GET", "/api/v1/invoices/1003", Some("A_member"), None),
        step("GET", "/api/v1/invoices/1003", Some("A_owner"), None),
        step("GET", "/api/v1/invoices/999999", Some("A_owner"), None),
        step("GET", "/api/v2/invoices/1001", Some("A_member"), None),
        step("GET", "/api/v2/invoices/1001", Some("B_member"), None),
        step("GET", "/pay/A/invoices", None, None),
        step("GET", "/pay/Z/invoices", None, None),
        step("POST", "/api/v1/invoices", Some("A_member"), Some(json!({"note": 1}))),
        step("GET", "/api/v1/projects/prj_a1", Some("A_member"), None),
        step("GET", "/api/v1/projects/prj_a1", Some("A_admin"), None),
        step("GET", "/api/v1/projects/prj_a2", Some("A_member"), None),
        step("GET", "/api/v1/projects/prj_b1", Some("A_owner"), None),
        step("PUT", "/api/v1/projects/prj_a1/notes", Some("A_admin"), Some(json!({"internal_notes": "n"}))),
        step("PUT", "/api/v1/projects/prj_a1/notes", Some("A_member"), Some(json!({"internal_notes": "n"}))),
        step("GET", "/api/v1/export/projects", Some("A_admin"), None),
        step("GET", "/api/v1/events", Some("A_member"), None),
        step("POST", "/api/v1/events", Some("A_member"), Some(json!({"project_id": "prj_a1", "message": "hello"}))),
        step("POST", "/api/v1/events", Some("A_member"), Some(json!({"project_id": "prj_a2", "message": "nope"}))),
        step("GET", "/api/v1/events", Some("A_admin"), None),
        step("GET", "/api/v1/events/evt_000000000000000000000000", Some("A_member"), None),
        step("POST", "/api/v1/keys", Some("A_owner"), Some(json!({"name": "ci"}))),
        step("POST", "/api/v1/keys", Some("A_member"), Some(json!({"role_id": "auditor"}))),
        step("POST", "/api/v1/keys", Some("A_member"), Some(json!({"role_id": "nope"}))),
        step("POST", "/api/v1/keys", Some("A_member"), Some(json!({"level": "owner"}))),
        step("POST", "/api/v1/keys", Some("A_member"), Some(json!({"scopes": [], "role_id": "auditor"}))),
        step("GET", "/api/v1/webhooks", Some("A_admin"), None),
        step("GET", "/api/v1/webhooks", Some("B_owner"), None),
        step("GET", "/api/v1/account", Some("A_member"), None),
        step("GET", "/api/v1/account/settings", Some("B_member"), None),
        step("GET", "/api/v1/me", Some("A_member"), None),
        step("PATCH", "/api/v1/me", Some("A_member"), Some(json!({"display_name": "Ann"}))),
        step("GET", "/api/v1/users", Some("A_admin"), None),
        step("GET", "/api/v1/users", Some("A_member"), None),
        step("DELETE", "/api/v1/projects/prj_a2", Some("A_admin"), None),
        step("DELETE", "/api/v2/projects/prj_a1", Some("A_member"), None),
        step("DELETE", "/api/v1/invoices/1003", Some("A_member"), None),
        step("DELETE", "/api/v1/invoices/1001", Some("A_member"), None),
        step("POST", "/auth/magic-link", None, Some(json!({"email": "nobody@lab.test"}))),
        step("POST", "/auth/magic/ml_missing", None, None),
        step("GET", "/docs/roles", None, None),
        step("GET", "/static/app.js", None, None),
        step("GET", "/app/activity.html", None, None),
        step("GET", "/api/v1/activity", None, None),
        step("GET", "/api/v1/projects/prj_b_public", Some("A_member"), None),
        step("GET", "/api/v1/invoices", Some("not-a-user"), None),
        step("POST", "/api/v1/projects", Some("A_admin"), Some(json!({"name": "new", "members": ["A_member"]}))),
        step("POST", "/api/v1/projects", Some("A_member"), Some(json!({"name": "nope"}))),
        step("POST", "/api/v1/projects", Some("A_admin"), Some(json!({"name": "x", "members": ["B_member"]}))),
        step("DELETE", "/api/v1/events/evt_000000000000000000000000", Some("A_member"), None),
        step("GET", "/api/v1/keys", Some("A_owner"), None),
        step("GET", "/api/v1/keys", Some("A_member"), None),
        step("GET", "/api/v1/keys?unrestricted=true", Some("A_owner"), None),
        step("GET", "/api/v1/users", Some("C_owner"), None),
        step("GET", "/api/v1/keys/key_seed_a", Some("A_admin"), None),
        step("GET", "/api/v1/keys/key_seed_a", Some("B_owner"), None),
        step("DELETE", "/api/v1/keys/key_missing", Some("A_owner"), None),
        step("PUT", "/api/v1/webhooks/wh_a/secret", Some("A_member"), Some(json!({"signing_secret": "s"}))),
        step("PUT", "/api/v1/webhooks/wh_a/secret", Some("A_admin"), Some(json!({"signing_secret": "s"}))),
        step("GET", "/api/v1/users/A_member", Some("A_admin"), None),
        step("GET", "/api/v1/users/B_member", Some("A_admin"), None),
        step("PUT", "/api/v1/users/A_member2/role", Some("A_admin"), Some(json!({"role": "admin"}))),
        step("PUT", "/api/v1/users/A_member2/role", Some("A_owner"), Some(json!({"role": "member"}))),
        step("PUT", "/api/v1/webhooks/wh_a", Some("A_member"), Some(json!({"url": "http://127.0.0.1:9/in"}))),
        step("PUT", "/api/v1/webhooks/wh_a", Some("A_admin"), Some(json!({"url": "https://evil.example/in"}))),
        step("POST", "/api/v1/webhooks/wh_a/ping", Some("A_admin"), Some(json!({"message": "seed url, not loopback"}))),
        step("PUT", "/api/v1/webhooks/wh_a", Some("A_admin"), Some(json!({"url": "http://127.0.0.1:9/in"}))),
        step("POST", "/api/v1/webhooks/wh_a/ping", Some("A_admin"), Some(json!({"message": "nobody listens"}))),
        step("POST", "/api/v1/webhooks/wh_a/ping", Some("A_member"), Some(json!({"message": "no"}))),
        step("POST", "/auth/login", None, Some(json!({"username": "A_member", "password": "wrong"}))),
        step("POST", "/auth/login", None, Some(json!({"username": "A_member", "password": "pw-A_member"}))),
        step("POST", "/auth/login", None, Some(json!({"username": "B_owner", "password": "pw-B_owner"}))),
        step("POST", "/auth/login/mfa", None, Some(json!({"challenge": "mfa_missing", "code": "000000"}))),
        step("GET", "/api/v1/directory?email=nobody@lab.test", Some("A_member"), None),
        step("GET", "/api/v1/directory?email=b_owner@lab.test", None, None),
        step("GET", "/api/v1/me", Some("vfk_seed_a_owner_minted_member"), None),
        step("GET", "/api/v1/invoices", Some("vfk_seed_a_owner_minted_member"), None),
        // The console states intent: it has to be the same on both twins, for every role.
        step("GET", "/app/console", Some("A_member"), None),
        step("GET", "/app/console", Some("A_owner"), None),
        step("GET", "/app/console", Some("B_member"), None),
    ]
}

#[tokio::test]
async fn benign_requests_get_identical_responses() {
    let (vuln, fixed) = (Lab::new(Variant::Vulnerable), Lab::new(Variant::Fixed));
    for (n, s) in corpus().into_iter().enumerate() {
        let a = vuln.call(s.method, &s.path, s.as_, s.body.clone()).await;
        let b = fixed.call(s.method, &s.path, s.as_, s.body).await;
        assert_eq!(a, b, "step {n}: {} {} as {:?} differs between twins", s.method, s.path, s.as_);
    }
}

#[tokio::test]
async fn the_corpus_covers_every_route() {
    let src = include_str!("../src/api.rs");
    let corpus = corpus();
    for line in src.lines().filter(|l| l.trim_start().starts_with(".route(\"")) {
        let route = line.split('"').nth(1).unwrap();
        if route.starts_with("/lab/") {
            continue;
        }
        let prefix = route.split('{').next().unwrap();
        assert!(corpus.iter().any(|s| s.path.starts_with(prefix)), "no benign corpus request for {route}");
    }
}
