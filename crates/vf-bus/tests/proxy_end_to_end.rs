//! A browser pointed at the vf proxy: in-scope test-account traffic is recorded; everything else is blocked.

use std::sync::Arc;

use chrono::Utc;
use serde_json::json;
use tokio::sync::Mutex;
use vf_bus::history::{Filter, History};
use vf_bus::proxy::{ProxyState, router};
use vf_core::scope::ScopeFile;
use vf_http::{Client, FileVault, Vault};
use vf_ledger::Ledger;
use vf_policy::Kernel;

const SCOPE: &str = include_str!("../../../lab/twinlab/vf-tests/scope.toml");

async fn serve(app: axum::Router) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    port
}

#[tokio::test]
async fn browser_through_the_proxy() {
    let twin = serve(twinlab::router(twinlab::Variant::Vulnerable)).await;
    let scope =
        ScopeFile::load(&SCOPE.replace(", login = \"password\"", "").replace("8081", &twin.to_string())).unwrap();
    let vault_src = "format = \"vf.vault/1\"\n[credential.\"vf://twinlab-vuln/A_member\"]\nbearer = \"lab-A_member\"\n";
    let vault: Arc<dyn Vault> = Arc::new(FileVault::parse(vault_src).unwrap());
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let dir = std::env::temp_dir();
    let (lp, dbp) = (
        dir.join(format!("vf-proxy-{}.jsonl", std::process::id())),
        dir.join(format!("vf-proxy-{}.sqlite", std::process::id())),
    );
    let _ = (std::fs::remove_file(&lp), std::fs::remove_file(&dbp));
    let state = Arc::new(Mutex::new(ProxyState {
        client: Client::new(scope.clone(), vault.clone()).unwrap(),
        kernel,
        ledger: Ledger::create(&lp).unwrap(),
        history: History::open(&dbp).unwrap(),
        scope: scope.clone(),
        vault,
        as_principal: None,
        tap: Vec::new(),
    }));
    let proxy = serve(router(state.clone())).await;

    let browser = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{proxy}")).unwrap())
        .build()
        .unwrap();
    let base = format!("http://127.0.0.1:{twin}");
    let send = |m: reqwest::Method, path: &str, token: Option<&str>| {
        let mut r = browser.request(m, format!("{base}{path}"));
        if let Some(t) = token {
            r = r.bearer_auth(t).header("cookie", "theme=dark");
        }
        r
    };

    let r = send(reqwest::Method::GET, "/api/v1/invoices", Some("lab-A_member")).send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.headers()["x-vf-proxy"].to_str().unwrap()), (200, "recorded"));

    let r = send(reqwest::Method::POST, "/api/v1/invoices", Some("lab-A_member"))
        .json(&json!({"note": "clicked-in-browser", "amount": 5}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "a write the person made is sent, with the click as its approval");

    let blocked = [
        send(reqwest::Method::GET, "/lab/health", None).send().await.unwrap(),
        send(reqwest::Method::GET, "/api/v1/invoices", Some("a-real-users-token")).send().await.unwrap(),
        browser.get("http://example.com/").send().await.unwrap(),
    ];
    for b in blocked {
        assert_eq!((b.status().as_u16(), b.headers()["x-vf-proxy"].to_str().unwrap()), (403, "refused"));
    }

    let st = state.lock().await;
    let rows = st.history.query(&Filter { principal: Some("A_member".into()), ..Default::default() }).unwrap();
    assert_eq!(rows.len(), 2, "only the two allowed requests are in history");
    assert!(rows.iter().all(|x| x.source == "proxy"));
    drop(st);
    let ledger = std::fs::read_to_string(&lp).unwrap();
    assert!(ledger.contains("operator (manual browser)"), "the write's approval is ledgered");
    assert_eq!(ledger.matches("proxy_blocked").count(), 3);
    assert!(vf_ledger::verify_file(&lp).is_ok());
    let db = String::from_utf8_lossy(&std::fs::read(&dbp).unwrap()).into_owned();
    assert!(!db.contains("lab-A_member") && !db.contains("a-real-users-token"), "no credential in history");
    assert!(!ledger.contains("lab-A_member") && !ledger.contains("a-real-users-token"), "no credential in the ledger");
    let _ = (std::fs::remove_file(&lp), std::fs::remove_file(&dbp));
}
