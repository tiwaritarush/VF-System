//! HTTPS through the proxy: the browser trusts only vf's interception CA; vf-http verifies the target's
//! real certificate (a lab CA) separately. Out-of-scope origins are never intercepted or tunneled.

use std::sync::Arc;

use axum::body::Body;
use chrono::Utc;
use tokio::sync::Mutex;
use tower::ServiceExt;
use vf_bus::history::{Filter, History};
use vf_bus::proxy::{ProxyState, serve};
use vf_bus::tls::InterceptionCa;
use vf_core::scope::ScopeFile;
use vf_http::{Client, FileVault, Vault};
use vf_ledger::Ledger;
use vf_policy::Kernel;

const SCOPE: &str = include_str!("../../../lab/twinlab/vf-tests/scope.toml");

/// The vulnerable twin over TLS, with a certificate from its own lab CA.
async fn https_twin(target_ca: &InterceptionCa) -> u16 {
    let cfg = target_ca.server_config("localhost").unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let app = twinlab::router(twinlab::Variant::Vulnerable);
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (cfg, app) = (cfg.clone(), app.clone());
            tokio::spawn(async move {
                let Ok(tls) = tokio_rustls::TlsAcceptor::from(cfg).accept(s).await else { return };
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    app.clone().oneshot(req.map(Body::new))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    port
}

#[tokio::test]
async fn browser_https_is_intercepted_only_for_in_scope_origins() {
    let target_ca = InterceptionCa::generate().unwrap();
    let vf_ca = Arc::new(InterceptionCa::generate().unwrap());
    let port = https_twin(&target_ca).await;
    let origin = format!("https://localhost:{port}");

    let scope = ScopeFile::load(&SCOPE.replace(", login = \"password\"", "").replace("http://127.0.0.1:8081", &origin))
        .unwrap();
    let vault: Arc<dyn Vault> = Arc::new(
        FileVault::parse(
            "format = \"vf.vault/1\"\n[credential.\"vf://twinlab-vuln/A_member\"]\nbearer = \"lab-A_member\"\n",
        )
        .unwrap(),
    );
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), 1).unwrap();
    let client = Client::with_roots(scope.clone(), vault.clone(), &[target_ca.cert_pem().as_bytes().to_vec()]).unwrap();
    let lp = std::env::temp_dir().join(format!("vf-https-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&lp);
    let state = Arc::new(Mutex::new(ProxyState {
        kernel,
        client,
        ledger: Ledger::create(&lp).unwrap(),
        history: History::in_memory().unwrap(),
        scope,
        vault,
        as_principal: None,
        tap: Vec::new(),
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pport = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, state.clone(), Some(vf_ca.clone()), std::future::pending()));

    // The browser trusts vf's CA and nothing else, so a successful request proves interception.
    let browser = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{pport}")).unwrap())
        .tls_certs_only([reqwest::Certificate::from_pem(vf_ca.cert_pem().as_bytes()).unwrap()])
        .build()
        .unwrap();
    let r = browser.get(format!("{origin}/api/v1/invoices")).bearer_auth("lab-A_member").send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.headers()["x-vf-proxy"].to_str().unwrap()), (200, "recorded"));
    assert!(r.text().await.unwrap().contains("A seed invoice"));

    let r =
        browser.get(format!("{origin}/api/v1/invoices")).bearer_auth("lab-not-a-test-account").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403, "unknown credentials are blocked inside TLS too");

    assert!(browser.get("https://example.com/").send().await.is_err(), "out-of-scope CONNECT is refused, not tunneled");

    let st = state.lock().await;
    let rows = st.history.query(&Filter { principal: Some("A_member".into()), ..Default::default() }).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].url.starts_with(&origin) && rows[0].template == "/invoices", "{}", rows[0].url);
    drop(st);
    let ledger = std::fs::read_to_string(&lp).unwrap();
    assert!(ledger.contains("\"host\":\"example.com\"") && !ledger.contains("lab-A_member"));
    let _ = std::fs::remove_file(&lp);
}
