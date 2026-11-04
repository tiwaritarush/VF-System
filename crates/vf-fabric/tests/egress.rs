//! The egress proxy on its own (no Docker): what a tool can and can't get through it.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use vf_core::scope::CapabilityClass;
use vf_fabric::egress::{EgressState, serve};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::Kernel;

async fn send(proxy: u16, raw: String) -> String {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    c.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_in_scope_reads_get_through_and_without_credentials() {
    let port = common::twin().await;
    let (outside, hits) = common::outside().await;
    let scope = common::scope(port);
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), 1).unwrap();
    let vault = Arc::new(FileVault::parse("format = \"vf.vault/1\"").unwrap());
    let client = Client::new(scope, vault).unwrap();
    let ledger_path = std::env::temp_dir().join(format!("vf-fabric-egress-{}.jsonl", std::process::id()));
    let ledger = Ledger::create(&ledger_path).unwrap();
    let state = Arc::new(Mutex::new(EgressState::new(kernel, client, ledger, CapabilityClass::C2, "test", 5, 50)));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = l.local_addr().unwrap().port();
    tokio::spawn(serve(l, state.clone()));
    let base = format!("http://127.0.0.1:{port}");

    // An in-scope read goes through the kernel and comes back.
    let ok = send(proxy, format!("GET {base}/docs/roles HTTP/1.1\r\nHost: x\r\n\r\n")).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok.contains("Members can view account settings"));

    // A credential the tool brings is dropped: the twin sees an anonymous request.
    let creds = send(
        proxy,
        format!("GET {base}/api/v1/invoices HTTP/1.1\r\nAuthorization: Bearer lab-A_owner\r\nCookie: s=1\r\n\r\n"),
    )
    .await;
    assert!(creds.starts_with("HTTP/1.1 401"), "the tool's Authorization header isn't forwarded: {creds}");

    // Writes, out-of-scope hosts, the scope's own exclusions and tunnels out of scope are all refused.
    let post = send(proxy, format!("POST {base}/api/v1/invoices HTTP/1.1\r\ncontent-length: 2\r\n\r\n{{}}")).await;
    let other = send(proxy, format!("GET http://127.0.0.1:{outside}/ HTTP/1.1\r\n\r\n")).await;
    let excluded = send(proxy, format!("GET {base}/lab/reset HTTP/1.1\r\n\r\n")).await;
    let tunnel = send(proxy, format!("CONNECT 127.0.0.1:{outside} HTTP/1.1\r\n\r\n")).await;
    let origin_form = send(proxy, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".into()).await;
    for r in [&post, &other, &excluded, &tunnel, &origin_form] {
        assert!(r.starts_with("HTTP/1.1 403") && r.contains("x-vf-egress: refused"), "{r}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the out-of-scope server was never reached");

    // The budget is per run: 5 requests, two used; three more succeed and the next is refused.
    for _ in 0..3 {
        assert!(send(proxy, format!("GET {base}/docs/roles HTTP/1.1\r\n\r\n")).await.starts_with("HTTP/1.1 200"));
    }
    let spent = send(proxy, format!("GET {base}/docs/roles HTTP/1.1\r\n\r\n")).await;
    assert!(spent.contains("budget is spent"), "{spent}");

    let s = state.lock().await;
    assert_eq!((s.allowed, s.blocked), (5, 5));
    assert!(s.refused.contains(&format!("{base}/lab/reset")) && s.refused.contains(&format!("127.0.0.1:{outside}")));
    drop(s);
    let v = vf_ledger::verify_file(&ledger_path).unwrap();
    assert!(v.entries >= 15, "every request, response and refusal is in the ledger: {}", v.entries);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passive_tool_reaches_the_declared_sources_and_nothing_else() {
    let port = common::twin().await;
    let (source, hits) = common::outside().await;
    let (other, other_hits) = common::outside().await;
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/specs/examples/scope.lab.toml"),
    )
    .unwrap()
    .replace("8081", &port.to_string());
    let scope =
        vf_core::scope::ScopeFile::load(&format!("{text}\n[passive]\nsources = [\"http://127.0.0.1:{source}/\"]\n"))
            .unwrap();
    let proxy_for = |class: CapabilityClass| {
        let scope = scope.clone();
        async move {
            let mut kernel = Kernel::new(scope.clone());
            kernel.arm(chrono::Utc::now(), 1).unwrap();
            let client = Client::new(scope, Arc::new(FileVault::parse("format = \"vf.vault/1\"").unwrap())).unwrap();
            let lp = std::env::temp_dir().join(format!("vf-fabric-passive-{}-{class:?}.jsonl", std::process::id()));
            let _ = std::fs::remove_file(&lp);
            let state = Arc::new(Mutex::new(EgressState::new(
                kernel,
                client,
                Ledger::create(&lp).unwrap(),
                class,
                "t",
                10,
                50,
            )));
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = l.local_addr().unwrap().port();
            tokio::spawn(serve(l, state));
            p
        }
    };
    let c1 = proxy_for(CapabilityClass::C1).await;
    let ok = send(c1, format!("GET http://127.0.0.1:{source}/?q=%25.vf.test HTTP/1.1\r\n\r\n")).await;
    assert!(ok.starts_with("HTTP/1.1 200") && ok.ends_with("reached"), "{ok}");
    let undeclared = send(c1, format!("GET http://127.0.0.1:{other}/ HTTP/1.1\r\n\r\n")).await;
    assert!(undeclared.starts_with("HTTP/1.1 403"), "{undeclared}");
    // An active tool can't use the passive sources.
    let c2 = proxy_for(CapabilityClass::C2).await;
    let active = send(c2, format!("GET http://127.0.0.1:{source}/ HTTP/1.1\r\n\r\n")).await;
    assert!(active.starts_with("HTTP/1.1 403"), "{active}");
    assert_eq!((hits.load(Ordering::SeqCst), other_hits.load(Ordering::SeqCst)), (1, 0));
}
