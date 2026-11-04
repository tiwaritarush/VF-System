//! The HTTP listener: callbacks (`/c/<token>/…`) and webhook receivers (`/h/<token>/<receiver>`).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};

use crate::{Channel, MAX_BODY, Record, Store, find_tokens, lossy, sha256_hex};

const REDACTED: &[&str] = &["authorization", "cookie", "set-cookie", "proxy-authorization"];

pub(crate) async fn serve(l: tokio::net::TcpListener, store: Arc<Store>, base: String) {
    let routes = Router::new()
        .route("/c/{token}", any(callback))
        .route("/c/{token}/{*rest}", any(callback))
        .route("/h/{token}/{receiver}", post(delivery))
        .route("/health", any(|| async { "ok" }))
        // Bodies past the cap are refused; what's recorded is never truncated silently.
        .layer(DefaultBodyLimit::max(4 * MAX_BODY))
        .with_state(store);
    let app = if base.is_empty() { routes } else { Router::new().nest(&base, routes) };
    let _ = axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await;
}

fn headers_of(h: &HeaderMap) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| {
            let name = k.as_str().to_ascii_lowercase();
            let value = if REDACTED.contains(&name.as_str()) {
                "<redacted>".to_string()
            } else {
                String::from_utf8_lossy(v.as_bytes()).into_owned()
            };
            (name, value)
        })
        .collect()
}

fn record(method: &Method, uri: &Uri, remote: SocketAddr, headers: Vec<(String, String)>, body: &[u8]) -> Record {
    let target = uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    Record {
        seq: 0,
        channel: Channel::Http,
        received_at: chrono::Utc::now(),
        remote: remote.to_string(),
        tokens: find_tokens(&target),
        method: method.as_str().to_string(),
        target,
        headers,
        body: lossy(body),
        body_sha256: sha256_hex(body),
        body_len: body.len(),
        receiver: None,
        verified: None,
    }
}

/// Anything goes: the request arriving is the signal. CORS is open so a page in a browser can reach it.
async fn callback(
    State(store): State<Arc<Store>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    store.push(record(&method, &uri, remote, headers_of(&headers), &body));
    ([(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"), (header::CACHE_CONTROL, "no-store")], "ok").into_response()
}

/// A stand-in for the victim's webhook endpoint: verify like they would, answer like they would.
async fn delivery(
    State(store): State<Arc<Store>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    Path((token, receiver)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let h = headers_of(&headers);
    let rule = store.receiver(&token, &receiver);
    // Verification uses the raw headers: a signature header is never one of the redacted ones.
    let verified = match &rule {
        Some(Some(v)) => Some(v.check(&h, &body)),
        _ => None,
    };
    let mut r = record(&method, &uri, remote, h, &body);
    r.receiver = Some(receiver);
    r.verified = verified;
    store.push(r);
    match verified {
        Some(false) => (StatusCode::UNAUTHORIZED, "signature mismatch").into_response(),
        _ => (StatusCode::OK, "accepted").into_response(),
    }
}
