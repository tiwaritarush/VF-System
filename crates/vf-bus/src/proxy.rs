//! The recording proxy: point a browser you drive by hand at it, and every in-scope request goes through
//! the kernel, is sent by `vf-http`, and lands in history and the ledger.
//!
//! Rules, because a browser carries live credentials:
//! - **Out-of-scope requests are blocked** (403), never forwarded: vf doesn't send them.
//! - **Only test-account credentials pass.** Each request is attributed via the vault; a credential that
//!   matches no scope principal (possibly a real user's) is blocked. No credential = `anonymous`.
//! - The request is re-sent by `vf-http` with the **vault's** credential for that principal, so vf still
//!   only ever sends vault credentials. Other cookies from the browser are dropped (Phase 1 limitation).
//! - The kernel still arms, scope-checks and budgets every request. A write was performed by the person
//!   at the browser, so that click is the per-action approval; it's ledgered as `operator (manual browser)`.
//! - HTTPS: with an [`InterceptionCa`], a CONNECT to an **in-scope** origin is intercepted: the proxy
//!   finishes TLS with the browser using a leaf certificate from vf's local CA and handles each request
//!   inside exactly like plain HTTP. A CONNECT to an out-of-scope origin is refused before any TLS, and
//!   nothing is tunneled. Without a CA, CONNECT gets 501.
//! - **Automated browsing** (`as_principal`): a browser vf drives (Phase 3 capture) holds no credentials at all.
//!   Every request is sent as that principal, with its vault credential (or Session Keeper session); a
//!   request that carries a credential of its own is blocked, and writes are refused: page scripts can read,
//!   never act. Responses are also kept in `tap`, for the flow graph.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_http::{Client, Vault};
use vf_ledger::{Kind, Ledger};
use vf_policy::{Approval, Denied, Kernel, RequestIntent};

use crate::har::{Attribution, attribute};
use crate::history::{CREDENTIAL_HEADERS, History, NewExchange, Source};
use crate::tls::InterceptionCa;

pub const MAX_REQUEST_BODY: usize = 10 * 1024 * 1024;

/// A relayed response, for automated browsing: `(url, response headers, response body)`.
pub type Tapped = (String, Vec<(String, String)>, String);

pub struct ProxyState {
    pub kernel: Kernel,
    pub client: Client,
    pub ledger: Ledger,
    pub history: History,
    pub scope: ScopeFile,
    pub vault: Arc<dyn Vault>,
    /// Automated browsing: send everything as this principal (see the module docs).
    pub as_principal: Option<String>,
    /// Automated browsing: `(url, response headers, response body)` of each request relayed.
    pub tap: Vec<Tapped>,
}

pub type Shared = Arc<Mutex<ProxyState>>;

pub fn router(state: Shared) -> Router {
    Router::new().fallback(handle).with_state(state)
}

/// Hop-by-hop headers, and ones vf-http sets itself.
const HOP: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "accept-encoding",
];

fn refuse(status: StatusCode, why: &str) -> Response {
    (status, [("content-type", "text/plain; charset=utf-8"), ("x-vf-proxy", "refused")], format!("vf proxy: {why}\n"))
        .into_response()
}

fn method(m: &axum::http::Method) -> Option<Method> {
    Some(match m.as_str() {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "PATCH" => Method::Patch,
        "DELETE" => Method::Delete,
        _ => return None,
    })
}

async fn handle(State(state): State<Shared>, req: Request) -> Response {
    if req.method() == axum::http::Method::CONNECT {
        return refuse(StatusCode::NOT_IMPLEMENTED, "HTTPS interception isn't enabled yet; use an http:// target");
    }
    let Some(m) = method(req.method()) else { return refuse(StatusCode::METHOD_NOT_ALLOWED, "method not supported") };
    let Ok(url) = Url::parse(&req.uri().to_string()) else {
        return refuse(StatusCode::BAD_REQUEST, "send absolute URLs: configure this as your browser's HTTP proxy");
    };
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect();
    let Ok(body) = to_bytes(req.into_body(), MAX_REQUEST_BODY).await else {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    };

    let mut st = state.lock().await;
    let st = &mut *st;
    if !st.scope.is_in_scope(&url) {
        let _ = st
            .ledger
            .append(Kind::Note, json!({"event": "proxy_blocked", "reason": "out_of_scope", "host": url.host_str()}));
        return refuse(StatusCode::FORBIDDEN, "out of scope; vf doesn't send it");
    }
    let principal = match (&st.as_principal, attribute(&st.scope, st.vault.as_ref(), &headers)) {
        (Some(p), Attribution::Anonymous) => {
            if m.changes_state() {
                return refuse(StatusCode::FORBIDDEN, "automated browsing is read-only");
            }
            p.clone()
        }
        (Some(_), _) => {
            let _ = st
                .ledger
                .append(Kind::Note, json!({"event": "proxy_blocked", "reason": "credential_in_automated_browser"}));
            return refuse(StatusCode::FORBIDDEN, "an automated browser carries no credentials of its own");
        }
        (None, Attribution::Principal(p)) => p,
        (None, Attribution::Anonymous) => "anonymous".into(),
        (None, Attribution::Unknown) => {
            let _ = st.ledger.append(
                Kind::Note,
                json!({"event": "proxy_blocked", "reason": "unknown_credential", "url": url.as_str()}),
            );
            return refuse(StatusCode::FORBIDDEN, "this credential matches no test principal in the vault; blocked");
        }
    };
    let mut intent = RequestIntent::new(m, url, principal.clone(), CapabilityClass::C2);
    intent.headers = headers
        .iter()
        .filter(|(k, _)| {
            let k = k.to_ascii_lowercase();
            !HOP.contains(&k.as_str()) && !CREDENTIAL_HEADERS.contains(&k.as_str())
        })
        .cloned()
        .collect();
    intent.body = (!body.is_empty()).then(|| body.to_vec());

    if st.as_principal.is_some() {
        let p = principal.clone();
        if let Err(e) =
            vf_session::ensure(&mut st.kernel, &mut st.client, &mut st.ledger, &mut vf_policy::DenyWrites, &p).await
        {
            return refuse(StatusCode::FORBIDDEN, &e.to_string());
        }
    }
    let armed = match st.kernel.authorize(intent.clone(), chrono::Utc::now(), None) {
        Ok(a) => a,
        Err(Denied::NeedsApproval(digest)) => {
            let by = "operator (manual browser)";
            if let Err(e) =
                st.ledger.append(Kind::Approval, json!({"digest": digest, "approved_by": by, "source": "proxy"}))
            {
                return refuse(StatusCode::INTERNAL_SERVER_ERROR, &format!("ledger: {e}"));
            }
            match st.kernel.authorize(intent.clone(), chrono::Utc::now(), Some(&Approval::for_digest(digest, by))) {
                Ok(a) => a,
                Err(e) => return refuse(StatusCode::FORBIDDEN, &format!("kernel: {e}")),
            }
        }
        Err(e) => return refuse(StatusCode::FORBIDDEN, &format!("kernel: {e}")),
    };
    let _ = st.ledger.append(
        Kind::Request,
        json!({"source": "proxy", "method": format!("{m:?}"), "url": armed.intent().url.as_str(), "principal": principal,
               "body_sha256": hex::encode(Sha256::digest(&body))}),
    );
    let x = match st.client.send(&armed).await {
        Ok(x) => x,
        Err(e) => return refuse(StatusCode::BAD_GATEWAY, &format!("{e}")),
    };
    let _ = st.ledger.append(
        Kind::Response,
        json!({"source": "proxy", "status": x.status, "length": x.body.len(), "sha256": hex::encode(Sha256::digest(x.body.as_bytes()))}),
    );
    let url = armed.intent().url.clone();
    if st.as_principal.is_some() {
        st.tap.push((url.to_string(), x.headers.clone(), x.body.clone()));
    }
    let scope = st.scope.clone();
    let _ = st.history.insert(
        &scope,
        NewExchange {
            source: Source::Proxy,
            principal: Some(principal),
            method: format!("{m:?}").to_ascii_uppercase(),
            url,
            req_headers: headers,
            req_body: intent.body.clone(),
            status: x.status,
            resp_headers: x.headers.clone(),
            resp_body: x.bytes.clone(),
            parent: None,
        },
    );

    let mut out = HeaderMap::new();
    for (k, v) in &x.headers {
        if HOP.contains(&k.to_ascii_lowercase().as_str()) {
            continue;
        }
        if let (Ok(k), Ok(v)) = (HeaderName::try_from(k.as_str()), HeaderValue::try_from(v.as_str())) {
            out.append(k, v);
        }
    }
    out.insert("x-vf-proxy", HeaderValue::from_static("recorded"));
    let status = StatusCode::from_u16(x.status).unwrap_or(StatusCode::BAD_GATEWAY);
    (status, out, Body::from(x.bytes)).into_response()
}

/// Serve the proxy on `listener` until `shutdown` resolves. With `ca`, CONNECT to in-scope origins is
/// intercepted; without it, CONNECT gets 501.
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: Shared,
    ca: Option<Arc<InterceptionCa>>,
    shutdown: impl std::future::Future<Output = ()>,
) -> std::io::Result<()> {
    tokio::pin!(shutdown);
    loop {
        let (stream, _) = tokio::select! {
            r = listener.accept() => r?,
            () = &mut shutdown => return Ok(()),
        };
        let (state, ca) = (state.clone(), ca.clone());
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let (state, ca) = (state.clone(), ca.clone());
                async move { Ok::<_, std::convert::Infallible>(dispatch(state, ca, req).await) }
            });
            let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });
    }
}

async fn dispatch(
    state: Shared,
    ca: Option<Arc<InterceptionCa>>,
    req: hyper::Request<hyper::body::Incoming>,
) -> Response {
    if req.method() == axum::http::Method::CONNECT {
        return connect(state, ca, req).await;
    }
    handle(State(state), req.map(Body::new)).await
}

async fn connect(
    state: Shared,
    ca: Option<Arc<InterceptionCa>>,
    req: hyper::Request<hyper::body::Incoming>,
) -> Response {
    let Some(ca) = ca else {
        return refuse(StatusCode::NOT_IMPLEMENTED, "HTTPS interception isn't enabled (start the proxy with a CA)");
    };
    let Some(auth) = req.uri().authority().cloned() else {
        return refuse(StatusCode::BAD_REQUEST, "CONNECT needs host:port");
    };
    let host = auth.host().trim_matches(['[', ']']).to_string();
    let port = auth.port_u16().unwrap_or(443);
    {
        let mut st = state.lock().await;
        if !st.scope.origin_in_scope("https", &host, port) {
            let _ =
                st.ledger.append(Kind::Note, json!({"event": "proxy_blocked", "reason": "out_of_scope", "host": host}));
            return refuse(StatusCode::FORBIDDEN, "out of scope; vf doesn't intercept or tunnel it");
        }
    }
    let cfg = match ca.server_config(&host) {
        Ok(c) => c,
        Err(e) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, &format!("certificate for {host}: {e}")),
    };
    let authority = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else { return };
        let Ok(tls) = tokio_rustls::TlsAcceptor::from(cfg).accept(hyper_util::rt::TokioIo::new(upgraded)).await else {
            return;
        };
        let svc = hyper::service::service_fn(move |inner: hyper::Request<hyper::body::Incoming>| {
            let (state, authority) = (state.clone(), authority.clone());
            async move {
                let pq = inner.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
                let (mut parts, body) = inner.into_parts();
                let resp = match format!("https://{authority}{pq}").parse() {
                    Ok(uri) => {
                        parts.uri = uri;
                        handle(State(state), Request::from_parts(parts, Body::new(body))).await
                    }
                    Err(_) => refuse(StatusCode::BAD_REQUEST, "bad request target"),
                };
                Ok::<_, std::convert::Infallible>(resp)
            }
        });
        let _ =
            hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls), svc).await;
    });
    StatusCode::OK.into_response()
}
