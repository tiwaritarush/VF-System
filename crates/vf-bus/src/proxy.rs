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
//! - HTTPS interception (CONNECT) isn't enabled yet: CONNECT gets 501.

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

pub const MAX_REQUEST_BODY: usize = 10 * 1024 * 1024;

pub struct ProxyState {
    pub kernel: Kernel,
    pub client: Client,
    pub ledger: Ledger,
    pub history: History,
    pub scope: ScopeFile,
    pub vault: Arc<dyn Vault>,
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
    let principal = match attribute(&st.scope, st.vault.as_ref(), &headers) {
        Attribution::Principal(p) => p,
        Attribution::Anonymous => "anonymous".into(),
        Attribution::Unknown => {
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
