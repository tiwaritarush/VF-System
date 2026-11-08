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
//! - **Browser sessions** (a principal with `browser_session` in the signed scope, whose login recipe says
//!   where a single-page app keeps its session): the render starts at [`BROWSER_SESSION_PATH`] on the
//!   target's origin, which the proxy answers itself (it never reaches the target) with a page that puts the
//!   principal's current session where the app's own login would (local/session storage, cookies), then
//!   navigates to the real page. The values live only in that render's throwaway profile. The app's scripts
//!   then send that session themselves: the proxy lets a request through only if every credential it carries
//!   is that principal's own, strips it, and sends the request with the kernel's session as before. Writes
//!   are still refused.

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

/// The path, on a target's origin, that starts an automated render with a browser session (see the module
/// docs). The proxy answers it itself.
pub const BROWSER_SESSION_PATH: &str = "/__vf/browser-session";

/// Where an automated render starts: the page itself, or, for a principal with a browser session, the
/// bootstrap that seeds the session and then navigates to it.
pub fn render_url(scope: &ScopeFile, principal: &str, page: &str) -> String {
    let session = scope.principal(principal).is_some_and(|p| p.browser_session);
    match Url::parse(page) {
        Ok(u) if session => {
            let mut next = u.path().to_string();
            if let Some(q) = u.query() {
                next.push('?');
                next.push_str(q);
            }
            if let Some(f) = u.fragment() {
                next.push('#');
                next.push_str(f);
            }
            let mut b = u.clone();
            b.set_path(BROWSER_SESSION_PATH);
            b.set_fragment(None);
            b.query_pairs_mut().clear().append_pair("next", &next);
            b.to_string()
        }
        _ => page.to_string(),
    }
}

/// The bootstrap page: put each `(where, key, value)` where the app keeps it, then go to `next`.
pub fn bootstrap_page(entries: &[(String, String, String)], next: &str) -> String {
    // JSON string literals are valid JavaScript; `<` is escaped so no value can close the script element.
    let js = |s: &str| serde_json::to_string(s).unwrap_or_default().replace('<', "\\u003c");
    let mut script = String::new();
    for (place, k, v) in entries {
        match place.as_str() {
            "local_storage" => script.push_str(&format!("localStorage.setItem({},{});", js(k), js(v))),
            "session_storage" => script.push_str(&format!("sessionStorage.setItem({},{});", js(k), js(v))),
            "cookies" => {
                script.push_str(&format!("document.cookie={}+'='+encodeURIComponent({})+'; path=/';", js(k), js(v)))
            }
            _ => {}
        }
    }
    script.push_str(&format!("location.replace({});", js(next)));
    format!("<!doctype html><meta charset=\"utf-8\"><title>vf</title><script>{script}</script>")
}

/// Does every credential the browser sent belong to the principal's own session? An `Authorization` header
/// must carry one of its session values; cookies the app set itself carry no session value and are dropped
/// before sending anyway.
pub fn only_own_credentials(headers: &[(String, String)], own: &[String]) -> bool {
    headers.iter().all(|(k, v)| match k.to_ascii_lowercase().as_str() {
        "authorization" => {
            let token = v.split_once(' ').map(|(_, t)| t.trim()).unwrap_or(v.trim());
            own.iter().any(|o| o == token)
        }
        "proxy-authorization" => false,
        _ => true,
    })
}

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
    // A render with a browser session starts here: seed the throwaway profile, then go to the page.
    if let Some(p) = st.as_principal.clone()
        && url.path() == BROWSER_SESSION_PATH
        && m == Method::Get
    {
        let next = url.query_pairs().find(|(k, _)| k == "next").map(|(_, v)| v.into_owned()).unwrap_or_default();
        if !next.starts_with('/') || next.starts_with("//") {
            return refuse(StatusCode::BAD_REQUEST, "next must be a path on this origin");
        }
        if !st.scope.principal(&p).is_some_and(|x| x.browser_session) {
            return refuse(StatusCode::FORBIDDEN, "this principal has no browser session in the signed scope");
        }
        if let Err(e) =
            vf_session::ensure(&mut st.kernel, &mut st.client, &mut st.ledger, &mut vf_policy::DenyWrites, &p).await
        {
            return refuse(StatusCode::FORBIDDEN, &e.to_string());
        }
        let Some(entries) = st.client.browser_session(&p).map(<[_]>::to_vec) else {
            return refuse(StatusCode::FORBIDDEN, "no live browser session for this principal");
        };
        let keys: Vec<String> = entries.iter().map(|(w, k, _)| format!("{w}.{k}")).collect();
        let _ = st.ledger.append(
            Kind::Note,
            json!({"event": "browser_session", "principal": p, "origin": url.origin().ascii_serialization(), "keys": keys}),
        );
        let html = bootstrap_page(&entries, &next);
        return (
            [
                ("content-type", "text/html; charset=utf-8"),
                ("cache-control", "no-store"),
                ("x-vf-proxy", "browser-session"),
            ],
            html,
        )
            .into_response();
    }
    let own_session = |st: &ProxyState, p: &str, attribution: &Attribution| {
        let own_principal = match attribution {
            Attribution::Principal(q) => q == p,
            Attribution::Unknown => true,
            Attribution::Anonymous => false,
        };
        own_principal
            && st.client.browser_session(p).is_some_and(|e| {
                let own: Vec<String> = e.iter().map(|(_, _, v)| v.clone()).collect();
                only_own_credentials(&headers, &own)
            })
    };
    let attribution = attribute(&st.scope, st.vault.as_ref(), &headers);
    let principal = match (&st.as_principal, attribution) {
        (Some(p), Attribution::Anonymous) => {
            if m.changes_state() {
                return refuse(StatusCode::FORBIDDEN, "automated browsing is read-only");
            }
            p.clone()
        }
        // The app's scripts send the session the bootstrap gave them: only this principal's own passes, and
        // it's stripped below like any browser credential.
        (Some(p), a) if own_session(st, p, &a) => {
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

#[cfg(test)]
mod browser_session_tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");

    fn scope(allow: bool) -> ScopeFile {
        let mut s = EXAMPLE
            .replacen(
                "vault_ref = \"vf://twinlab-vuln/B_member\"",
                "vault_ref = \"vf://twinlab-vuln/B_member\", login = \"password\"",
                1,
            )
            .replacen(
                "attributes = { username = \"B_member\" }",
                &format!("attributes = {{ username = \"B_member\" }}\nbrowser_session = {allow}"),
                1,
            );
        s.push_str("\n[[login]]\nid = \"password\"\ndoor = \"invoices-v1\"\nmethod = \"POST\"\npath = \"/login\"\njson = { username = \"{login.username}\", password = \"{login.password}\" }\ntoken = \"$.token\"\n\n[login.browser]\nlocal_storage = { token = \"$.token\" }\n");
        ScopeFile::load(&s).unwrap()
    }

    #[test]
    fn only_a_principal_with_a_browser_session_starts_at_the_bootstrap() {
        let page = "http://127.0.0.1:8081/app/#/basket?x=1";
        assert_eq!(render_url(&scope(false), "B_member", page), page);
        assert_eq!(render_url(&scope(true), "A_member", page), page);
        let u = Url::parse(&render_url(&scope(true), "B_member", page)).unwrap();
        assert_eq!((u.host_str(), u.port(), u.path()), (Some("127.0.0.1"), Some(8081), BROWSER_SESSION_PATH));
        let next: Vec<String> = u.query_pairs().filter(|(k, _)| k == "next").map(|(_, v)| v.into_owned()).collect();
        assert_eq!(next, ["/app/#/basket?x=1"]);
    }

    #[test]
    fn no_value_can_break_out_of_the_bootstrap_script() {
        let evil = "x</script><img src=x onerror=alert(1)>\"';";
        let page = bootstrap_page(
            &[
                ("local_storage".into(), "token".into(), evil.into()),
                ("cookies".into(), "token".into(), "t".into()),
                ("elsewhere".into(), "ignored".into(), "v".into()),
            ],
            "/#/basket",
        );
        assert_eq!(page.matches("</script>").count(), 1, "{page}");
        assert!(!page.contains("<img"), "{page}");
        assert!(page.contains("localStorage.setItem(\"token\",") && page.contains("document.cookie="));
        assert!(!page.contains("ignored"));
        assert!(page.contains("location.replace(\"/#/basket\")"));
    }

    #[test]
    fn the_browser_may_carry_only_its_own_session() {
        let own = vec!["eyJ.own".to_string(), "6".to_string()];
        let h = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        assert!(only_own_credentials(&h("authorization", "Bearer eyJ.own"), &own));
        assert!(!only_own_credentials(&h("authorization", "Bearer eyJ.someone-else"), &own));
        assert!(!only_own_credentials(&h("proxy-authorization", "Basic eA=="), &own));
        assert!(only_own_credentials(&h("cookie", "language=en; token=eyJ.own"), &own), "cookies are dropped anyway");
        assert!(only_own_credentials(&h("accept", "application/json"), &own));
    }
}
