//! The scoped egress proxy: a tool's only way out. Tools run on a network with no other route, so
//! **even a tool with a wrong flag can't reach an out-of-scope host**.
//!
//! - Plain HTTP (an absolute-URI request): armed by the kernel (scope, class, budget, arming) and sent by
//!   `vf-http` (checked DNS, no redirects, rate limit, 5xx halt), as `anonymous`. Writes are refused: a tool
//!   at C2 is read-only.
//! - `CONNECT host:port` (HTTPS): the origin must be in scope and every address it resolves to must pass
//!   the resolved-address check, then the kernel arms it; the tunnel goes to that checked address. The
//!   proxy can't see inside the TLS, so method policy applies to plain HTTP only.
//! - Anything else, or out of scope: 403, ledgered.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::Mutex;
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_http::Client;
use vf_ledger::{Kind, Ledger};
use vf_policy::{Kernel, RequestIntent, check_resolved_ip};

pub struct EgressState {
    pub kernel: Kernel,
    pub client: Client,
    pub ledger: Ledger,
    pub scope: ScopeFile,
    /// The tool's class: what the kernel arms its requests as.
    pub class: CapabilityClass,
    pub tool: String,
    /// Requests (and tunnels) left for this run.
    pub remaining: u32,
    pub min_interval: Duration,
    pub last: Option<tokio::time::Instant>,
    pub allowed: u32,
    pub blocked: u32,
    /// What it refused (URLs, and `host:port` for tunnels): a tool's report about these is about the proxy,
    /// not the target, so it never becomes a lead.
    pub refused: std::collections::BTreeSet<String>,
}

impl EgressState {
    pub fn new(
        kernel: Kernel,
        client: Client,
        ledger: Ledger,
        class: CapabilityClass,
        tool: &str,
        max_requests: u32,
        rate: u32,
    ) -> Self {
        let scope = kernel.scope().clone();
        Self {
            kernel,
            client,
            ledger,
            scope,
            class,
            tool: tool.to_string(),
            remaining: max_requests,
            min_interval: Duration::from_secs_f64(1.0 / f64::from(rate.max(1))),
            last: None,
            allowed: 0,
            blocked: 0,
            refused: Default::default(),
        }
    }
}

pub type Egress = Arc<Mutex<EgressState>>;

/// Serve the egress proxy on a TCP `listener` until the task is dropped.
pub async fn serve(listener: TcpListener, state: Egress) {
    loop {
        let Ok((conn, _)) = listener.accept().await else { continue };
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle(conn, st).await;
        });
    }
}

/// Serve it on a Unix socket: what the sandbox's relay connects to.
pub async fn serve_unix(listener: UnixListener, state: Egress) {
    loop {
        let Ok((conn, _)) = listener.accept().await else { continue };
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle(conn, st).await;
        });
    }
}

async fn refused(st: &Egress, what: &str) {
    let mut s = st.lock().await;
    s.blocked += 1;
    s.refused.insert(what.to_string());
}

async fn refuse(mut w: impl AsyncWriteExt + Unpin, why: &str) -> std::io::Result<()> {
    let body = format!("vf egress: {why}\n");
    w.write_all(format!("HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\nx-vf-egress: refused\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await
}

async fn note(st: &Egress, v: serde_json::Value) {
    let mut s = st.lock().await;
    let _ = s.ledger.append(Kind::Note, v);
}

/// Pace and budget one request or tunnel; `Err` if the budget is spent.
async fn admit(st: &Egress) -> Result<(), String> {
    let wait = {
        let mut s = st.lock().await;
        if s.remaining == 0 {
            return Err("this run's request budget is spent".into());
        }
        s.remaining -= 1;
        let now = tokio::time::Instant::now();
        let at = s.last.map(|l| l + s.min_interval).filter(|t| *t > now);
        s.last = Some(at.unwrap_or(now));
        at
    };
    if let Some(t) = wait {
        tokio::time::sleep_until(t).await;
    }
    Ok(())
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin + Send>(conn: S, st: Egress) -> std::io::Result<()> {
    let mut r = BufReader::new(conn);
    let mut line = String::new();
    if r.read_line(&mut line).await? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = line.trim_end().splitn(3, ' ').collect();
    let [method, target, _version] = parts.as_slice() else { return refuse(r.get_mut(), "malformed request").await };
    let mut headers = Vec::new();
    let mut length = 0usize;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).await? == 0 {
            break;
        }
        let h = h.trim_end().to_string();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                length = v.trim().parse().unwrap_or(0);
            }
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let tool = st.lock().await.tool.clone();
    if *method == "CONNECT" {
        return tunnel(r, target, st, &tool).await;
    }
    // Plain HTTP through the kernel and vf-http.
    let Ok(url) = Url::parse(target) else {
        return refuse(r.get_mut(), "send absolute URLs (use me as an HTTP proxy)").await;
    };
    let m = match *method {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        _ => {
            refused(&st, url.as_str()).await;
            note(&st, json!({"event": "egress_blocked", "tool": tool, "reason": "write", "method": method, "url": url.as_str()})).await;
            return refuse(r.get_mut(), "tools are read-only: only GET and HEAD").await;
        }
    };
    let mut body = vec![0u8; length.min(1024 * 1024)];
    r.read_exact(&mut body).await?;
    let reachable = {
        let s = st.lock().await;
        s.scope.is_in_scope(&url) || (s.class == CapabilityClass::C1 && s.scope.passive_source(&url).is_some())
    };
    if !reachable {
        refused(&st, url.as_str()).await;
        note(&st, json!({"event": "egress_blocked", "tool": tool, "reason": "out_of_scope", "url": url.as_str()}))
            .await;
        return refuse(r.get_mut(), "out of scope; vf doesn't send it").await;
    }
    if let Err(why) = admit(&st).await {
        refused(&st, url.as_str()).await;
        note(&st, json!({"event": "egress_blocked", "tool": tool, "reason": why, "url": url.as_str()})).await;
        return refuse(r.get_mut(), &why).await;
    }
    let mut s = st.lock().await;
    let class = s.class;
    let mut intent = RequestIntent::new(m, url.clone(), "anonymous", class);
    const DROP: &[&str] = &[
        "host",
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "authorization",
        "cookie",
        "content-length",
        "accept-encoding",
        "transfer-encoding",
        "keep-alive",
        "te",
        "upgrade",
    ];
    intent.headers = headers.into_iter().filter(|(k, _)| !DROP.contains(&k.to_ascii_lowercase().as_str())).collect();
    let armed = match s.kernel.authorize(intent, chrono::Utc::now(), None) {
        Ok(a) => a,
        Err(e) => {
            s.blocked += 1;
            s.refused.insert(url.to_string());
            let _ = s.ledger.append(
                Kind::Note,
                json!({"event": "egress_blocked", "tool": tool, "reason": e.to_string(), "url": url.as_str()}),
            );
            drop(s);
            return refuse(r.get_mut(), &format!("kernel: {e}")).await;
        }
    };
    let _ = s.ledger.append(
        Kind::Request,
        json!({"source": "egress", "tool": tool, "method": method, "url": url.as_str(), "kernel_seq": armed.seq()}),
    );
    let x = s.client.send(&armed).await;
    s.allowed += 1;
    match x {
        Ok(x) => {
            let _ = s.ledger.append(Kind::Response, json!({"source": "egress", "tool": tool, "status": x.status, "length": x.bytes.len(), "sha256": hex::encode(Sha256::digest(&x.bytes))}));
            drop(s);
            let mut head = format!("HTTP/1.1 {} {}\r\n", x.status, reason(x.status));
            for (k, v) in &x.headers {
                if !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "content-length" | "transfer-encoding" | "connection" | "keep-alive"
                ) {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
            }
            head.push_str(&format!("content-length: {}\r\nconnection: close\r\n\r\n", x.bytes.len()));
            let w = r.get_mut();
            w.write_all(head.as_bytes()).await?;
            if m != Method::Head {
                w.write_all(&x.bytes).await?;
            }
            Ok(())
        }
        Err(e) => {
            s.refused.insert(url.to_string());
            drop(s);
            refuse(r.get_mut(), &format!("{e}")).await
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

async fn tunnel<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut r: BufReader<S>,
    target: &str,
    st: Egress,
    tool: &str,
) -> std::io::Result<()> {
    let Some((host, port)) = target
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h.trim_matches(['[', ']']).to_string(), p)))
    else {
        return refuse(r.get_mut(), "CONNECT needs host:port").await;
    };
    // The target's origins, or (for a passive tool) a declared public source's origin.
    let (in_scope, passive, env) = {
        let s = st.lock().await;
        let passive = (s.class == CapabilityClass::C1)
            .then(|| s.scope.passive.as_ref())
            .flatten()
            .and_then(|p| {
                p.sources.iter().find(|src| {
                    Url::parse(src).is_ok_and(|u| {
                        u.scheme() == "https"
                            && u.host_str().is_some_and(|h| h.eq_ignore_ascii_case(&host))
                            && u.port_or_known_default() == Some(port)
                    })
                })
            })
            .cloned();
        (s.scope.origin_in_scope("https", &host, port), passive, s.scope.scope.environment)
    };
    if !in_scope && passive.is_none() {
        refused(&st, target).await;
        note(&st, json!({"event": "egress_blocked", "tool": tool, "reason": "out_of_scope", "connect": target})).await;
        return refuse(r.get_mut(), "out of scope; vf doesn't connect to it").await;
    }
    // Resolve once, check every address, then connect to the checked one (no second lookup to rebind).
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(a) => a.collect(),
        Err(_) => {
            refused(&st, target).await;
            return refuse(r.get_mut(), "doesn't resolve").await;
        }
    };
    let checked: Result<Vec<SocketAddr>, String> =
        addrs.iter().map(|a| check_resolved_ip(a.ip(), env).map(|_| *a).map_err(|e| e.to_string())).collect();
    let Some(addr) = checked.ok().and_then(|v: Vec<SocketAddr>| v.first().copied()) else {
        refused(&st, target).await;
        note(&st, json!({"event": "egress_blocked", "tool": tool, "reason": "resolved_address", "connect": target}))
            .await;
        return refuse(r.get_mut(), "resolves to an address vf won't connect to").await;
    };
    if let Err(why) = admit(&st).await {
        refused(&st, target).await;
        note(&st, json!({"event": "egress_blocked", "tool": tool, "reason": why, "connect": target})).await;
        return refuse(r.get_mut(), &why).await;
    }
    let url = match &passive {
        Some(src) if !in_scope => Url::parse(src),
        _ => Url::parse(&format!("https://{target}/")),
    }
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    {
        let mut s = st.lock().await;
        let class = s.class;
        if let Err(e) = s.kernel.authorize(
            RequestIntent::new(Method::Get, url.clone(), "anonymous", class),
            chrono::Utc::now(),
            None,
        ) {
            s.blocked += 1;
            s.refused.insert(target.to_string());
            drop(s);
            return refuse(r.get_mut(), &format!("kernel: {e}")).await;
        }
        s.allowed += 1;
        let ip: IpAddr = addr.ip();
        let _ = s.ledger.append(Kind::Request, json!({"source": "egress", "tool": tool, "method": "CONNECT", "url": url.as_str(), "address": ip.to_string()}));
    }
    let mut upstream = TcpStream::connect(addr).await?;
    r.get_mut().write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
    // The BufReader itself, so bytes the tool sent right after CONNECT (a pipelined ClientHello) aren't lost.
    let (up, down) = tokio::io::copy_bidirectional(&mut r, &mut upstream).await.unwrap_or((0, 0));
    note(&st, json!({"source": "egress", "event": "tunnel_closed", "tool": tool, "connect": target, "bytes_out": up, "bytes_in": down})).await;
    Ok(())
}
