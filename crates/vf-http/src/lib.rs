//! `vf-http`: the only HTTP client vf engines use.
//!
//! - It accepts nothing but a [`vf_policy::ArmedRequest`], so a request the kernel didn't authorize can't
//!   be expressed.
//! - It injects the principal's credentials from a [`Vault`]. Tests and models never see them.
//! - Every hostname is resolved by vf itself and every address is checked with
//!   [`vf_policy::check_resolved_ip`] before connecting; the connection is pinned to the checked address.
//! - Redirects are never followed: a 3xx is the response. (So there's no redirect hop to re-check.)
//! - It enforces the scope's request rate and halts when the 5xx rate spikes.
//! - It ignores proxy environment variables: target traffic goes straight to the checked address.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::time::Instant;
use vf_core::dsl::Method;
use vf_core::scope::{AuthKind, Environment, ScopeFile};
use vf_policy::{ArmedRequest, check_resolved_ip};

/// Response bodies larger than this are cut off (and the cut is recorded).
pub const MAX_BODY: usize = 5 * 1024 * 1024;

// ---------------- vault ----------------

#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    Bearer(String),
    Cookie(String),
    Basic {
        user: String,
        password: String,
    },
    /// What the Session Keeper logs in with (a principal with `auth.login`). Never sent as such: it fills the
    /// declared login request, and the session that comes back is what requests carry.
    Login {
        username: String,
        password: String,
    },
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Bearer(_) => "Bearer(<redacted>)",
            Self::Cookie(_) => "Cookie(<redacted>)",
            Self::Basic { .. } => "Basic(<redacted>)",
            Self::Login { .. } => "Login(<redacted>)",
        })
    }
}

/// Where credentials come from. Phase 1 has a file vault; the OS keychain comes next.
pub trait Vault: Send + Sync {
    fn credential(&self, vault_ref: &str) -> Option<Credential>;
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault {0}: {1}")]
    Io(String, std::io::Error),
    #[error("vault {0} is readable by other users; chmod 600 it (only lab vaults are exempt)")]
    Permissions(String),
    #[error("vault {0}: {1}")]
    Parse(String, String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    format: String,
    #[serde(default)]
    credential: BTreeMap<String, VaultEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultEntry {
    bearer: Option<String>,
    cookie: Option<String>,
    basic_user: Option<String>,
    basic_password: Option<String>,
    username: Option<String>,
    password: Option<String>,
}

/// A TOML file mapping `vf://<scope>/<principal>` to a credential:
///
/// ```toml
/// format = "vf.vault/1"
/// [credential."vf://twinlab-vuln/A_member"]
/// bearer = "…"
/// ```
///
/// It must be mode 0600 unless the scope is a `lab` scope (lab tokens aren't secrets).
pub struct FileVault {
    entries: BTreeMap<String, Credential>,
}

impl FileVault {
    pub fn load(path: &Path, env: Environment) -> Result<Self, VaultError> {
        let name = path.display().to_string();
        #[cfg(unix)]
        if env == Environment::Authorized {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).map_err(|e| VaultError::Io(name.clone(), e))?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(VaultError::Permissions(name));
            }
        }
        #[cfg(not(unix))]
        let _ = env;
        let text = std::fs::read_to_string(path).map_err(|e| VaultError::Io(name.clone(), e))?;
        Self::parse(&text).map_err(|e| VaultError::Parse(name, e))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let f: VaultFile = toml::from_str(text).map_err(|e| e.to_string())?;
        if f.format != "vf.vault/1" {
            return Err(format!("expected format \"vf.vault/1\", got \"{}\"", f.format));
        }
        let mut entries = BTreeMap::new();
        for (r, e) in f.credential {
            let c = match (e.bearer, e.cookie, e.basic_user, e.basic_password, e.username, e.password) {
                (Some(b), None, None, None, None, None) => Credential::Bearer(b),
                (None, Some(c), None, None, None, None) => Credential::Cookie(c),
                (None, None, Some(user), Some(password), None, None) => Credential::Basic { user, password },
                (None, None, None, None, Some(username), Some(password)) => Credential::Login { username, password },
                _ => {
                    return Err(format!(
                        "{r}: give exactly one of bearer, cookie, basic_user + basic_password, or username + password"
                    ));
                }
            };
            entries.insert(r, c);
        }
        Ok(Self { entries })
    }
}

impl Vault for FileVault {
    fn credential(&self, vault_ref: &str) -> Option<Credential> {
        self.entries.get(vault_ref).cloned()
    }
}

/// Credentials in the OS keychain: macOS Keychain, Windows Credential Manager, or on Linux the kernel
/// keyring (kept until logout or reboot; reload with `vf vault import`). One entry per vault reference,
/// under the service name `vf`.
pub struct KeychainVault {
    service: String,
}

#[derive(Debug, thiserror::Error)]
pub enum KeychainError {
    #[error("keychain: {0}")]
    Keyring(#[from] keyring::Error),
    #[error("keychain entry for {0} is unreadable")]
    Corrupt(String),
}

impl KeychainVault {
    pub fn new() -> Self {
        Self::with_service("vf")
    }

    /// A vault under a different service name (tests, or separating engagements).
    pub fn with_service(service: &str) -> Self {
        ensure_session_keyring();
        Self { service: service.into() }
    }

    fn entry(&self, vault_ref: &str) -> Result<keyring::Entry, KeychainError> {
        Ok(keyring::Entry::new(&self.service, vault_ref)?)
    }

    pub fn store(&self, vault_ref: &str, c: &Credential) -> Result<(), KeychainError> {
        let v = match c {
            Credential::Bearer(t) => serde_json::json!({"bearer": t}),
            Credential::Cookie(c) => serde_json::json!({"cookie": c}),
            Credential::Basic { user, password } => serde_json::json!({"basic_user": user, "basic_password": password}),
            Credential::Login { username, password } => serde_json::json!({"username": username, "password": password}),
        };
        Ok(self.entry(vault_ref)?.set_password(&v.to_string())?)
    }

    pub fn delete(&self, vault_ref: &str) -> Result<(), KeychainError> {
        Ok(self.entry(vault_ref)?.delete_credential()?)
    }

    pub fn read(&self, vault_ref: &str) -> Result<Option<Credential>, KeychainError> {
        let raw = match self.entry(vault_ref)?.get_password() {
            Ok(r) => r,
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let v: serde_json::Value = serde_json::from_str(&raw).map_err(|_| KeychainError::Corrupt(vault_ref.into()))?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
        Ok(Some(match (s("bearer"), s("cookie"), s("basic_user"), s("basic_password"), s("username"), s("password")) {
            (Some(t), None, None, None, None, None) => Credential::Bearer(t),
            (None, Some(c), None, None, None, None) => Credential::Cookie(c),
            (None, None, Some(user), Some(password), None, None) => Credential::Basic { user, password },
            (None, None, None, None, Some(username), Some(password)) => Credential::Login { username, password },
            _ => return Err(KeychainError::Corrupt(vault_ref.into())),
        }))
    }
}

/// On Linux the keyring crate needs a session keyring, which a desktop login has but a server, container or
/// CI runner may not. Create one if it's missing; the crate links the user's persistent keyring into it, so
/// credentials still outlive this process.
fn ensure_session_keyring() {
    #[cfg(target_os = "linux")]
    {
        let _ = linux_keyutils::KeyRing::from_special_id(linux_keyutils::KeyRingIdentifier::Session, true);
    }
}

impl Default for KeychainVault {
    fn default() -> Self {
        Self::new()
    }
}

impl Vault for KeychainVault {
    fn credential(&self, vault_ref: &str) -> Option<Credential> {
        self.read(vault_ref).ok().flatten()
    }
}

impl FileVault {
    /// Every `(vault_ref, credential)` in the file, e.g. to import into the keychain.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &Credential)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }
}

// ---------------- DNS ----------------

/// Resolve `host`: `localhost` and every name under `.localhost` are loopback (RFC 6761 §6.3, as browsers
/// treat them), so a lab can name its subdomains without a hosts file; anything else goes to the system
/// resolver. Callers still run [`check_resolved_ip`] on every address (an authorized scope refuses loopback).
pub async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]);
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

/// Resolves with the system resolver, then refuses the whole lookup if **any** address is disallowed,
/// so a name can't mix an allowed and a forbidden address.
struct CheckedResolver {
    env: Environment,
}

impl reqwest::dns::Resolve for CheckedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let env = self.env;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = resolve(&host, 0).await?;
            if addrs.is_empty() {
                return Err(format!("{host} did not resolve").into());
            }
            for a in &addrs {
                check_resolved_ip(a.ip(), env).map_err(|e| format!("{host}: {e}"))?;
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

// ---------------- client ----------------

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("{0}")]
    Denied(#[from] vf_policy::Denied),
    #[error("no credential in the vault for {0}")]
    NoCredential(String),
    #[error("principal {0} is not in the scope")]
    UnknownPrincipal(String),
    #[error("halted: {errors} of the last {window} responses were 5xx (limit {limit})")]
    Halted { errors: usize, window: usize, limit: f64 },
    #[error("transport: {0}")]
    Transport(String),
    #[error("{0} has no live session: the Session Keeper has to log it in first")]
    NoSession(String),
    #[error("{0}: the vault entry for a login principal must be username + password")]
    NotALogin(String),
}

/// What came back. The body is kept in memory for the oracles; the ledger stores it redacted.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// The body as text (lossy UTF-8), for the oracles.
    pub body: String,
    /// The body as received, up to `MAX_BODY`.
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

const ERROR_WINDOW: usize = 50;
const MIN_WINDOW_FOR_HALT: usize = 10;

pub struct Client {
    http: reqwest::Client,
    scope: ScopeFile,
    vault: Arc<dyn Vault>,
    min_interval: Duration,
    last_sent: Option<Instant>,
    recent_5xx: VecDeque<bool>,
    halted: bool,
    /// Session Keeper: principal → the session credential its login returned, and when it lapses.
    sessions: BTreeMap<String, (Credential, Option<Instant>)>,
    /// Session Keeper, for principals with `browser_session`: what the app's page keeps of that session,
    /// `(where, key, value)`. Only ever handed to vf's own automated browser; never ledgered.
    browser: BTreeMap<String, Vec<(String, String, String)>>,
}

impl Client {
    pub fn new(scope: ScopeFile, vault: Arc<dyn Vault>) -> Result<Self, HttpError> {
        Self::with_roots(scope, vault, &[])
    }

    /// Like `new`, also trusting the given PEM root certificates. Only for `lab` scopes, e.g. a lab target
    /// with its own CA; an `authorized` scope uses the system roots alone.
    pub fn with_roots(scope: ScopeFile, vault: Arc<dyn Vault>, roots_pem: &[Vec<u8>]) -> Result<Self, HttpError> {
        let env = scope.scope.environment;
        if !roots_pem.is_empty() && env != Environment::Lab {
            return Err(HttpError::Transport("extra root certificates are only allowed for lab scopes".into()));
        }
        let mut roots = Vec::new();
        for pem in roots_pem {
            roots.push(reqwest::Certificate::from_pem(pem).map_err(|e| HttpError::Transport(e.to_string()))?);
        }
        let http = reqwest::Client::builder()
            .tls_certs_merge(roots)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .dns_resolver(Arc::new(CheckedResolver { env }))
            .user_agent(concat!("vf/", env!("CARGO_PKG_VERSION"), " (authorized testing)"))
            .build()
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        let rps = scope.limits.requests_per_second;
        Ok(Self {
            http,
            min_interval: Duration::from_secs_f64(1.0 / rps),
            scope,
            vault,
            last_sent: None,
            recent_5xx: VecDeque::new(),
            halted: false,
            sessions: BTreeMap::new(),
            browser: BTreeMap::new(),
        })
    }

    fn logs_in(&self, principal: &str) -> bool {
        self.scope.principal(principal).is_some_and(|p| p.auth.login.is_some())
    }

    /// Does `principal` log in through the Session Keeper and currently have no live session?
    pub fn needs_login(&self, principal: &str) -> bool {
        self.logs_in(principal)
            && !self.sessions.get(principal).is_some_and(|(_, until)| until.is_none_or(|t| Instant::now() < t))
    }

    /// Keep the session a login returned. It's treated as lapsed a little before the app says (10%, at most
    /// 30 s), so a request isn't sent on a session about to expire.
    pub fn set_session(&mut self, principal: &str, c: Credential, lifetime: Option<Duration>) {
        let until = lifetime.map(|l| Instant::now() + l.saturating_sub((l / 10).min(Duration::from_secs(30))));
        self.sessions.insert(principal.to_string(), (c, until));
    }

    /// Forget a principal's session (it expired, or the app rejected it).
    pub fn drop_session(&mut self, principal: &str) {
        self.sessions.remove(principal);
        self.browser.remove(principal);
    }

    /// Forget every session: each clean session logs in afresh.
    pub fn drop_sessions(&mut self) {
        self.sessions.clear();
        self.browser.clear();
    }

    /// Keep what the app's page holds of `principal`'s session (Session Keeper, `browser_session` only).
    pub fn set_browser_session(&mut self, principal: &str, entries: Vec<(String, String, String)>) {
        self.browser.insert(principal.to_string(), entries);
    }

    /// What vf's automated browser may hold for `principal` while it renders: `(where, key, value)`. Only for
    /// a live session.
    pub fn browser_session(&self, principal: &str) -> Option<&[(String, String, String)]> {
        if self.needs_login(principal) {
            return None;
        }
        self.browser.get(principal).map(Vec::as_slice)
    }

    /// Can a request go out as `principal` right now (a vault credential, or a live session)?
    pub fn has_credential(&self, principal: &str) -> bool {
        matches!(self.credential_for(principal), Ok(Some(_)))
    }

    fn credential_for(&self, principal: &str) -> Result<Option<Credential>, HttpError> {
        if principal == "anonymous" {
            return Ok(None);
        }
        let p = self.scope.principal(principal).ok_or_else(|| HttpError::UnknownPrincipal(principal.into()))?;
        if p.auth.kind == AuthKind::None {
            return Ok(None);
        }
        if p.auth.login.is_some() {
            return match self.sessions.get(principal) {
                Some((c, until)) if until.is_none_or(|t| Instant::now() < t) => Ok(Some(c.clone())),
                _ => Err(HttpError::NoSession(principal.into())),
            };
        }
        let r = p.auth.vault_ref.as_deref().unwrap_or_default();
        self.vault.credential(r).map(Some).ok_or_else(|| HttpError::NoCredential(r.into()))
    }

    /// Send one kernel-authorized request.
    pub async fn send(&mut self, req: &ArmedRequest) -> Result<Exchange, HttpError> {
        if req.intent().login.is_some() {
            return Err(HttpError::Transport("a login request goes through send_login".into()));
        }
        self.send_inner(req, None).await
    }

    /// Send a kernel-authorized login (`intent.login`): fill `{login.username}` and `{login.password}` from the
    /// vault, and `extra` (`login.challenge`, `login.code`), into the body, and send it with no credential.
    /// The kernel and the ledger only ever see the unfilled body.
    pub async fn send_login(&mut self, req: &ArmedRequest, extra: &[(&str, &str)]) -> Result<Exchange, HttpError> {
        let principal = &req.intent().principal;
        if req.intent().login.is_none() {
            return Err(HttpError::Transport("not a login request".into()));
        }
        let p = self.scope.principal(principal).ok_or_else(|| HttpError::UnknownPrincipal(principal.clone()))?;
        let r = p.auth.vault_ref.as_deref().unwrap_or_default();
        let Some(Credential::Login { username, password }) = self.vault.credential(r) else {
            return Err(HttpError::NotALogin(principal.clone()));
        };
        let json_str = |v: &str| {
            let quoted = serde_json::Value::String(v.to_string()).to_string();
            quoted[1..quoted.len() - 1].to_string()
        };
        let mut body = String::from_utf8_lossy(req.intent().body.as_deref().unwrap_or_default()).into_owned();
        for (k, v) in [("login.username", username.as_str()), ("login.password", password.as_str())]
            .into_iter()
            .chain(extra.iter().copied())
        {
            body = body.replace(&format!("{{{k}}}"), &json_str(v));
        }
        self.send_inner(req, Some(body.into_bytes())).await
    }

    async fn send_inner(&mut self, req: &ArmedRequest, body_override: Option<Vec<u8>>) -> Result<Exchange, HttpError> {
        if self.halted {
            return Err(self.halt_error());
        }
        let intent = req.intent();
        // IP-literal hosts never reach the resolver, so check them here.
        if let Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) = intent.url.host() {
            let ip: IpAddr = intent
                .url
                .host_str()
                .unwrap_or_default()
                .trim_matches(['[', ']'])
                .parse()
                .map_err(|_| HttpError::Transport("unparsable IP host".into()))?;
            check_resolved_ip(ip, self.scope.scope.environment)?;
        }
        // Never send a target credential to vf's own listener; a login carries none (it's how one is made).
        let cred =
            if req.infrastructure() || intent.login.is_some() { None } else { self.credential_for(&intent.principal)? };

        if let Some(last) = self.last_sent {
            let next = last + self.min_interval;
            if Instant::now() < next {
                tokio::time::sleep_until(next).await;
            }
        }
        self.last_sent = Some(Instant::now());

        let method = match intent.method {
            Method::Get => reqwest::Method::GET,
            Method::Head => reqwest::Method::HEAD,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Patch => reqwest::Method::PATCH,
            Method::Delete => reqwest::Method::DELETE,
        };
        let mut rb = self.http.request(method, intent.url.clone());
        for (k, v) in &intent.headers {
            rb = rb.header(k, v);
        }
        rb = match cred {
            None => rb,
            Some(Credential::Bearer(t)) => rb.bearer_auth(t),
            Some(Credential::Cookie(c)) => rb.header(reqwest::header::COOKIE, c),
            Some(Credential::Basic { user, password }) => rb.basic_auth(user, Some(password)),
            // A username and password are only ever used to fill a declared login, never sent as is.
            Some(Credential::Login { .. }) => return Err(HttpError::NoSession(intent.principal.clone())),
        };
        if let Some(b) = body_override.or_else(|| intent.body.clone()) {
            rb = rb.body(b);
        }
        let resp = rb.send().await.map_err(|e| HttpError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        let bytes = resp.bytes().await.map_err(|e| HttpError::Transport(e.to_string()))?;
        let truncated = bytes.len() > MAX_BODY;
        let kept = bytes[..bytes.len().min(MAX_BODY)].to_vec();
        let body = String::from_utf8_lossy(&kept).into_owned();

        self.record_status(status);
        Ok(Exchange { status, headers, body, bytes: kept, truncated })
    }

    fn record_status(&mut self, status: u16) {
        self.recent_5xx.push_back(status >= 500);
        if self.recent_5xx.len() > ERROR_WINDOW {
            self.recent_5xx.pop_front();
        }
        let errors = self.recent_5xx.iter().filter(|e| **e).count();
        let n = self.recent_5xx.len();
        if n >= MIN_WINDOW_FOR_HALT && errors as f64 / n as f64 > self.scope.limits.halt_on_error_rate {
            self.halted = true;
        }
    }

    fn halt_error(&self) -> HttpError {
        HttpError::Halted {
            errors: self.recent_5xx.iter().filter(|e| **e).count(),
            window: self.recent_5xx.len(),
            limit: self.scope.limits.halt_on_error_rate,
        }
    }

    pub fn is_halted(&self) -> bool {
        self.halted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use chrono::Utc;
    use vf_core::scope::CapabilityClass;
    use vf_policy::{Kernel, RequestIntent};

    const SCOPE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");

    /// Echoes the Authorization header; /boom returns 500; /redirect returns 302.
    async fn serve() -> u16 {
        let app = Router::new()
            .route(
                "/api/v1/echo",
                get(|h: HeaderMap| async move {
                    h.get("authorization").map(|v| v.to_str().unwrap().to_string()).unwrap_or("none".into())
                }),
            )
            .route("/api/v1/boom", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
            .route(
                "/api/v1/redirect",
                get(|| async { (StatusCode::FOUND, [("location", "http://169.254.169.254/latest")]) }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        port
    }

    /// Session Keeper: the login body is filled from the vault only when sent (JSON-escaped), the session it
    /// returns is what later requests carry, and a login principal with no session can't send at all.
    #[tokio::test]
    async fn logins_are_filled_at_send_time_and_sessions_are_used() {
        use axum::routing::post;
        let app = Router::new()
            .route(
                "/api/v1/login",
                post(|body: String| async move { format!(r#"{{"echo":{body},"token":"sess-1"}}"#) }),
            )
            .route(
                "/api/v1/echo",
                get(|h: HeaderMap| async move {
                    h.get("authorization").map(|v| v.to_str().unwrap().to_string()).unwrap_or("none".into())
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let login = r#"
[[login]]
id = "pw"
door = "invoices-v1"
method = "POST"
path = "/login"
json = { u = "{login.username}", p = "{login.password}" }
token = "$.token"
"#;
        let text = SCOPE.replace("8081", &port.to_string()).replace(
            r#"vault_ref = "vf://twinlab-vuln/B_member" }"#,
            r#"vault_ref = "vf://twinlab-vuln/B_member", login = "pw" }"#,
        ) + login;
        let mut scope = ScopeFile::load(&text).unwrap();
        scope.limits.requests_per_second = 1000.0;
        let vault = FileVault::parse(
            "format = \"vf.vault/1\"\n[credential.\"vf://twinlab-vuln/B_member\"]\nusername = \"B_member\"\npassword = 'p\"w\\x'\n",
        )
        .unwrap();
        let mut k = Kernel::new(scope.clone());
        k.arm(Utc::now(), 1).unwrap();
        let mut c = Client::new(scope.clone(), Arc::new(vault)).unwrap();
        let echo = url::Url::parse(&format!("http://127.0.0.1:{port}/api/v1/echo")).unwrap();

        assert!(c.needs_login("B_member") && !c.needs_login("A_member"));
        let a = k
            .authorize(RequestIntent::new(Method::Get, echo.clone(), "B_member", CapabilityClass::C2), Utc::now(), None)
            .unwrap();
        assert!(matches!(c.send(&a).await, Err(HttpError::NoSession(_))), "no session, no request");

        let mut li = RequestIntent::new(
            Method::Post,
            url::Url::parse(&format!("http://127.0.0.1:{port}/api/v1/login")).unwrap(),
            "B_member",
            CapabilityClass::C2,
        );
        li.body = Some(br#"{"p":"{login.password}","u":"{login.username}"}"#.to_vec());
        li.login = Some("pw".into());
        let armed = k.authorize(li, Utc::now(), None).unwrap();
        assert!(armed.approved_by().is_none(), "a declared login needs no per-action approval");
        assert!(c.send(&armed).await.is_err(), "a login only goes through send_login");
        let x = c.send_login(&armed, &[]).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&x.body).unwrap();
        assert_eq!(v["echo"], serde_json::json!({"p": "p\"w\\x", "u": "B_member"}), "filled and JSON-escaped");
        assert!(
            String::from_utf8_lossy(armed.intent().body.as_deref().unwrap()).contains("{login.password}"),
            "the kernel saw it unfilled"
        );

        c.set_session("B_member", Credential::Bearer("sess-1".into()), Some(Duration::from_secs(60)));
        assert!(!c.needs_login("B_member"));
        let a = k
            .authorize(RequestIntent::new(Method::Get, echo, "B_member", CapabilityClass::C2), Utc::now(), None)
            .unwrap();
        assert_eq!(c.send(&a).await.unwrap().body, "Bearer sess-1");
        c.drop_sessions();
        assert!(c.needs_login("B_member"));

        // The kernel arms a login only if it's exactly the declared request, for a principal that uses it.
        let wrong = |principal: &str, path: &str| {
            let mut i = RequestIntent::new(
                Method::Post,
                url::Url::parse(&format!("http://127.0.0.1:{port}/api/v1{path}")).unwrap(),
                principal,
                CapabilityClass::C2,
            );
            i.login = Some("pw".into());
            i
        };
        assert!(matches!(
            k.authorize(wrong("A_member", "/login"), Utc::now(), None),
            Err(vf_policy::Denied::LoginMismatch(_))
        ));
        assert!(matches!(
            k.authorize(wrong("B_member", "/invoices"), Utc::now(), None),
            Err(vf_policy::Denied::LoginMismatch(_))
        ));
    }

    fn setup(port: u16, extra_scope: &str) -> (Kernel, Client) {
        let text = SCOPE.replace("8081", &port.to_string()) + extra_scope;
        let mut scope = ScopeFile::load(&text).unwrap();
        scope.limits.requests_per_second = 1000.0;
        let vault = FileVault::parse(
            "format = \"vf.vault/1\"\n[credential.\"vf://twinlab-vuln/A_member\"]\nbearer = \"lab-A_member\"\n",
        )
        .unwrap();
        let mut k = Kernel::new(scope.clone());
        k.arm(Utc::now(), 1).unwrap();
        (k, Client::new(scope, Arc::new(vault)).unwrap())
    }

    fn intent(port: u16, path: &str, who: &str) -> RequestIntent {
        let url = url::Url::parse(&format!("http://127.0.0.1:{port}{path}")).unwrap();
        RequestIntent::new(Method::Get, url, who, CapabilityClass::C2)
    }

    #[tokio::test]
    async fn injects_credentials_only_for_the_named_principal() {
        let port = serve().await;
        let (mut k, mut c) = setup(port, "");
        let r = k.authorize(intent(port, "/api/v1/echo", "A_member"), Utc::now(), None).unwrap();
        assert_eq!(c.send(&r).await.unwrap().body, "Bearer lab-A_member");
        let r = k.authorize(intent(port, "/api/v1/echo", "anonymous"), Utc::now(), None).unwrap();
        assert_eq!(c.send(&r).await.unwrap().body, "none");
        let r = k.authorize(intent(port, "/api/v1/echo", "B_member"), Utc::now(), None).unwrap();
        assert!(matches!(c.send(&r).await, Err(HttpError::NoCredential(_))), "no vault entry, no request");
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let port = serve().await;
        let (mut k, mut c) = setup(port, "");
        let r = k.authorize(intent(port, "/api/v1/redirect", "anonymous"), Utc::now(), None).unwrap();
        let x = c.send(&r).await.unwrap();
        assert_eq!(x.status, 302, "the redirect to the metadata address is returned, not followed");
    }

    #[tokio::test]
    async fn halts_when_5xx_spike() {
        let port = serve().await;
        let (mut k, mut c) = setup(port, "");
        let mut halted = false;
        for _ in 0..20 {
            let r = k.authorize(intent(port, "/api/v1/boom", "anonymous"), Utc::now(), None).unwrap();
            if let Err(HttpError::Halted { .. }) = c.send(&r).await {
                halted = true;
                break;
            }
        }
        assert!(halted && c.is_halted());
    }

    #[tokio::test]
    async fn resolver_refuses_forbidden_addresses() {
        let r = CheckedResolver { env: Environment::Authorized };
        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        let res = reqwest::dns::Resolve::resolve(&r, name).await;
        assert!(res.is_err(), "localhost resolves to loopback, forbidden under an authorized scope");
    }

    #[test]
    fn keychain_vault_round_trip_on_the_mock_store() {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        let k = KeychainVault::with_service("vf-test");
        assert_eq!(k.read("vf://s/a").unwrap(), None);
        // The mock store keeps nothing between Entry handles, so this checks encoding through one handle
        // and the empty case; the real store is exercised by `vf vault` on a desktop.
        let c = Credential::Basic { user: "u".into(), password: "p".into() };
        assert!(k.store("vf://s/a", &c).is_ok());
    }

    #[test]
    fn vault_parsing_and_redacted_debug() {
        let v = FileVault::parse("format = \"vf.vault/1\"\n[credential.\"vf://s/a\"]\nbearer = \"secret-token\"\n")
            .unwrap();
        let c = v.credential("vf://s/a").unwrap();
        assert!(!format!("{c:?}").contains("secret-token"));
        assert!(
            FileVault::parse("format = \"vf.vault/1\"\n[credential.\"vf://s/a\"]\nbearer = \"x\"\ncookie = \"y\"\n")
                .is_err()
        );
    }
}
