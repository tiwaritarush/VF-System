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
    Basic { user: String, password: String },
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Bearer(_) => "Bearer(<redacted>)",
            Self::Cookie(_) => "Cookie(<redacted>)",
            Self::Basic { .. } => "Basic(<redacted>)",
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
            let c = match (e.bearer, e.cookie, e.basic_user, e.basic_password) {
                (Some(b), None, None, None) => Credential::Bearer(b),
                (None, Some(c), None, None) => Credential::Cookie(c),
                (None, None, Some(user), Some(password)) => Credential::Basic { user, password },
                _ => return Err(format!("{r}: give exactly one of bearer, cookie, or basic_user + basic_password")),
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
        Ok(Some(match (s("bearer"), s("cookie"), s("basic_user"), s("basic_password")) {
            (Some(t), None, None, None) => Credential::Bearer(t),
            (None, Some(c), None, None) => Credential::Cookie(c),
            (None, None, Some(user), Some(password)) => Credential::Basic { user, password },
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
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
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
        })
    }

    fn credential_for(&self, principal: &str) -> Result<Option<Credential>, HttpError> {
        if principal == "anonymous" {
            return Ok(None);
        }
        let p = self.scope.principal(principal).ok_or_else(|| HttpError::UnknownPrincipal(principal.into()))?;
        if p.auth.kind == AuthKind::None {
            return Ok(None);
        }
        let r = p.auth.vault_ref.as_deref().unwrap_or_default();
        self.vault.credential(r).map(Some).ok_or_else(|| HttpError::NoCredential(r.into()))
    }

    /// Send one kernel-authorized request.
    pub async fn send(&mut self, req: &ArmedRequest) -> Result<Exchange, HttpError> {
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
        // Never send a target credential to vf's own listener.
        let cred = if req.infrastructure() { None } else { self.credential_for(&intent.principal)? };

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
        };
        if let Some(b) = &intent.body {
            rb = rb.body(b.clone());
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
