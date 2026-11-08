//! The scope file (`vf.scope/1`). Spec: `docs/specs/scope-file.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::validate::{Issues, LoadError, is_hex64, is_ident};

pub const FORMAT: &str = "vf.scope/1";

/// Vulnerability types excluded by default, merged with `policy.excluded_types`.
pub const BUILTIN_EXCLUSIONS: &[&str] = &[
    "self_xss",
    "logout_csrf",
    "missing_headers_without_impact",
    "rate_limiting_without_impact",
    "clickjacking_non_sensitive",
    "version_disclosure",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeFile {
    pub format: String,
    pub scope: ScopeSection,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub limits: Limits,
    pub roles: Roles,
    pub principal: Vec<Principal>,
    pub account: Vec<Account>,
    #[serde(default)]
    pub door: Vec<Door>,
    /// vf's own callback listener, webhook receiver and mail sink (PLAN §0c "Campaign Infrastructure Kit").
    pub infrastructure: Option<Infrastructure>,
    /// Login recipes for the Session Keeper.
    #[serde(default)]
    pub login: Vec<LoginRecipe>,
    /// The app's documentation as reviewed for this campaign: what the docs say is allowed. The
    /// `documented_behavior` library sub-test looks a candidate up here (evidence spec §3).
    pub documentation: Option<Documentation>,
    /// Public data sources that passive (C1) tools may query about this scope (certificate transparency, web
    /// archives). Not the target: anonymous GETs only, and only for class C1 (PLAN §5b).
    pub passive: Option<Passive>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Passive {
    /// Base URLs, e.g. `https://crt.sh/`. A request is to a source if it's the same origin and under its path.
    pub sources: Vec<String>,
}

/// Documentation the operator (or, from Phase 4, intent mining) reviewed, and the behaviors it allows.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Documentation {
    /// The sources reviewed: URLs or document names. At least one.
    pub reviewed: Vec<String>,
    #[serde(default)]
    pub statement: Vec<DocStatement>,
}

/// One documented behavior, quoted from a reviewed source.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocStatement {
    pub id: String,
    /// One of `reviewed`.
    pub source: String,
    /// The documentation's own words.
    pub quote: String,
    pub allows: DocAllows,
}

/// Who the statement lets do what: a role from `[roles]` (or `"*"` for any signed-in principal) and a claim
/// pattern `read:<resource>@*`, `write:<resource>@*` or `account:*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocAllows {
    pub attacker_role: String,
    pub claimed: String,
}

impl DocAllows {
    /// Does this cover an attacker with `role` claiming `claimed` (an authority string)?
    pub fn covers(&self, role: &str, claimed: &str) -> bool {
        let role_ok = self.attacker_role == "*" || self.attacker_role == role;
        let claim_ok = match self.claimed.strip_suffix('*') {
            Some(prefix) => claimed.starts_with(prefix) && claimed.len() > prefix.len(),
            None => self.claimed == claimed,
        };
        role_ok && claim_ok
    }
}

/// The campaign's own infrastructure: where vf listens and the public URL targets reach it on.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Infrastructure {
    /// Local address the HTTP listener binds, e.g. `127.0.0.1:9911` or `0.0.0.0:443` behind a TLS proxy.
    pub http_bind: String,
    /// The URL targets and browsers use to reach the listener. `https` and a public host under `authorized`.
    pub public_base: String,
    pub dns: Option<DnsListener>,
    pub mail: Option<MailSink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsListener {
    /// UDP address to bind, e.g. `0.0.0.0:53`.
    pub bind: String,
    /// The zone delegated to this listener: every name under it is answered and recorded.
    pub zone: String,
    /// The A record returned for every name in the zone.
    pub answer: std::net::Ipv4Addr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSink {
    /// TCP address the catch-all SMTP sink binds.
    pub bind: String,
    /// The catch-all domain: every address `@domain` is accepted.
    pub domain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSection {
    pub id: String,
    pub environment: Environment,
    pub program: String,
    pub authorization: Authorization,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
    #[serde(rename = "in")]
    pub in_rules: Vec<Rule>,
    #[serde(default)]
    pub out: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    Lab,
    Authorized,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub document: String,
    pub sha256: String,
    pub granted_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub host: Option<String>,
    pub url: Option<String>,
    pub ports: Option<Vec<u16>>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CapabilityClass {
    C0,
    C1,
    C2,
    C3,
    C4,
    C5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WritePolicy {
    #[default]
    PerActionApproval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RatingScale {
    Cvss4,
    Vrt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    pub allow_classes: Vec<CapabilityClass>,
    pub allow_high_risk: bool,
    pub writes: WritePolicy,
    pub excluded_types: Vec<String>,
    pub rating_scale: Vec<RatingScale>,
    /// URLs (or URL prefixes ending in `/`) where the app changes state on a GET. The kernel treats a GET
    /// to one as a write: it needs a per-action approval, so no crawler, tool or engine sends it by itself.
    pub unsafe_get: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allow_classes: vec![CapabilityClass::C0, CapabilityClass::C1],
            allow_high_risk: false,
            writes: WritePolicy::PerActionApproval,
            excluded_types: Vec::new(),
            rating_scale: vec![RatingScale::Cvss4],
            unsafe_get: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub requests_per_second: f64,
    pub max_requests: u64,
    pub halt_on_error_rate: f64,
    pub max_arming_hours: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self { requests_per_second: 2.0, max_requests: 5000, halt_on_error_rate: 0.2, max_arming_hours: 8 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roles {
    /// Highest first. `anonymous` is implicitly the lowest.
    pub order: Vec<String>,
}

impl Roles {
    /// Rank of a role: 0 is the highest. `anonymous` and unknown roles rank lowest.
    pub fn rank(&self, role: &str) -> usize {
        self.order.iter().position(|r| r == role).unwrap_or(self.order.len())
    }

    /// True if `a` ranks strictly higher than `b`.
    pub fn outranks(&self, a: &str, b: &str) -> bool {
        self.rank(a) < self.rank(b)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackerRole {
    Anonymous,
    OtherTenant,
    LowPrivilegeMember,
    Victim,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub name: String,
    pub tenant: String,
    pub role: String,
    pub attacker_roles: Vec<AttackerRole>,
    pub auth: Auth,
    pub lineage: Lineage,
    /// The principal's identity **in the app**, for tests to use: `{attacker.username}`, `{owner.email}`.
    /// Non-secret identifiers only; credentials belong in the vault.
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    /// vf's automated browser may hold this principal's session while it renders a page (a single-page app
    /// that keeps its session in the page). Only with a Session Keeper login whose recipe has `browser`; the
    /// session lives only in that render's throwaway profile, and every request still goes through the kernel.
    #[serde(default)]
    pub browser_session: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    None,
    Bearer,
    Cookie,
    Basic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub kind: AuthKind,
    pub vault_ref: Option<String>,
    /// A `[[login]]` recipe id: the Session Keeper logs in with the vault's username and password and uses
    /// the session it gets (`kind` says whether that's a bearer token or a cookie).
    pub login: Option<String>,
}

/// How the Session Keeper logs a principal in (PLAN §0c "Session Keeper"). The request is declared here, in
/// the signed scope, so the kernel arms it without per-action approval. `{login.username}` and
/// `{login.password}` come from the vault at send time; nothing else sees them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRecipe {
    pub id: String,
    /// A door id (not `infrastructure`).
    pub door: String,
    pub method: crate::dsl::Method,
    pub path: String,
    /// The JSON body, with `{login.username}` and `{login.password}`.
    pub json: serde_json::Value,
    /// For bearer sessions: where the token is in the JSON response.
    pub token: Option<String>,
    /// For cookie sessions: the `Set-Cookie` name that carries the session.
    pub cookie: Option<String>,
    /// Where the lifetime in seconds is in the JSON response, if the app says.
    pub expires_in: Option<String>,
    /// A second factor. vf never answers it itself: the code comes from a person.
    pub mfa: Option<MfaStep>,
    /// Where a single-page app keeps the session in the page, for principals with `browser_session`: storage
    /// key → JSON path into the login response.
    pub browser: Option<BrowserSession>,
}

/// How a single-page app holds its session in the browser: what its own login code would store.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSession {
    #[serde(default)]
    pub local_storage: BTreeMap<String, String>,
    #[serde(default)]
    pub session_storage: BTreeMap<String, String>,
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
}

impl BrowserSession {
    /// `(where, key, JSON path)` for every entry: where is `local_storage`, `session_storage` or `cookies`.
    pub fn entries(&self) -> impl Iterator<Item = (&'static str, &String, &String)> {
        let local = self.local_storage.iter().map(|(k, v)| ("local_storage", k, v));
        let session = self.session_storage.iter().map(|(k, v)| ("session_storage", k, v));
        let cookies = self.cookies.iter().map(|(k, v)| ("cookies", k, v));
        local.chain(session).chain(cookies)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfaStep {
    /// Where the challenge is in the first response; if it's there, a second factor is needed.
    pub challenge: String,
    pub path: String,
    /// The JSON body, with `{login.challenge}` and `{login.code}`.
    pub json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lineage {
    /// `self_signup`, `operator`, or `principal:<name>`.
    pub created_by: String,
    pub authority: String,
}

impl Lineage {
    /// The creating principal's name, if this credential was created by another principal.
    pub fn creator(&self) -> Option<&str> {
        self.created_by.strip_prefix("principal:")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureState {
    Enabled,
    Disabled,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeaturesSource {
    #[default]
    Operator,
    Observed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub tenant: String,
    pub plan: String,
    #[serde(default)]
    pub features: BTreeMap<String, FeatureState>,
    #[serde(default)]
    pub features_source: FeaturesSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoorKind {
    Rest,
    Graphql,
    Export,
    Search,
    Other,
    /// vf's own listener (`[infrastructure].public_base`). Not the target: credentials are never sent there,
    /// and requests to it need no write approval.
    Infrastructure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Door {
    pub id: String,
    pub resource: String,
    pub kind: DoorKind,
    pub base: String,
}

impl ScopeFile {
    /// Parse TOML and validate. Returns every validation problem at once.
    pub fn load(text: &str) -> Result<Self, LoadError> {
        let scope: ScopeFile = toml::from_str(text).map_err(|e| LoadError::Parse(e.to_string()))?;
        scope.validate().map_err(LoadError::Invalid)?;
        Ok(scope)
    }

    pub fn principal(&self, name: &str) -> Option<&Principal> {
        self.principal.iter().find(|p| p.name == name)
    }

    pub fn login_recipe(&self, id: &str) -> Option<&LoginRecipe> {
        self.login.iter().find(|l| l.id == id)
    }

    pub fn door(&self, id: &str) -> Option<&Door> {
        self.door.iter().find(|d| d.id == id)
    }

    pub fn account(&self, tenant: &str) -> Option<&Account> {
        self.account.iter().find(|a| a.tenant == tenant)
    }

    /// Built-in exclusions merged with the program's own.
    pub fn excluded_types(&self) -> BTreeSet<String> {
        BUILTIN_EXCLUSIONS.iter().map(|s| s.to_string()).chain(self.policy.excluded_types.iter().cloned()).collect()
    }

    /// Could anything on `scheme://host:port` be in scope? Used for CONNECT, which names only the origin.
    /// True if an `in` rule covers that origin (any path) and no `out` rule excludes the whole origin.
    pub fn origin_in_scope(&self, scheme: &str, host: &str, port: u16) -> bool {
        let Ok(origin) = Url::parse(&format!("{scheme}://{host}:{port}/")) else { return false };
        let same_origin = |r: &Rule| match (&r.host, &r.url) {
            (Some(_), _) => r.matches(&origin),
            (None, Some(u)) => Url::parse(u).is_ok_and(|u| {
                u.scheme() == origin.scheme()
                    && u.host_str().map(str::to_ascii_lowercase) == origin.host_str().map(str::to_ascii_lowercase)
                    && u.port_or_known_default() == origin.port_or_known_default()
            }),
            _ => false,
        };
        let whole_origin_out = |r: &Rule| match (&r.host, &r.url) {
            (Some(_), _) => r.matches(&origin),
            (None, Some(u)) => same_origin(r) && Url::parse(u).is_ok_and(|u| u.path() == "/"),
            _ => false,
        };
        self.scope.in_rules.iter().any(same_origin) && !self.scope.out.iter().any(whole_origin_out)
    }

    /// In scope = at least one `in` rule matches and no `out` rule matches.
    /// True if `url` is on vf's own listener (same origin as `[infrastructure].public_base`, under its path).
    pub fn is_infrastructure(&self, url: &Url) -> bool {
        let Some(base) = self.infrastructure.as_ref().and_then(|i| Url::parse(&i.public_base).ok()) else {
            return false;
        };
        url.scheme() == base.scheme()
            && url.host_str().map(str::to_ascii_lowercase) == base.host_str().map(str::to_ascii_lowercase)
            && url.port_or_known_default() == base.port_or_known_default()
            && {
                let prefix = base.path().trim_end_matches('/');
                let path = url.path();
                path == prefix || path.starts_with(&format!("{prefix}/"))
            }
    }

    /// Does the app change state on a GET to `url` (`policy.unsafe_get`)?
    pub fn is_unsafe_get(&self, url: &Url) -> bool {
        self.policy.unsafe_get.iter().any(|u| {
            Url::parse(u).is_ok_and(|base| {
                base.scheme() == url.scheme()
                    && base.host_str().map(str::to_ascii_lowercase) == url.host_str().map(str::to_ascii_lowercase)
                    && base.port_or_known_default() == url.port_or_known_default()
                    && if base.path().ends_with('/') {
                        url.path().starts_with(base.path())
                    } else {
                        url.path() == base.path()
                    }
            })
        })
    }

    /// The declared passive source `url` is under, if any (same origin, under its path).
    pub fn passive_source(&self, url: &Url) -> Option<&str> {
        self.passive.as_ref()?.sources.iter().map(String::as_str).find(|s| {
            Url::parse(s).is_ok_and(|base| {
                url.scheme() == base.scheme()
                    && url.host_str().map(str::to_ascii_lowercase) == base.host_str().map(str::to_ascii_lowercase)
                    && url.port_or_known_default() == base.port_or_known_default()
                    && {
                        let prefix = base.path().trim_end_matches('/');
                        url.path() == prefix || url.path().starts_with(&format!("{prefix}/"))
                    }
            })
        })
    }

    pub fn is_in_scope(&self, url: &Url) -> bool {
        self.scope.in_rules.iter().any(|r| r.matches(url)) && !self.scope.out.iter().any(|r| r.matches(url))
    }

    pub fn validate(&self) -> Result<(), Issues> {
        let mut is = Issues::default();
        if self.format != FORMAT {
            is.push("format", format!("expected \"{FORMAT}\", got \"{}\"", self.format));
        }
        self.validate_scope_section(&mut is);
        self.validate_policy(&mut is);
        self.validate_limits(&mut is);
        self.validate_roles(&mut is);
        self.validate_accounts(&mut is);
        self.validate_principals(&mut is);
        self.validate_doors(&mut is);
        self.validate_infrastructure(&mut is);
        self.validate_logins(&mut is);
        self.validate_documentation(&mut is);
        self.validate_passive(&mut is);
        is.into_result()
    }

    fn validate_scope_section(&self, is: &mut Issues) {
        let s = &self.scope;
        if !is_ident(&s.id, 3, 64, b"-", false) {
            is.push("scope.id", "must match [a-z0-9-]{3,64}");
        }
        if s.valid_from >= s.valid_until {
            is.push("scope.valid_until", "must be after valid_from");
        }
        if !is_hex64(&s.authorization.sha256) {
            is.push("scope.authorization.sha256", "must be 64 lowercase hex characters");
        }
        if s.in_rules.is_empty() {
            is.push("scope.in", "at least one in-scope rule is required");
        }
        for (kind, rules) in [("in", &s.in_rules), ("out", &s.out)] {
            for (n, r) in rules.iter().enumerate() {
                let path = format!("scope.{kind}[{n}]");
                if let Err(msg) = r.check() {
                    is.push(&path, msg);
                    continue;
                }
                if kind == "in" && s.environment == Environment::Lab && !r.is_lab_host() {
                    is.push(&path, "a lab scope may only name lab hosts (localhost, loopback, RFC 1918, .localhost, .test, .lab.internal)");
                }
            }
        }
    }

    fn validate_policy(&self, is: &mut Issues) {
        let p = &self.policy;
        if p.allow_classes.contains(&CapabilityClass::C5) {
            is.push("policy.allow_classes", "C5 (destructive / DoS) can never be allowed");
        }
        if p.allow_classes.contains(&CapabilityClass::C4) && !p.allow_high_risk {
            is.push("policy.allow_classes", "C4 requires allow_high_risk = true");
        }
        if p.rating_scale.is_empty() {
            is.push("policy.rating_scale", "at least one rating scale is required");
        }
        for (n, u) in p.unsafe_get.iter().enumerate() {
            match Url::parse(u) {
                Ok(url) if self.is_in_scope(&url) && url.query().is_none() => {}
                Ok(_) => is.push(format!("policy.unsafe_get[{n}]"), "must be an in-scope URL with no query"),
                Err(e) => is.push(format!("policy.unsafe_get[{n}]"), format!("invalid URL: {e}")),
            }
        }
    }

    fn validate_limits(&self, is: &mut Issues) {
        let l = &self.limits;
        if !(l.requests_per_second > 0.0 && l.requests_per_second.is_finite()) {
            is.push("limits.requests_per_second", "must be > 0");
        }
        if l.max_requests == 0 {
            is.push("limits.max_requests", "must be > 0");
        }
        if !(0.0..=1.0).contains(&l.halt_on_error_rate) {
            is.push("limits.halt_on_error_rate", "must be between 0 and 1");
        }
        if !(1..=24).contains(&l.max_arming_hours) {
            is.push("limits.max_arming_hours", "must be between 1 and 24");
        }
    }

    fn validate_roles(&self, is: &mut Issues) {
        let order = &self.roles.order;
        if order.is_empty() {
            is.push("roles.order", "at least one role is required");
        }
        let mut seen = BTreeSet::new();
        for r in order {
            if r == "anonymous" {
                is.push("roles.order", "\"anonymous\" is implicit and must not be listed");
            }
            if !seen.insert(r) {
                is.push("roles.order", format!("duplicate role \"{r}\""));
            }
        }
    }

    fn known_role(&self, r: &str) -> bool {
        r == "anonymous" || self.roles.order.iter().any(|o| o == r)
    }

    fn validate_accounts(&self, is: &mut Issues) {
        let mut seen = BTreeSet::new();
        for (n, a) in self.account.iter().enumerate() {
            if !seen.insert(&a.tenant) {
                is.push(format!("account[{n}].tenant"), format!("duplicate tenant \"{}\"", a.tenant));
            }
        }
    }

    fn validate_principals(&self, is: &mut Issues) {
        if self.principal.is_empty() {
            is.push("principal", "at least one principal is required");
        }
        let names: BTreeSet<&str> = self.principal.iter().map(|p| p.name.as_str()).collect();
        let mut seen = BTreeSet::new();
        for (n, p) in self.principal.iter().enumerate() {
            let at = |f: &str| format!("principal[{n}].{f}");
            if !is_ident(&p.name, 1, 32, b"_", true) {
                is.push(at("name"), "must match [A-Za-z0-9_]{1,32}");
            }
            if !seen.insert(&p.name) {
                is.push(at("name"), format!("duplicate principal \"{}\"", p.name));
            }
            if p.tenant != "none" && self.account(&p.tenant).is_none() {
                is.push(at("tenant"), format!("no [[account]] for tenant \"{}\"", p.tenant));
            }
            if !self.known_role(&p.role) {
                is.push(at("role"), format!("role \"{}\" is not in roles.order", p.role));
            }
            if p.attacker_roles.is_empty() {
                is.push(at("attacker_roles"), "at least one attacker role is required");
            }
            match (p.auth.kind, &p.auth.vault_ref) {
                (AuthKind::None, Some(_)) => is.push(at("auth.vault_ref"), "must be absent when kind = \"none\""),
                (AuthKind::None, None) => {}
                (_, None) => is.push(at("auth.vault_ref"), "required unless kind = \"none\""),
                (_, Some(r)) => {
                    let want = format!("vf://{}/{}", self.scope.id, p.name);
                    if *r != want {
                        is.push(at("auth.vault_ref"), format!("must be \"{want}\""));
                    }
                }
            }
            let cb = &p.lineage.created_by;
            match p.lineage.creator() {
                Some(c) if !names.contains(c) => {
                    is.push(at("lineage.created_by"), format!("unknown principal \"{c}\""));
                }
                Some(c) if c == p.name => is.push(at("lineage.created_by"), "a principal can't create itself"),
                Some(_) => {}
                None if cb == "self_signup" || cb == "operator" => {}
                None => {
                    is.push(at("lineage.created_by"), "expected \"self_signup\", \"operator\" or \"principal:<name>\"")
                }
            }
            for k in p.attributes.keys() {
                if !is_ident(k, 1, 32, b"_", false) {
                    is.push(at(&format!("attributes.{k}")), "attribute names must match [a-z0-9_]{1,32}");
                }
                if ["password", "token", "secret", "cookie", "apikey", "api_key", "session"]
                    .iter()
                    .any(|w| k.contains(w))
                {
                    is.push(
                        at(&format!("attributes.{k}")),
                        "attributes are for identifiers; credentials go in the vault",
                    );
                }
            }
            if !self.known_role(&p.lineage.authority) {
                is.push(at("lineage.authority"), format!("role \"{}\" is not in roles.order", p.lineage.authority));
            }
        }
    }

    fn validate_doors(&self, is: &mut Issues) {
        let mut seen = BTreeSet::new();
        for (n, d) in self.door.iter().enumerate() {
            if !seen.insert(&d.id) {
                is.push(format!("door[{n}].id"), format!("duplicate door \"{}\"", d.id));
            }
            match (Url::parse(&d.base), d.kind == DoorKind::Infrastructure) {
                (Ok(u), true) if self.is_infrastructure(&u) => {}
                (Ok(_), true) => is.push(
                    format!("door[{n}].base"),
                    "an infrastructure door must be under [infrastructure].public_base",
                ),
                (Ok(u), false) if self.is_infrastructure(&u) => {
                    is.push(format!("door[{n}].base"), "vf's own listener needs kind = \"infrastructure\"")
                }
                (Ok(u), false) if self.is_in_scope(&u) => {}
                (Ok(_), false) => is.push(format!("door[{n}].base"), "not in scope"),
                (Err(e), _) => is.push(format!("door[{n}].base"), format!("invalid URL: {e}")),
            }
        }
    }

    fn validate_documentation(&self, is: &mut Issues) {
        let Some(d) = &self.documentation else { return };
        if d.reviewed.is_empty() {
            is.push("documentation.reviewed", "name at least one reviewed source");
        }
        let mut ids = BTreeSet::new();
        for (n, st) in d.statement.iter().enumerate() {
            let at = |f: &str| format!("documentation.statement[{n}].{f}");
            if !is_ident(&st.id, 1, 64, b"-", false) || !ids.insert(&st.id) {
                is.push(at("id"), "must be a unique [a-z0-9-]{1,64}");
            }
            if !d.reviewed.contains(&st.source) {
                is.push(at("source"), "must be one of documentation.reviewed");
            }
            if st.quote.trim().is_empty() {
                is.push(at("quote"), "quote the documentation");
            }
            if st.allows.attacker_role != "*" && !self.known_role(&st.allows.attacker_role) {
                is.push(
                    at("allows.attacker_role"),
                    format!("role \"{}\" is not in roles.order", st.allows.attacker_role),
                );
            }
            let c = &st.allows.claimed;
            let ok = c == "account:*"
                || ["read:", "write:"].iter().any(|k| {
                    c.strip_prefix(k)
                        .and_then(|r| r.strip_suffix("@*"))
                        .is_some_and(|r| is_ident(r, 1, 64, b"_-", false))
                });
            if !ok {
                is.push(at("allows.claimed"), "must be read:<resource>@*, write:<resource>@* or account:*");
            }
        }
    }

    fn validate_logins(&self, is: &mut Issues) {
        let mut ids = BTreeSet::new();
        for (n, l) in self.login.iter().enumerate() {
            let at = |f: &str| format!("login[{n}].{f}");
            if !is_ident(&l.id, 1, 32, b"-", false) || !ids.insert(&l.id) {
                is.push(at("id"), "must be a unique [a-z0-9-]{1,32}");
            }
            match self.door(&l.door) {
                None => is.push(at("door"), format!("unknown door \"{}\"", l.door)),
                Some(d) if d.kind == DoorKind::Infrastructure => {
                    is.push(at("door"), "a login goes to the target, not vf's listener")
                }
                Some(_) => {}
            }
            let paths = std::iter::once(("path", &l.path)).chain(l.mfa.as_ref().map(|m| ("mfa.path", &m.path)));
            for (f, p) in paths {
                if !p.starts_with('/') || p.contains("://") || p.contains('{') {
                    is.push(at(f), "must be a fixed path relative to the door, starting with '/'");
                }
            }
            let allowed = |v: &serde_json::Value, names: &[&str], f: &str, is: &mut Issues| {
                let mut strs = Vec::new();
                json_strings(v, &mut strs);
                for s in strs {
                    match crate::dsl::placeholders(s) {
                        Err(e) => is.push(at(f), e),
                        Ok(ps) => {
                            for p in ps.iter().filter(|p| !names.contains(&p.as_str())) {
                                is.push(at(f), format!("only {names:?} can be used here, not \"{{{p}}}\""));
                            }
                        }
                    }
                }
            };
            allowed(&l.json, &["login.username", "login.password"], "json", is);
            if let Some(m) = &l.mfa {
                allowed(&m.json, &["login.challenge", "login.code"], "mfa.json", is);
                if crate::jsonpath::parse(&m.challenge).is_none() {
                    is.push(at("mfa.challenge"), "outside the allowed JSON path subset");
                }
            }
            for (f, p) in [("token", &l.token), ("expires_in", &l.expires_in)] {
                if p.as_deref().is_some_and(|p| crate::jsonpath::parse(p).is_none()) {
                    is.push(at(f), "outside the allowed JSON path subset");
                }
            }
            if l.token.is_some() == l.cookie.is_some() {
                is.push(at("token"), "give exactly one of token (bearer sessions) or cookie (cookie sessions)");
            }
            if let Some(b) = &l.browser {
                for (place, key, path) in b.entries() {
                    let ok_key =
                        !key.is_empty() && key.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c));
                    if !ok_key {
                        is.push(at(&format!("browser.{place}")), format!("key \"{key}\": letters, digits, _ - . only"));
                    }
                    if crate::jsonpath::parse(path).is_none() {
                        is.push(at(&format!("browser.{place}.{key}")), "outside the allowed JSON path subset");
                    }
                }
            }
        }
        for (n, p) in self.principal.iter().enumerate().filter(|(_, p)| p.browser_session) {
            let has = p.auth.login.as_deref().and_then(|id| self.login_recipe(id)).is_some_and(|l| l.browser.is_some());
            if !has {
                is.push(
                    format!("principal[{n}].browser_session"),
                    "needs a Session Keeper login (auth.login) whose recipe says where the page keeps the session (browser)",
                );
            }
        }
        for (n, p) in self.principal.iter().enumerate() {
            let Some(id) = &p.auth.login else { continue };
            let at = format!("principal[{n}].auth.login");
            match (self.login_recipe(id), p.auth.kind) {
                (None, _) => is.push(at, format!("no [[login]] \"{id}\"")),
                (Some(l), AuthKind::Bearer) if l.token.is_none() => {
                    is.push(at, "kind = \"bearer\" needs a recipe with token")
                }
                (Some(l), AuthKind::Cookie) if l.cookie.is_none() => {
                    is.push(at, "kind = \"cookie\" needs a recipe with cookie")
                }
                (Some(_), AuthKind::Bearer | AuthKind::Cookie) => {}
                (Some(_), _) => is.push(at, "a login session is a bearer token or a cookie"),
            }
        }
    }

    fn validate_passive(&self, is: &mut Issues) {
        let Some(p) = &self.passive else { return };
        if p.sources.is_empty() {
            is.push("passive.sources", "list at least one source, or leave out [passive]");
        }
        for (n, src) in p.sources.iter().enumerate() {
            let path = format!("passive.sources[{n}]");
            match Url::parse(src) {
                Err(e) => is.push(&path, format!("invalid URL: {e}")),
                Ok(u) => {
                    if u.query().is_some()
                        || u.fragment().is_some()
                        || !u.username().is_empty()
                        || u.password().is_some()
                    {
                        is.push(&path, "no query, fragment or userinfo");
                    }
                    let tls =
                        u.scheme() == "https" || (self.scope.environment == Environment::Lab && u.scheme() == "http");
                    if !tls {
                        is.push(&path, "must be https (http only in a lab scope)");
                    }
                    if self.is_in_scope(&u) || self.is_infrastructure(&u) {
                        is.push(&path, "is the target or vf's own listener, not a passive source");
                    }
                }
            }
        }
    }

    fn validate_infrastructure(&self, is: &mut Issues) {
        let Some(i) = &self.infrastructure else { return };
        let addr = |path: &str, v: &str, is: &mut Issues| {
            if v.parse::<std::net::SocketAddr>().is_err() {
                is.push(path, format!("expected host:port with an IP address, got \"{v}\""));
            }
        };
        addr("infrastructure.http_bind", &i.http_bind, is);
        match Url::parse(&i.public_base) {
            Err(e) => is.push("infrastructure.public_base", format!("invalid URL: {e}")),
            Ok(u) => {
                if u.query().is_some() || u.fragment().is_some() {
                    is.push("infrastructure.public_base", "no query or fragment");
                }
                if self.is_in_scope(&u) {
                    is.push("infrastructure.public_base", "must not be inside the target's scope");
                }
                // Browsers block pages from reaching private addresses, and an authorized target can't reach
                // the tester's loopback: receivers for real campaigns are public, over TLS (PLAN §0c).
                if self.scope.environment == Environment::Authorized {
                    let host = u.host_str().unwrap_or_default().trim_matches(['[', ']']).to_ascii_lowercase();
                    let private = host == "localhost"
                        || host.ends_with(".localhost")
                        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
                            std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
                            std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00,
                        });
                    if u.scheme() != "https" || private {
                        is.push(
                            "infrastructure.public_base",
                            "under an authorized scope it must be https on a public host",
                        );
                    }
                }
            }
        }
        if let Some(d) = &i.dns {
            addr("infrastructure.dns.bind", &d.bind, is);
            if !is_dns_name(&d.zone) {
                is.push("infrastructure.dns.zone", "must be a lowercase DNS name");
            }
        }
        if let Some(m) = &i.mail {
            addr("infrastructure.mail.bind", &m.bind, is);
            if !is_dns_name(&m.domain) {
                is.push("infrastructure.mail.domain", "must be a lowercase DNS name");
            }
        }
    }
}

fn json_strings<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>) {
    match v {
        serde_json::Value::String(s) => out.push(s),
        serde_json::Value::Array(a) => a.iter().for_each(|x| json_strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| json_strings(x, out)),
        _ => {}
    }
}

fn is_dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl Rule {
    fn check(&self) -> Result<(), String> {
        match (&self.host, &self.url) {
            (Some(_), Some(_)) | (None, None) => Err("exactly one of host or url is required".into()),
            (Some(h), None) => {
                let bare = h.strip_prefix("*.").unwrap_or(h);
                if bare.is_empty()
                    || bare.contains('*')
                    || !bare.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    return Err(format!("wildcard must be of the form \"*.domain\", got \"{h}\""));
                }
                Ok(())
            }
            (None, Some(u)) => {
                if self.ports.is_some() {
                    return Err("ports apply to host rules only; put the port in the url".into());
                }
                let parsed = Url::parse(u).map_err(|e| format!("invalid URL: {e}"))?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err("url must be http or https".into());
                }
                if parsed.host_str().is_none() {
                    return Err("url must have a host".into());
                }
                Ok(())
            }
        }
    }

    fn host_name(&self) -> Option<String> {
        match (&self.host, &self.url) {
            (Some(h), _) => Some(h.trim_start_matches("*.").to_ascii_lowercase()),
            (None, Some(u)) => Url::parse(u).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)),
            _ => None,
        }
    }

    fn is_lab_host(&self) -> bool {
        self.host_name().is_some_and(|h| is_lab_host(&h))
    }

    /// Does this rule match the URL? Assumes the rule passed `check()`.
    pub fn matches(&self, url: &Url) -> bool {
        let Some(host) = url.host_str().map(str::to_ascii_lowercase) else { return false };
        let port = url.port_or_known_default();
        if let Some(h) = &self.host {
            let h = h.to_ascii_lowercase();
            let host_ok = match h.strip_prefix("*.") {
                Some(domain) => host.ends_with(&format!(".{domain}")),
                None => host == h,
            };
            let port_ok = match &self.ports {
                Some(ports) => port.is_some_and(|p| ports.contains(&p)),
                None => url.port().is_none(),
            };
            return host_ok && port_ok;
        }
        let Some(rule) = self.url.as_deref().and_then(|u| Url::parse(u).ok()) else { return false };
        if rule.scheme() != url.scheme()
            || rule.host_str().map(str::to_ascii_lowercase).as_deref() != Some(host.as_str())
            || rule.port_or_known_default() != port
        {
            return false;
        }
        let (rp, up) = (rule.path(), url.path());
        if rp.ends_with('/') {
            up.starts_with(rp) || up == rp.trim_end_matches('/')
        } else {
            up == rp || up.starts_with(&format!("{rp}/"))
        }
    }
}

/// Lab hosts: localhost, loopback, RFC 1918 / unique-local, or `.localhost` / `.test` / `.lab.internal` names.
pub fn is_lab_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
            IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        };
    }
    host == "localhost" || [".localhost", ".test", ".lab.internal"].iter().any(|s| host.ends_with(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");

    fn example() -> ScopeFile {
        ScopeFile::load(EXAMPLE).unwrap_or_else(|e| panic!("example scope must validate:\n{e}"))
    }

    /// The example scope with B_member logging in through a recipe that says where a single-page app keeps
    /// the session, and allowed a browser session.
    fn browser_scope(allow: bool, recipe_browser: bool) -> String {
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
        s.push_str(
            "\n[[login]]\nid = \"password\"\ndoor = \"invoices-v1\"\nmethod = \"POST\"\npath = \"/login\"\njson = { username = \"{login.username}\", password = \"{login.password}\" }\ntoken = \"$.token\"\n",
        );
        if recipe_browser {
            s.push_str("\n[login.browser]\nlocal_storage = { token = \"$.token\" }\nsession_storage = { bid = \"$.basket.id\" }\n");
        }
        s
    }

    #[test]
    fn a_browser_session_needs_a_login_recipe_that_says_where_the_page_keeps_it() {
        assert!(ScopeFile::load(&browser_scope(true, true)).is_ok());
        assert!(ScopeFile::load(&browser_scope(false, true)).is_ok(), "the recipe alone grants nothing");
        let e = ScopeFile::load(&browser_scope(true, false)).unwrap_err().to_string();
        assert!(e.contains("browser_session"), "{e}");
        let bad = browser_scope(true, true).replace("bid = \"$.basket.id\"", "bid = \"$..id\"");
        assert!(ScopeFile::load(&bad).unwrap_err().to_string().contains("JSON path"));
        let bad = browser_scope(true, true).replace("bid = ", "\"b id\" = ");
        assert!(ScopeFile::load(&bad).unwrap_err().to_string().contains("letters, digits"));
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    const INFRA: &str = r#"
[infrastructure]
http_bind = "127.0.0.1:9911"
public_base = "http://127.0.0.1:9911/vf"

[[door]]
id = "oob"
resource = "listener"
kind = "infrastructure"
base = "http://127.0.0.1:9911/vf"
"#;

    #[test]
    fn infrastructure_is_separate_from_the_target_and_public_for_real_campaigns() {
        let s = ScopeFile::load(&format!("{EXAMPLE}{INFRA}")).unwrap();
        assert!(s.is_infrastructure(&url("http://127.0.0.1:9911/vf/h/x/y")));
        assert!(!s.is_infrastructure(&url("http://127.0.0.1:9911/other")), "outside the base path");
        assert!(!s.is_infrastructure(&url("http://127.0.0.1:9911/vfoo/c/x")), "a prefix isn't a path segment");
        assert!(!s.is_infrastructure(&url("http://127.0.0.1:8081/vf/h/x/y")), "the target is never infrastructure");
        assert!(!s.is_in_scope(&url("http://127.0.0.1:9911/vf/c/x")), "and the listener is never the target");

        let err = |text: String| match ScopeFile::load(&text) {
            Err(LoadError::Invalid(is)) => is.to_string(),
            other => panic!("expected invalid, got {other:?}"),
        };
        // A door on the listener has to say so; an infrastructure door has to be on the listener.
        let e = err(format!("{EXAMPLE}{}", INFRA.replace(r#"kind = "infrastructure""#, r#"kind = "rest""#)));
        assert!(e.contains("needs kind = \"infrastructure\""), "{e}");
        let e = err(format!(
            "{EXAMPLE}{}",
            INFRA.replace("\nbase = \"http://127.0.0.1:9911/vf\"", "\nbase = \"http://127.0.0.1:8081/api\"")
        ));
        assert!(e.contains("must be under [infrastructure].public_base"), "{e}");
        // Under an authorized scope the listener must be public and over TLS.
        let authorized = EXAMPLE.replace(r#"environment = "lab""#, r#"environment = "authorized""#);
        let e = err(format!("{authorized}{INFRA}"));
        assert!(e.contains("https on a public host"), "{e}");
        // The listener can't be inside the target's own scope.
        let e = err(format!("{EXAMPLE}{}", INFRA.replace("http://127.0.0.1:9911/vf", "http://127.0.0.1:8081/vf")));
        assert!(e.contains("must not be inside the target's scope"), "{e}");
    }

    #[test]
    fn spec_example_validates() {
        let s = example();
        assert_eq!(s.scope.environment, Environment::Lab);
        assert!(s.roles.outranks("owner", "member"));
        assert_eq!(s.principal("A_key_by_owner").unwrap().lineage.creator(), Some("A_owner"));
    }

    #[test]
    fn out_rules_win() {
        let s = example();
        assert!(s.is_in_scope(&url("http://127.0.0.1:8081/api/v1/invoices/1")));
        assert!(!s.is_in_scope(&url("http://127.0.0.1:8081/lab/reset")));
        assert!(!s.is_in_scope(&url("http://127.0.0.1:8082/api/v1/invoices/1")), "other port");
        assert!(!s.is_in_scope(&url("https://127.0.0.1:8081/api/v1/invoices/1")), "other scheme");
    }

    #[test]
    fn origin_checks_for_connect() {
        let s = example();
        assert!(s.origin_in_scope("http", "127.0.0.1", 8081), "only /lab/ is out, not the whole origin");
        assert!(!s.origin_in_scope("http", "127.0.0.1", 8082));
        assert!(!s.origin_in_scope("https", "127.0.0.1", 8081));
        assert!(!s.origin_in_scope("https", "example.com", 443));
    }

    #[test]
    fn wildcard_excludes_apex_and_lookalikes() {
        let r = Rule { host: Some("*.example.com".into()), url: None, ports: None, note: None };
        assert!(r.matches(&url("https://a.example.com/")));
        assert!(r.matches(&url("https://a.b.example.com/x")));
        assert!(!r.matches(&url("https://example.com/")));
        assert!(!r.matches(&url("https://badexample.com/")));
        assert!(!r.matches(&url("https://a.example.com:8443/")), "non-default port needs ports = [...]");
    }

    #[test]
    fn url_prefix_matches_on_segment_boundaries() {
        let r = Rule { host: None, url: Some("https://example.com/app".into()), ports: None, note: None };
        assert!(r.matches(&url("https://example.com/app")));
        assert!(r.matches(&url("https://example.com/app/x")));
        assert!(!r.matches(&url("https://example.com/apple")));
    }

    #[test]
    fn lab_scope_rejects_real_hosts() {
        let bad = EXAMPLE.replacen("url = \"http://127.0.0.1:8081/\"", "host = \"api.example.com\"", 1);
        let Err(LoadError::Invalid(is)) = ScopeFile::load(&bad) else { panic!("must fail") };
        assert!(is.has_path("scope.in[0]"), "{is}");
    }

    #[test]
    fn reports_all_problems_with_paths() {
        let bad = EXAMPLE
            .replace("created_by = \"principal:A_owner\"", "created_by = \"principal:A_ownr\"")
            .replace("allow_classes = [\"C0\", \"C1\", \"C2\"]", "allow_classes = [\"C0\", \"C5\"]")
            .replace("vault_ref = \"vf://twinlab-vuln/B_member\"", "vault_ref = \"vf://other/B_member\"");
        let Err(LoadError::Invalid(is)) = ScopeFile::load(&bad) else { panic!("must fail") };
        assert!(is.has_path("principal[4].lineage.created_by"), "{is}");
        assert!(is.has_path("policy.allow_classes"), "{is}");
        assert!(is.has_path("principal[3].auth.vault_ref"), "{is}");
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let bad = EXAMPLE.replacen("[limits]", "[limits]\nunlimited = true", 1);
        assert!(matches!(ScopeFile::load(&bad), Err(LoadError::Parse(_))));
    }

    #[test]
    fn lab_hosts() {
        for h in [
            "localhost",
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "172.20.0.2",
            "[::1]",
            "twin.localhost",
            "a.test",
            "x.lab.internal",
        ] {
            assert!(is_lab_host(h), "{h}");
        }
        for h in ["example.com", "8.8.8.8", "169.254.169.254", "localhost.example.com", "test.com"] {
            assert!(!is_lab_host(h), "{h}");
        }
    }
}
