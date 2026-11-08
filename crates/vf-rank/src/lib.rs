//! Ranking (PLAN §0b ②): every asset in the Asset Graph gets an expected value,
//!
//! `EV = P(verified finding | features) × impact ÷ cost`,
//!
//! and the work goes in decreasing order. Ranking decides the **order**, never whether an asset is tested:
//! the coverage ledger's minimum budget per scope item comes first (`vf-coverage`).
//!
//! - **P** is a logistic model over signals recon can see without testing anything. The prior weights come
//!   from where the OWASP API Security Top 10 (2023) says authorization bugs live (object ids in paths,
//!   older API versions next to newer ones, functions that change state or privilege, data-heavy and
//!   secret-bearing responses, realtime channels), written down here with the category each one stands
//!   for; they're priors, not lab tuning, and they move with evidence.
//! - **Live**: `observe()` folds a verified outcome (finding, refuted, proven secure) into the weights
//!   (online logistic regression), so the next ranking reflects what this campaign learned.
//! - **Exploration**: `rank_explore()` draws P from a Beta posterior per asset family (Thompson
//!   sampling), so less-tested kinds of surface still get tried.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vf_recon::{Asset, AssetGraph, Kind};

/// A signal, and the reason it's in the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    /// An object id or selector in the path (API1:2023 BOLA).
    ObjectInPath,
    /// A tenant, org or account in the path: the boundary is in the URL (API1).
    TenantInPath,
    /// `/v1/…` while `/v2/…` has the same resource and method (API9:2023 improper inventory: old versions
    /// keep old checks).
    OlderVersion,
    /// The host publishes an OpenAPI document, and this API endpoint isn't in it (API9).
    Undocumented,
    /// The method changes state (API5:2023 BFLA).
    Write,
    /// DELETE (API5).
    Destructive,
    /// An update of the caller's own user or account object (API3:2023 property-level authorization).
    SelfUpdate,
    /// The request takes privilege-shaped fields: role, level, scopes, permissions, admin (API3, API5).
    PrivilegeFields,
    /// The resource holds credentials: keys, tokens, secrets, webhooks, sessions (API3, API2).
    CredentialResource,
    /// The resource is about accounts and roles: users, members, roles, settings.
    AccountResource,
    /// A response vf's own principals got carries secret-shaped fields (API3 excessive data exposure).
    SecretFields,
    /// Export, dump, backup, bulk, download: many objects at once (API3).
    Bulk,
    /// robots.txt asks crawlers to stay out of it.
    RobotsHidden,
    /// A realtime channel (SSE, WebSocket): often authorized once at connect, or not at all.
    Stream,
    /// Admin, internal, manage or debug in the path or host (API5).
    Admin,
    /// Anonymous requests get 401/403: there is a boundary to test.
    AuthRequired,
    /// The same resource is reachable through several doors (versions, portals): one may be weaker.
    ManyDoors,
    /// The object's collection is filtered by a parent (`GET /events?project=…`): its access depends on
    /// the parent's, and the object endpoint has to check that itself (API1, nested resources).
    ParentScoped,
    /// It's an API endpoint at all.
    Api,
    /// An authentication flow (login, magic links, MFA): a different bug class, still worth testing.
    AuthFlow,
    /// A page, static file or document: content, not an authorization boundary.
    Content,
}

pub const FEATURES: &[Feature] = &[
    Feature::ObjectInPath,
    Feature::TenantInPath,
    Feature::OlderVersion,
    Feature::Undocumented,
    Feature::Write,
    Feature::Destructive,
    Feature::SelfUpdate,
    Feature::PrivilegeFields,
    Feature::CredentialResource,
    Feature::AccountResource,
    Feature::SecretFields,
    Feature::Bulk,
    Feature::RobotsHidden,
    Feature::Stream,
    Feature::Admin,
    Feature::AuthRequired,
    Feature::ManyDoors,
    Feature::ParentScoped,
    Feature::Api,
    Feature::AuthFlow,
    Feature::Content,
];

/// The model: a bias and one weight per feature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Weights {
    pub bias: f64,
    pub w: BTreeMap<Feature, f64>,
    /// Outcomes folded in so far.
    pub observations: u32,
}

impl Default for Weights {
    /// The documented priors, in log-odds (+1 roughly triples the odds), on one rule: a signal that names a
    /// **specific** bug pattern (an older version beside a newer one, a bulk export, a stream, secret-shaped
    /// fields, a self-update, a nested object) gets 1.4–1.8; a **generic** signal (an id in the path, a
    /// write, a credential resource, privilege fields) 0.3–1.2; content (pages, static files) is pushed far
    /// down. Outcomes move them from there (`Ranker::observe`).
    fn default() -> Self {
        use Feature as F;
        let w = [
            (F::ObjectInPath, 1.2),
            (F::TenantInPath, 0.6),
            (F::OlderVersion, 1.6),
            (F::Undocumented, 0.3),
            (F::Write, 0.6),
            (F::Destructive, 0.4),
            (F::SelfUpdate, 1.4),
            (F::PrivilegeFields, 1.2),
            (F::CredentialResource, 1.0),
            (F::AccountResource, 0.3),
            (F::SecretFields, 1.8),
            (F::Bulk, 1.6),
            (F::RobotsHidden, 0.5),
            (F::Stream, 1.6),
            (F::Admin, 0.4),
            (F::AuthRequired, 0.5),
            (F::ManyDoors, 0.4),
            (F::ParentScoped, 1.6),
            (F::Api, 1.0),
            (F::AuthFlow, 0.2),
            (F::Content, -2.5),
        ]
        .into_iter()
        .collect();
        Self { bias: -3.5, w, observations: 0 }
    }
}

const PRIVILEGE: &[&str] = &[
    "role",
    "role_id",
    "roles",
    "level",
    "scopes",
    "scope",
    "permissions",
    "admin",
    "is_admin",
    "privilege",
    "access",
    "group",
];
const CREDENTIAL: &[&str] = &[
    "keys",
    "key",
    "api-keys",
    "apikeys",
    "tokens",
    "token",
    "secrets",
    "secret",
    "webhooks",
    "credentials",
    "sessions",
];
const ACCOUNT: &[&str] =
    &["users", "user", "members", "roles", "account", "accounts", "settings", "me", "profile", "directory"];
const BULK: &[&str] = &["export", "exports", "dump", "backup", "backups", "bulk", "download", "downloads", "all"];
const ADMIN: &[&str] = &["admin", "internal", "manage", "management", "debug", "_debug", "ops"];
const SECRET_FIELD: &[&str] = &[
    "secret",
    "signing_secret",
    "token",
    "password",
    "api_key",
    "private_key",
    "client_secret",
    "access_token",
    "refresh_token",
    "hash",
];

fn segments(t: &str) -> Vec<String> {
    t.split(['/', '?', '.']).filter(|s| !s.is_empty()).map(|s| s.to_ascii_lowercase()).collect()
}

/// The resource an endpoint is about: its last literal segment before any trailing ids.
fn resource(t: &str) -> Option<String> {
    let segs: Vec<&str> = t.split('/').filter(|s| !s.is_empty()).collect();
    segs.iter().rev().find(|s| !s.starts_with('{') && !is_version(s)).map(|s| s.to_ascii_lowercase())
}

fn is_version(s: &str) -> bool {
    s.len() >= 2 && s.starts_with('v') && s[1..].bytes().all(|b| b.is_ascii_digit())
}

fn version(t: &str) -> Option<u32> {
    t.split('/').find(|s| is_version(s)).and_then(|s| s[1..].parse().ok())
}

/// The template with its version segment removed: the same endpoint in another version has the same one.
fn unversioned(t: &str) -> String {
    t.split('/').filter(|s| !is_version(s)).collect::<Vec<_>>().join("/")
}

/// The signals for one asset, in the context of the whole graph.
pub fn features(a: &Asset, g: &AssetGraph) -> BTreeMap<Feature, f64> {
    use Feature as F;
    let mut f = BTreeMap::new();
    let mut on = |x: F| {
        f.insert(x, 1.0);
    };
    let segs = segments(&a.template);
    let has = |list: &[&str]| segs.iter().any(|s| list.contains(&s.as_str()));
    let content = matches!(a.kind, Kind::Page | Kind::Static | Kind::Doc | Kind::Host);
    if content {
        on(F::Content);
    }
    if matches!(a.kind, Kind::Api | Kind::Stream) {
        on(F::Api);
    }
    let path_params: Vec<String> = a
        .template
        .split('/')
        .filter(|s| s.starts_with('{'))
        .map(|s| s.trim_matches(['{', '}']).to_ascii_lowercase())
        .collect();
    if !content && !path_params.is_empty() {
        on(F::ObjectInPath);
    }
    if path_params
        .iter()
        .any(|p| ["tenant", "org", "organization", "account", "workspace", "team"].contains(&p.as_str()))
    {
        on(F::TenantInPath);
    }
    if let Some(v) = version(&a.template) {
        let mine = unversioned(&a.template);
        let newer = g.assets.values().any(|b| {
            b.origin == a.origin
                && b.method == a.method
                && version(&b.template).is_some_and(|bv| bv > v)
                && unversioned(&b.template) == mine
        });
        if newer {
            on(F::OlderVersion);
        }
    }
    let host_has_doc = g.assets.values().any(|b| b.origin == a.origin && b.documented);
    if !content && host_has_doc && !a.documented && a.kind == Kind::Api {
        on(F::Undocumented);
    }
    if a.method != "GET" && a.method != "HEAD" {
        on(F::Write);
    }
    if a.method == "DELETE" {
        on(F::Destructive);
    }
    if matches!(a.method.as_str(), "PATCH" | "PUT")
        && segs.last().is_some_and(|s| ["me", "profile", "account", "self"].contains(&s.as_str()))
    {
        on(F::SelfUpdate);
    }
    // Privilege-shaped fields in the request, or (for an update) in what reading the same object returns:
    // `GET /me` says `"role": "member"`, so `PATCH /me` is where a role would be smuggled in.
    let privileged = |names: &std::collections::BTreeSet<String>| {
        names.iter().any(|p| PRIVILEGE.contains(&p.to_ascii_lowercase().as_str()))
    };
    let read_back = g.assets.values().any(|b| {
        b.origin == a.origin && b.method == "GET" && b.template == a.template && privileged(&b.response_fields)
    });
    if a.method != "GET" && (privileged(&a.params) || (matches!(a.method.as_str(), "PATCH" | "PUT") && read_back)) {
        on(F::PrivilegeFields);
    }
    if !content && has(CREDENTIAL) {
        on(F::CredentialResource);
    }
    if !content && has(ACCOUNT) {
        on(F::AccountResource);
    }
    if a.response_fields.iter().any(|r| SECRET_FIELD.contains(&r.to_ascii_lowercase().as_str())) {
        on(F::SecretFields);
    }
    if !content && has(BULK) {
        on(F::Bulk);
    }
    if a.robots_disallowed && !content {
        on(F::RobotsHidden);
    }
    if a.kind == Kind::Stream {
        on(F::Stream);
    }
    if has(ADMIN) || ADMIN.iter().any(|w| a.origin.contains(&format!("//{w}."))) {
        on(F::Admin);
    }
    if a.status.get("anonymous").is_some_and(|s| matches!(s, 401 | 403)) {
        on(F::AuthRequired);
    }
    if !content {
        let r = resource(&a.template);
        let doors = g
            .assets
            .values()
            .filter(|b| {
                b.origin == a.origin
                    && b.method == a.method
                    && b.kind == a.kind
                    && resource(&b.template) == r
                    && b.template != a.template
            })
            .count();
        if doors >= 1 && r.is_some() {
            on(F::ManyDoors);
        }
    }
    if let Some(collection) = a
        .template
        .strip_suffix(&format!("/{}", a.template.rsplit('/').next().unwrap_or("")))
        .filter(|_| a.template.ends_with('}'))
    {
        let parent = |p: &str| {
            let p = p.to_ascii_lowercase();
            p != "q"
                && g.assets.values().any(|b| {
                    b.origin == a.origin && resource(&b.template).is_some_and(|r| r == format!("{p}s") || r == p)
                })
        };
        if g.assets.values().any(|b| {
            b.origin == a.origin && b.method == "GET" && b.template == collection && b.params.iter().any(|p| parent(p))
        }) {
            on(F::ParentScoped);
        }
    }
    if segs.first().is_some_and(|s| s == "auth" || s == "login" || s == "oauth" || s == "sso") {
        on(F::AuthFlow);
    }
    f
}

/// Impact if a finding is verified there (a prior: verified evidence decides the real severity).
pub fn impact(a: &Asset, f: &BTreeMap<Feature, f64>) -> f64 {
    use Feature as F;
    let on = |x: F| f.contains_key(&x);
    if on(F::Content) {
        return 0.2;
    }
    let mut i: f64 = 1.0;
    if on(F::CredentialResource) || on(F::SecretFields) || on(F::PrivilegeFields) {
        i = i.max(3.0);
    }
    if on(F::Write) {
        i = i.max(2.5);
    }
    if on(F::Bulk) || on(F::Stream) {
        i = i.max(2.5);
    }
    if on(F::ObjectInPath) {
        i = i.max(2.0);
    }
    let _ = a;
    i
}

/// Expected requests to test it: an object endpoint needs a lattice row (principals × objects).
pub fn cost(f: &BTreeMap<Feature, f64>) -> f64 {
    use Feature as F;
    1.0 + if f.contains_key(&F::ObjectInPath) { 0.5 } else { 0.0 } + if f.contains_key(&F::Write) { 0.5 } else { 0.0 }
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

#[derive(Debug, Clone, Serialize)]
pub struct Ranked {
    pub key: String,
    pub ev: f64,
    pub p: f64,
    pub impact: f64,
    pub cost: f64,
    pub features: Vec<Feature>,
}

/// An outcome on an asset, for learning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A verified finding.
    Verified,
    /// The hypothesis was refuted, or the cell proven secure.
    Refuted,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ranker {
    pub weights: Weights,
    /// Per asset family (kind + method class): Beta(α, β) of verified vs refuted, for exploration.
    pub families: BTreeMap<String, (f64, f64)>,
    /// Per surface (`METHOD shape`): a log-odds offset from outcomes on that very endpoint. A proven
    /// boundary lowers it, a verified finding raises it, independently of the shared feature weights
    /// (the known-defense record: the same target isn't re-hunted for the same claim).
    #[serde(default)]
    pub surfaces: BTreeMap<String, f64>,
}

/// What a per-surface outcome is about: this endpoint of this app (two apps' `/api/v1/notes/{}` aren't the
/// same endpoint).
fn surface(a: &Asset) -> String {
    format!("{} {}{}", a.method, a.origin, a.shape())
}

/// One asset per (method, template): the same endpoint on several hosts of one app is one thing to test.
/// The copy kept is the one with the most sources (ties: the first origin).
pub fn distinct(g: &AssetGraph) -> Vec<&Asset> {
    let mut best: BTreeMap<(String, String), &Asset> = BTreeMap::new();
    for a in g.assets.values() {
        let k = (a.method.clone(), a.template.clone());
        match best.get(&k) {
            Some(b) if b.sources.len() >= a.sources.len() => {}
            _ => {
                best.insert(k, a);
            }
        }
    }
    best.into_values().collect()
}

fn family(a: &Asset) -> String {
    format!("{:?}/{}", a.kind, if a.method == "GET" { "read" } else { "write" })
}

impl Ranker {
    pub fn p(&self, f: &BTreeMap<Feature, f64>) -> f64 {
        sigmoid(self.z(f))
    }

    fn z(&self, f: &BTreeMap<Feature, f64>) -> f64 {
        self.weights.bias + f.iter().map(|(k, v)| self.weights.w.get(k).copied().unwrap_or(0.0) * v).sum::<f64>()
    }

    /// P for one asset: the shared model plus what's known about this very endpoint.
    pub fn p_asset(&self, a: &Asset, f: &BTreeMap<Feature, f64>) -> f64 {
        sigmoid(self.z(f) + self.surfaces.get(&surface(a)).copied().unwrap_or(0.0))
    }

    /// Every asset, best expected value first (ties by key, so it's deterministic). An endpoint served on
    /// several of the app's hosts is ranked once (see [`distinct`]).
    pub fn rank(&self, g: &AssetGraph) -> Vec<Ranked> {
        let mut out: Vec<Ranked> = distinct(g)
            .into_iter()
            .map(|a| {
                let f = features(a, g);
                let (p, i, c) = (self.p_asset(a, &f), impact(a, &f), cost(&f));
                Ranked { key: a.key(), ev: p * i / c, p, impact: i, cost: c, features: f.keys().copied().collect() }
            })
            .collect();
        out.sort_by(|a, b| b.ev.total_cmp(&a.ev).then(a.key.cmp(&b.key)));
        out
    }

    /// Thompson sampling: P drawn from a Beta per asset family, centered on the model's P, with what this
    /// campaign observed for the family added. `seed` makes a draw reproducible.
    pub fn rank_explore(&self, g: &AssetGraph, seed: u64) -> Vec<Ranked> {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut out: Vec<Ranked> = distinct(g)
            .into_iter()
            .map(|a| {
                let f = features(a, g);
                let p0 = self.p_asset(a, &f);
                let (va, vb) = self.families.get(&family(a)).copied().unwrap_or((0.0, 0.0));
                // A weak prior (strength 4) around the model's estimate, plus observed outcomes.
                let p = rng.beta(1.0 + 4.0 * p0 + va, 1.0 + 4.0 * (1.0 - p0) + vb);
                let (i, c) = (impact(a, &f), cost(&f));
                Ranked { key: a.key(), ev: p * i / c, p, impact: i, cost: c, features: f.keys().copied().collect() }
            })
            .collect();
        out.sort_by(|a, b| b.ev.total_cmp(&a.ev).then(a.key.cmp(&b.key)));
        out
    }

    /// Fold an outcome on asset `key` into the model: one step of logistic regression on its features, and
    /// its family's Beta counts.
    pub fn observe(&mut self, g: &AssetGraph, key: &str, outcome: Outcome) {
        let Some(a) = g.assets.get(key) else { return };
        let f = features(a, g);
        let y = if outcome == Outcome::Verified { 1.0 } else { 0.0 };
        let err = y - self.p_asset(a, &f);
        let off = self.surfaces.entry(surface(a)).or_insert(0.0);
        *off = (*off + if y > 0.5 { 1.5 } else { -1.5 }).clamp(-4.0, 4.0);
        let rate = 0.3;
        self.weights.bias += rate * err;
        for (k, v) in &f {
            *self.weights.w.entry(*k).or_insert(0.0) += rate * err * v;
        }
        self.weights.observations += 1;
        let e = self.families.entry(family(a)).or_insert((0.0, 0.0));
        if y > 0.5 {
            e.0 += 1.0;
        } else {
            e.1 += 1.0;
        }
    }
}

/// A small deterministic generator (xorshift64*), enough for Thompson draws.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> f64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        ((self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64) / ((1u64 << 53) as f64)
    }
    fn normal(&mut self) -> f64 {
        let (u1, u2) = (self.next().max(1e-12), self.next());
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
    /// Marsaglia–Tsang gamma, shape ≥ 1 (Beta parameters here always are).
    fn gamma(&mut self, k: f64) -> f64 {
        let d = k - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let x = self.normal();
            let v = (1.0 + c * x).powi(3);
            if v <= 0.0 {
                continue;
            }
            let u = self.next();
            if u.ln() < 0.5 * x * x + d - d * v + d * v.ln() {
                return d * v;
            }
        }
    }
    fn beta(&mut self, a: f64, b: f64) -> f64 {
        let (x, y) = (self.gamma(a), self.gamma(b));
        x / (x + y)
    }
}
