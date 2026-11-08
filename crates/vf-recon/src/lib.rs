//! The Recon Engine (PLAN §0b ①): map everything in scope, gently, through the kernel.
//!
//! - **Seeds** from the signed scope (every `in` rule; a wildcard is a first-class target whose hosts are
//!   found, each one its own entry).
//! - **Validate**: liveness and component fingerprints for every in-scope host.
//! - **Surface**: a crawler that reads HTML (links, scripts, forms), JS bundles (API calls with their
//!   methods and body fields, routes, hosts), robots.txt, sitemaps, OpenAPI documents, CSP headers and
//!   redirects; every request is armed by the kernel as `anonymous`, read-only, budgeted and ledgered. Then a
//!   **per-principal pass**: each test principal reads the API's list endpoints (its own data) so the graph
//!   knows what fields come back.
//! - **Import** what else saw the app: the Traffic Bus, discovery's lattice, Tool Fabric leads.
//! - **Change watch**: the graph is checkpointed (resumable after a crash) and snapshotted; snapshots diff.
//!
//! Content is untrusted: it only ever yields candidate URLs, which the scope decides on.

pub mod extract;
pub mod graph;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{AuthKind, CapabilityClass, ScopeFile};
use vf_http::Client;
use vf_ledger::{Kind as LedgerKind, Ledger};
use vf_policy::{Approver, Kernel, RequestIntent};

pub use extract::How;
pub use graph::{Asset, AssetGraph, Diff, Host, Kind, Source};

#[derive(Debug, thiserror::Error)]
pub enum ReconError {
    #[error("store: {0}")]
    Store(#[from] rusqlite::Error),
    #[error("ledger: {0}")]
    Ledger(String),
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Requests this run may make (the scope's budget applies too).
    pub max_requests: u32,
    /// Link depth from each host's front page.
    pub max_depth: u32,
    /// Don't fetch what robots.txt disallows (it's still recorded as an asset).
    pub respect_robots: bool,
    /// Read the API's parameter-free GET endpoints as each test principal.
    pub as_principals: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { max_requests: 2000, max_depth: 6, respect_robots: true, as_principals: true }
    }
}

/// Well-known locations asked of every host.
pub const PROBES: &[&str] =
    &["/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json", "/.well-known/security.txt"];

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub hosts: usize,
    pub assets: usize,
    pub requests: u32,
    pub snapshot: String,
    pub out_of_scope_hosts: usize,
    pub diff: Option<Diff>,
}

/// The checkpoint: frontier, graph and snapshots in SQLite, so a crash resumes where it stopped.
pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, ReconError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS frontier (url TEXT PRIMARY KEY, depth INTEGER NOT NULL, how TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS state (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS snapshot (n INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT NOT NULL, at TEXT NOT NULL, graph TEXT NOT NULL);",
        )?;
        Ok(Self { conn })
    }

    fn get(&self, k: &str) -> Result<Option<String>, ReconError> {
        Ok(self.conn.query_row("SELECT v FROM state WHERE k = ?1", [k], |r| r.get(0)).ok())
    }

    fn set(&self, k: &str, v: &str) -> Result<(), ReconError> {
        self.conn.execute(
            "INSERT INTO state (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![k, v],
        )?;
        Ok(())
    }

    pub fn graph(&self) -> Result<AssetGraph, ReconError> {
        Ok(self.get("graph")?.and_then(|g| serde_json::from_str(&g).ok()).unwrap_or_default())
    }

    fn save(&self, g: &AssetGraph, requests: u32, disallow: &BTreeMap<String, Vec<String>>) -> Result<(), ReconError> {
        self.set("graph", &serde_json::to_string(g).unwrap_or_default())?;
        self.set("disallow", &serde_json::to_string(disallow).unwrap_or_default())?;
        self.set("requests", &requests.to_string())
    }

    fn push(&self, url: &str, depth: u32, how: How) -> Result<bool, ReconError> {
        let how = serde_json::to_string(&how).unwrap_or_default();
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO frontier (url, depth, how) VALUES (?1, ?2, ?3)",
            params![url, depth, how],
        )? == 1)
    }

    fn next(&self) -> Result<Option<(String, u32, How)>, ReconError> {
        let row = self
            .conn
            .query_row("SELECT url, depth, how FROM frontier WHERE done = 0 ORDER BY depth, rowid LIMIT 1", [], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?, r.get::<_, String>(2)?))
            })
            .ok();
        Ok(row.map(|(u, d, h)| (u, d, serde_json::from_str(&h).unwrap_or(How::Link))))
    }

    fn done(&self, url: &str) -> Result<(), ReconError> {
        self.conn.execute("UPDATE frontier SET done = 1 WHERE url = ?1", [url])?;
        Ok(())
    }

    /// Start the next pass over the same frontier (change watch): everything is fetched again.
    pub fn rearm(&self) -> Result<(), ReconError> {
        self.conn.execute("UPDATE frontier SET done = 0", [])?;
        self.set("principal_pass", "0")?;
        Ok(())
    }

    pub fn snapshot(&self, g: &AssetGraph) -> Result<(String, Option<AssetGraph>), ReconError> {
        let prev: Option<String> =
            self.conn.query_row("SELECT graph FROM snapshot ORDER BY n DESC LIMIT 1", [], |r| r.get(0)).ok();
        let hash = g.snapshot();
        self.conn.execute(
            "INSERT INTO snapshot (hash, at, graph) VALUES (?1, ?2, ?3)",
            params![hash, chrono::Utc::now().to_rfc3339(), serde_json::to_string(g).unwrap_or_default()],
        )?;
        Ok((hash, prev.and_then(|p| serde_json::from_str(&p).ok())))
    }

    pub fn snapshots(&self) -> Result<Vec<(i64, String, String)>, ReconError> {
        let mut st = self.conn.prepare("SELECT n, hash, at FROM snapshot ORDER BY n")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
        Ok(rows)
    }
}

pub struct Recon<'a, A: Approver + ?Sized> {
    pub kernel: &'a mut Kernel,
    pub client: &'a mut Client,
    pub ledger: &'a mut Ledger,
    pub approver: &'a mut A,
    pub store: Store,
    pub graph: AssetGraph,
    pub opts: Options,
    scope: ScopeFile,
    requests: u32,
    /// robots.txt `Disallow` prefixes, per origin.
    disallow: BTreeMap<String, Vec<String>>,
    /// Every response since the caller last drained it: for the Supervisor's health and loop checks.
    pub observed: Vec<Observed>,
}

/// One request recon made, as the Supervisor sees it.
#[derive(Debug, Clone, Serialize)]
pub struct Observed {
    pub url: String,
    pub principal: String,
    pub status: u16,
    pub millis: u64,
}

fn json_keys(v: &Value, depth: u32, out: &mut BTreeSet<String>) {
    if depth > 3 {
        return;
    }
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                out.insert(k.clone());
                json_keys(x, depth + 1, out);
            }
        }
        Value::Array(a) => a.iter().take(20).for_each(|x| json_keys(x, depth + 1, out)),
        _ => {}
    }
}

impl<'a, A: Approver + ?Sized> Recon<'a, A> {
    pub fn new(
        kernel: &'a mut Kernel,
        client: &'a mut Client,
        ledger: &'a mut Ledger,
        approver: &'a mut A,
        store: Store,
        opts: Options,
    ) -> Result<Self, ReconError> {
        let scope = kernel.scope().clone();
        let graph = store.graph()?;
        let requests = store.get("requests")?.and_then(|r| r.parse().ok()).unwrap_or(0);
        let disallow = store.get("disallow")?.and_then(|d| serde_json::from_str(&d).ok()).unwrap_or_default();
        Ok(Self {
            kernel,
            client,
            ledger,
            approver,
            store,
            graph,
            opts,
            scope,
            requests,
            disallow,
            observed: Vec::new(),
        })
    }

    /// Requests this recon store has made so far (all runs).
    pub fn store_requests(&self) -> u32 {
        self.requests
    }

    fn note(&mut self, v: Value) -> Result<(), ReconError> {
        self.ledger.append(LedgerKind::Note, v).map(|_| ()).map_err(|e| ReconError::Ledger(e.to_string()))
    }

    /// Seed from the scope: each `url` rule, and each non-wildcard `host` rule on each of its ports.
    pub fn seed(&mut self) -> Result<(), ReconError> {
        let rules = self.scope.scope.in_rules.clone();
        for r in &rules {
            let urls: Vec<String> = match (&r.url, &r.host) {
                (Some(u), _) => vec![u.clone()],
                (None, Some(h)) if !h.starts_with("*.") => {
                    let ports = r.ports.clone().unwrap_or_else(|| vec![443]);
                    ports
                        .iter()
                        .map(|p| if *p == 443 { format!("https://{h}/") } else { format!("http://{h}:{p}/") })
                        .collect()
                }
                _ => vec![],
            };
            for u in urls {
                if let Ok(u) = Url::parse(&u) {
                    self.new_host(&u, Source::Scope)?;
                    self.store.push(u.as_str(), 0, How::Link)?;
                }
            }
        }
        Ok(())
    }

    fn new_host(&mut self, u: &Url, source: Source) -> Result<(), ReconError> {
        let origin = graph::origin_of(u);
        let fresh = !self.graph.hosts.contains_key(&origin);
        self.graph.host(&origin, source);
        if fresh {
            self.disallow.entry(origin.clone()).or_default();
            self.store.push(&format!("{origin}/"), 0, How::Link)?;
            for p in PROBES {
                self.store.push(&format!("{origin}{p}"), 1, How::Probe)?;
            }
        }
        Ok(())
    }

    /// One kernel-armed, ledgered GET (the budget applies).
    pub async fn fetch(&mut self, url: &Url, principal: &str) -> Option<vf_http::Exchange> {
        if self.requests >= self.opts.max_requests {
            return None;
        }
        let intent = RequestIntent::new(Method::Get, url.clone(), principal, CapabilityClass::C2);
        let armed = match self.kernel.authorize(intent, chrono::Utc::now(), None) {
            Ok(a) => a,
            Err(e) => {
                let _ = self.note(
                    json!({"source": "recon", "event": "not_sent", "url": url.as_str(), "reason": e.to_string()}),
                );
                return None;
            }
        };
        self.requests += 1;
        let _ = self.ledger.append(LedgerKind::Request, json!({"source": "recon", "method": "GET", "url": url.as_str(), "principal": principal, "kernel_seq": armed.seq()}));
        let started = std::time::Instant::now();
        let sent = self.client.send(&armed).await;
        let millis = started.elapsed().as_millis() as u64;
        self.observed.push(Observed {
            url: url.to_string(),
            principal: principal.into(),
            status: sent.as_ref().map(|x| x.status).unwrap_or(0),
            millis,
        });
        match sent {
            Ok(x) => {
                let _ = self.ledger.append(LedgerKind::Response, json!({"source": "recon", "status": x.status, "length": x.bytes.len(), "sha256": hex::encode(Sha256::digest(&x.bytes))}));
                Some(x)
            }
            Err(e) => {
                let _ = self
                    .note(json!({"source": "recon", "event": "error", "url": url.as_str(), "error": e.to_string()}));
                None
            }
        }
    }

    fn disallowed(&self, u: &Url) -> bool {
        self.disallow.get(&graph::origin_of(u)).is_some_and(|ps| ps.iter().any(|p| u.path().starts_with(p.as_str())))
    }

    /// Handle references found in `base`'s content.
    fn refs(&mut self, base: &Url, from_key: &str, found: Vec<extract::Found>, depth: u32) -> Result<(), ReconError> {
        for f in found {
            let Ok(u) = base.join(&f.target) else { continue };
            if !matches!(u.scheme(), "http" | "https") {
                continue;
            }
            let origin = graph::origin_of(&u);
            if !self.scope.is_in_scope(&u) {
                // A host outside the scope is a candidate to add, never fetched; vf's own listener isn't one.
                if !self.scope.is_infrastructure(&u) && !self.graph.hosts.contains_key(&origin) {
                    self.graph.out_of_scope.entry(origin).or_default().insert(Source::Crawl(f.how));
                }
                continue;
            }
            if !self.graph.hosts.contains_key(&origin) {
                self.new_host(&u, Source::Crawl(f.how))?;
            }
            // A robots.txt Disallow line is a prefix to stay out of, not an endpoint.
            if f.how == How::Robots && f.fields.contains("disallow") {
                self.disallow.entry(origin.clone()).or_default().push(u.path().to_string());
                continue;
            }
            let concrete = !u.path().contains("%7B") && !u.as_str().contains('{');
            let path = u.path().replace("%7B", "{").replace("%7D", "}");
            let template = if path.contains('{') { path } else { graph::template_of(u.path()) };
            let fetch = f.method == "GET" && concrete && depth < self.opts.max_depth;
            // A page that will be fetched becomes an asset when it is (so a mirror of another host's page
            // is recognized); everything else (API calls, templates, robots entries) is recorded now.
            let page_like =
                matches!(graph::kind_for(&f.method, &template), Kind::Page | Kind::Static | Kind::Doc | Kind::Host);
            let key = if fetch && page_like && f.how != How::Robots {
                graph::key(&origin, &f.method, &template)
            } else {
                let key = self.graph.add(&u, &f.method, Source::Crawl(f.how));
                if let Some(a) = self.graph.assets.get_mut(&key) {
                    a.params.extend(f.fields.iter().filter(|x| *x != "disallow").cloned());
                    if f.how == How::Stream {
                        a.kind = Kind::Stream;
                    }
                }
                key
            };
            self.graph.edges.entry(from_key.to_string()).or_default().insert(key);
            if fetch {
                let mut clean = u.clone();
                clean.set_fragment(None);
                self.store.push(clean.as_str(), depth + 1, f.how)?;
            }
        }
        Ok(())
    }

    /// Fetch and read one frontier URL.
    async fn visit(&mut self, url: &str, depth: u32, how: How) -> Result<(), ReconError> {
        let Ok(u) = Url::parse(url) else { return Ok(()) };
        if !self.scope.is_in_scope(&u) {
            return Ok(());
        }
        // robots.txt asks crawlers to stay out: recorded, not fetched.
        if self.opts.respect_robots && how != How::Probe && self.disallowed(&u) {
            let k = self.graph.add(&u, "GET", Source::Crawl(how));
            if let Some(a) = self.graph.assets.get_mut(&k) {
                a.robots_disallowed = true;
            }
            return Ok(());
        }
        // An alias host isn't crawled past its front page.
        if u.path() != "/" && self.graph.hosts.get(&graph::origin_of(&u)).is_some_and(|h| h.alias_of.is_some()) {
            return Ok(());
        }
        let Some(x) = self.fetch(&u, "anonymous").await else { return Ok(()) };
        let header = |n: &str| x.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone());
        let ct = header("content-type");
        let origin = graph::origin_of(&u);
        if let Some(h) = self.graph.hosts.get_mut(&origin) {
            if u.path() == "/" {
                h.alive = true;
            }
            for s in vf_kb::exposure::fingerprint(&format!("GET {}", u.path()), &x.headers, &x.body) {
                let name = match &s.component {
                    vf_kb::exposure::Component::Package { name, .. } => name.clone(),
                    vf_kb::exposure::Component::Product { product, .. } => product.clone(),
                };
                h.components.insert(format!("{name} {}", s.version));
            }
        }
        // Probes and plain links that answer 404 aren't assets.
        if matches!(x.status, 404 | 410)
            && matches!(how, How::Probe | How::Link | How::Sitemap | How::Robots | How::Csp | How::Redirect)
        {
            let k = graph::key(&origin, "GET", &graph::template_of(u.path()));
            if self
                .graph
                .assets
                .get(&k)
                .is_some_and(|a| a.sources.iter().all(|s| matches!(s, Source::Crawl(_) | Source::Scope)))
            {
                self.graph.assets.remove(&k);
            }
            return Ok(());
        }
        // The same body at the same path on another host is a mirror (one app on several names): its front
        // page makes the host an alias; any other page isn't new surface. Either way, not read again.
        let sha = hex::encode(Sha256::digest(&x.bytes));
        let template = graph::template_of(u.path());
        let own_key = graph::key(&origin, "GET", &template);
        if (200..300).contains(&x.status) && !self.graph.assets.contains_key(&own_key) {
            let twin = self
                .graph
                .assets
                .values()
                .find(|a| a.origin != origin && a.template == template && a.body_sha.as_deref() == Some(sha.as_str()))
                .map(|a| a.origin.clone());
            if let Some(other) = twin {
                if u.path() == "/" {
                    if let Some(h) = self.graph.hosts.get_mut(&origin) {
                        h.alias_of = Some(other);
                    }
                    let k = self.graph.add(&u, "GET", Source::Crawl(how));
                    self.graph.observe(&k, "anonymous", x.status, ct.as_deref());
                }
                return Ok(());
            }
        }
        let key = self.graph.add(&u, "GET", Source::Crawl(how));
        self.graph.observe(&key, "anonymous", x.status, ct.as_deref());
        if let Some(a) = self.graph.assets.get_mut(&key) {
            a.body_sha = Some(sha);
        }
        if (300..400).contains(&x.status) {
            if let Some(loc) = header("location") {
                self.refs(
                    &u,
                    &key,
                    vec![extract::Found {
                        target: loc,
                        method: "GET".into(),
                        how: How::Redirect,
                        fields: Default::default(),
                    }],
                    depth,
                )?;
            }
            return Ok(());
        }
        if let Some(c) = header("content-security-policy") {
            self.refs(&u, &key, extract::csp(&c), depth)?;
        }
        let ct = ct.unwrap_or_default().to_ascii_lowercase();
        let path = u.path().to_ascii_lowercase();
        let found = if path == "/robots.txt" {
            extract::robots(&x.body)
        } else if path.ends_with(".xml") && x.body.contains("<urlset") {
            extract::sitemap(&x.body)
        } else if ct.contains("html") {
            extract::html(&x.body)
        } else if ct.contains("javascript") || path.ends_with(".js") {
            extract::js(&x.body)
        } else if ct.contains("json") {
            match serde_json::from_str::<Value>(&x.body) {
                Ok(v) if v.get("openapi").is_some() || v.get("swagger").is_some() => extract::openapi(&v),
                _ => vec![],
            }
        } else {
            vec![]
        };
        self.refs(&u, &key, found, depth)
    }

    /// Run until the frontier is empty or the budget is spent; then the per-principal pass and a snapshot.
    pub async fn run(&mut self) -> Result<Summary, ReconError> {
        if self.graph.hosts.is_empty() {
            self.seed()?;
        }
        self.note(json!({"source": "recon", "event": "recon_start", "requests_so_far": self.requests}))?;
        let mut since_save = 0;
        while let Some((url, depth, how)) = self.store.next()? {
            if self.requests >= self.opts.max_requests {
                break;
            }
            self.visit(&url, depth, how).await?;
            self.store.done(&url)?;
            since_save += 1;
            if since_save >= 10 {
                self.store.save(&self.graph, self.requests, &self.disallow)?;
                since_save = 0;
            }
        }
        // The principal pass runs once the frontier is done (not when the budget stopped the crawl).
        let frontier_done = self.store.next()?.is_none();
        if frontier_done && self.opts.as_principals && self.store.get("principal_pass")?.as_deref() != Some("1") {
            self.principal_pass().await?;
            self.store.set("principal_pass", "1")?;
        }
        // robots.txt marks.
        for a in self.graph.assets.values_mut() {
            let disallowed =
                self.disallow.get(&a.origin).is_some_and(|ps| ps.iter().any(|p| a.template.starts_with(p.as_str())));
            a.robots_disallowed |= disallowed;
        }
        self.store.save(&self.graph, self.requests, &self.disallow)?;
        let (snapshot, prev) = self.store.snapshot(&self.graph)?;
        let diff = prev.map(|p| self.graph.diff(&p));
        self.note(json!({"source": "recon", "event": "recon_snapshot", "snapshot": snapshot, "hosts": self.graph.hosts.len(), "assets": self.graph.assets.len()}))?;
        Ok(Summary {
            hosts: self.graph.hosts.len(),
            assets: self.graph.assets.len(),
            requests: self.requests,
            snapshot,
            out_of_scope_hosts: self.graph.out_of_scope.len(),
            diff,
        })
    }

    /// Each test principal reads the API's parameter-free GET endpoints (its own data): which fields come
    /// back, what's a stream.
    async fn principal_pass(&mut self) -> Result<(), ReconError> {
        let principals: Vec<String> =
            self.scope.principal.iter().filter(|p| p.auth.kind != AuthKind::None).map(|p| p.name.clone()).collect();
        let targets: Vec<(String, String)> = self
            .graph
            .assets
            .values()
            .filter(|a| a.method == "GET" && matches!(a.kind, Kind::Api | Kind::Stream) && !a.template.contains('{'))
            .map(|a| (a.key(), format!("{}{}", a.origin, a.template)))
            .collect();
        for p in principals {
            if vf_session::ensure(self.kernel, self.client, self.ledger, self.approver, &p).await.is_err() {
                self.note(json!({"source": "recon", "event": "principal_skipped", "principal": p}))?;
                continue;
            }
            for (key, url) in &targets {
                let Ok(u) = Url::parse(url) else { continue };
                if self.opts.respect_robots && self.disallowed(&u) {
                    continue;
                }
                let Some(x) = self.fetch(&u, &p).await else { continue };
                let ct = x.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone());
                self.graph.observe(key, &p, x.status, ct.as_deref());
                let mut fields = BTreeSet::new();
                if let Ok(v) = serde_json::from_str::<Value>(&x.body) {
                    json_keys(&v, 0, &mut fields);
                } else {
                    for line in x.body.lines().filter_map(|l| l.strip_prefix("data:")) {
                        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                            json_keys(&v, 0, &mut fields);
                        }
                    }
                }
                if let Some(a) = self.graph.assets.get_mut(key) {
                    a.response_fields.extend(fields);
                }
            }
        }
        Ok(())
    }
}

/// What other parts of vf saw, merged in: concrete requests (Traffic Bus history, discovery's lattice).
pub fn import_requests<'x>(
    g: &mut AssetGraph,
    scope: &ScopeFile,
    requests: impl IntoIterator<Item = (&'x str, &'x str)>,
    source: Source,
) -> usize {
    let mut n = 0;
    for (method, url) in requests {
        let Ok(u) = Url::parse(url) else { continue };
        if !scope.is_in_scope(&u) {
            continue;
        }
        g.host(&graph::origin_of(&u), source.clone());
        g.add(&u, method, source.clone());
        n += 1;
    }
    n
}

/// Every exchange in a Traffic Bus history.
pub fn import_bus(g: &mut AssetGraph, scope: &ScopeFile, h: &vf_bus::history::History) -> Result<usize, ReconError> {
    let xs = h.query(&vf_bus::history::Filter::default()).map_err(|e| ReconError::Other(e.to_string()))?;
    let pairs: Vec<(String, String)> = xs.iter().map(|x| (x.method.clone(), x.url.clone())).collect();
    Ok(import_requests(g, scope, pairs.iter().map(|(m, u)| (m.as_str(), u.as_str())), Source::Bus))
}

/// Tool Fabric leads: endpoints, paths, routes and archived URLs become assets; hosts become hosts (or
/// out-of-scope candidates); parameters attach to their endpoint.
pub fn import_leads(g: &mut AssetGraph, scope: &ScopeFile, leads: &[vf_fabric::Lead]) -> usize {
    use vf_fabric::LeadKind as L;
    let mut n = 0;
    for l in leads {
        let src = Source::Tool(l.tool.clone());
        match l.kind {
            L::Endpoint | L::Path | L::Route | L::ArchivedUrl => {
                n += import_requests(g, scope, [("GET", l.target.as_str())], src);
            }
            L::Host => {
                for scheme in ["https", "http"] {
                    let Ok(u) = Url::parse(&format!("{scheme}://{}/", l.target)) else { continue };
                    if scope.is_in_scope(&u) {
                        g.host(&graph::origin_of(&u), src.clone());
                        n += 1;
                        break;
                    } else if scheme == "http" {
                        g.out_of_scope.entry(graph::origin_of(&u)).or_default().insert(src.clone());
                    }
                }
            }
            L::Parameter => {
                if let Some((url, name)) = l.target.split_once("#param=") {
                    if let Ok(u) = Url::parse(url) {
                        if scope.is_in_scope(&u) {
                            let k = g.add(&u, "GET", src);
                            if let Some(a) = g.assets.get_mut(&k) {
                                a.params.insert(name.to_string());
                            }
                            n += 1;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    n
}
