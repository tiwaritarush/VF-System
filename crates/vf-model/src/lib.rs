//! `vf-model`: the Access Lattice and the Canary Flow Graph (PLAN §1), learned from benign usage.
//!
//! ```text
//! usage (vf.usage/1)  ─► seed: replay it, planting a canary in every marked field   ─► objects
//!                     ─► lattice: every principal × every door to every object
//!                           read cells:   GET the object (detail doors) or the list (collection doors)
//!                           delete cells: on a sacrificial copy, then the owner reads it back
//!                     ─► flow graph: where each canary resurfaced, and who saw it
//!                     ─► contradictions: the app allows through one door what another denies
//!                     ─► generated vf.test/1 tests ─► the executor and the gates, like any other test
//! ```
//!
//! Every request goes through the kernel and into the ledger. The lattice only produces **leads**:
//! a contradiction becomes a finding only through a generated test that passes the gates, with the stricter
//! door as its app-derived intent signal.

pub mod analyze;
pub mod generate;
pub mod usage;

use std::collections::{BTreeMap, BTreeSet};

use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_http::{Client, Exchange};
use vf_ledger::{Kind, Ledger};
use vf_policy::{Approval, Approver, Denied, Kernel, RequestIntent};

use crate::usage::{Action, PLANT, UsageFile};

#[derive(Debug, thiserror::Error)]
pub enum DiscoverError {
    #[error("{0}")]
    Stop(String),
    /// The app answered a create without the object's id (it refused to make it).
    #[error("{0}")]
    NoId(String),
    #[error("ledger: {0}")]
    Ledger(#[from] vf_ledger::LedgerError),
}

fn stop<T>(m: impl Into<String>) -> Result<T, DiscoverError> {
    Err(DiscoverError::Stop(m.into()))
}

/// A way to reach something: a door, a method and a usage path (with `{object}` placeholders).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Door {
    pub door: String,
    pub method: Method,
    pub path: String,
}

impl Door {
    fn from(a: &Action) -> Self {
        Self { door: a.door.clone(), method: a.method, path: a.path.clone() }
    }
    /// The same door for any object of the resource: `{inv_a}` and `{inv_b}` both become `{}`.
    pub fn generic(&self, object: &str) -> Door {
        Door { path: self.path.replace(&format!("{{{object}}}"), "{}"), ..self.clone() }
    }

    pub fn is_collection(&self) -> bool {
        !self.path.contains('{')
    }
    /// `GET /api/v1/invoices/{inv_a}`: the door's base path joined to the usage path.
    pub fn describe(&self, scope: &ScopeFile) -> String {
        let base = scope
            .door(&self.door)
            .and_then(|d| Url::parse(&d.base).ok())
            .map(|u| u.path().trim_end_matches('/').to_string())
            .unwrap_or_default();
        format!("{} {base}{}", format!("{:?}", self.method).to_uppercase(), self.path)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Object {
    pub name: String,
    pub resource: String,
    pub owner: String,
    pub id: String,
    /// Field (JSON path without `$.`) → canary planted there.
    pub canaries: BTreeMap<String, String>,
    /// The usage action that created it (`None` for an existing object).
    pub creator: Option<usize>,
    /// Usage actions that planted more canaries on it (updates).
    pub updates: Vec<usize>,
}

/// Where a canary was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub enum Channel {
    /// An HTTP response vf requested itself.
    #[default]
    Http,
    /// A response the browser's page requested (through vf's proxy) while rendering.
    PageRequest,
    /// A Server-Sent Events stream the page opened.
    Sse,
    /// The page's rendered DOM.
    Dom,
}

/// The browser side of discovery: a browser, and vf's proxy it goes through.
pub struct BrowserCtx {
    pub browser: vf_browser::Browser,
    pub proxy: vf_bus::proxy::Shared,
    pub addr: std::net::SocketAddr,
    pub budget: std::time::Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Access {
    Read,
    Delete,
}

/// An object's record in a response: `(its id field, its scalar fields)`.
pub type Record = (String, BTreeMap<String, Value>);

/// One lattice cell: what `principal` could do to `object` through `door`.
#[derive(Debug, Clone, Serialize)]
pub struct Cell {
    pub principal: String,
    pub object: String,
    pub door: Door,
    pub access: Access,
    pub allowed: bool,
    /// Read cells: the object's fields whose canaries the principal saw.
    pub fields: BTreeSet<String>,
    /// Read cells: the object's id appeared, as a whole token.
    pub id_visible: bool,
    /// Read cells answered 2xx with JSON: the object's own record there (the JSON object whose id-named field
    /// is the object's id), as `(id field, its scalar fields)`. What id-level contradictions compare.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<Record>,
    pub status: u16,
    /// Ledger hash of the response.
    pub ledger_ref: String,
    pub channel: Channel,
}

/// What discovery learned.
#[derive(Debug, Default, Serialize)]
pub struct Model {
    pub objects: BTreeMap<String, Object>,
    pub cells: Vec<Cell>,
    pub requests: u32,
    pub principals: Vec<String>,
    /// Cells discovery couldn't test, and why (e.g. the app refused a sacrificial copy).
    pub gaps: Vec<String>,
}

/// `(url, response headers, response body)` of each request a page made.
pub type Tapped = Vec<vf_bus::proxy::Tapped>;

/// Render `url` in the browser as `principal`, through vf's proxy: the rendered DOM, and every response the
/// page requested on the way. A principal with a browser session starts at the proxy's bootstrap, which seeds
/// its session where the app keeps it ([`vf_bus::proxy::render_url`]).
pub async fn render_as(
    b: &BrowserCtx,
    scope: &ScopeFile,
    principal: &str,
    url: &str,
) -> Result<(String, Tapped), String> {
    {
        let mut st = b.proxy.lock().await;
        st.as_principal = Some(principal.to_string());
        st.tap.clear();
    }
    let start = vf_bus::proxy::render_url(scope, principal, url);
    let dom = b.browser.render(b.addr, &start, b.budget).await.map_err(|e| format!("browser: {e}"));
    let tap = {
        let mut st = b.proxy.lock().await;
        st.as_principal = None;
        std::mem::take(&mut st.tap)
    };
    Ok((dom?, tap))
}

pub struct Discovery<'a> {
    pub kernel: &'a mut Kernel,
    pub client: &'a mut Client,
    pub ledger: &'a mut Ledger,
    pub approver: &'a mut dyn Approver,
    pub campaign_key: [u8; 32],
    pub run_id: String,
    scope: ScopeFile,
    requests: u32,
    browser: Option<BrowserCtx>,
}

fn definitive(status: u16) -> bool {
    (200..300).contains(&status) || status == 404 || status == 410
}

impl<'a> Discovery<'a> {
    pub fn new(
        kernel: &'a mut Kernel,
        client: &'a mut Client,
        ledger: &'a mut Ledger,
        approver: &'a mut dyn Approver,
        campaign_key: [u8; 32],
        run_id: &str,
    ) -> Self {
        let scope = kernel.scope().clone();
        Self {
            kernel,
            client,
            ledger,
            approver,
            campaign_key,
            run_id: run_id.into(),
            scope,
            requests: 0,
            browser: None,
        }
    }

    /// Also render the usage's pages in a real browser, through vf's proxy, as every principal.
    pub fn with_browser(mut self, b: BrowserCtx) -> Self {
        self.browser = Some(b);
        self
    }

    /// Render a page as `principal`: the rendered DOM, and every response the page requested on the way.
    async fn render(&mut self, principal: &str, door: &str, path: &str) -> Result<(String, Tapped), DiscoverError> {
        let Some(b) = &self.browser else { return Ok((String::new(), Vec::new())) };
        let Some(d) = self.scope.door(door) else { return stop(format!("door {door} isn't in the scope")) };
        let url = format!("{}{path}", d.base.trim_end_matches('/'));
        let (dom, tap) = render_as(b, &self.scope, principal, &url).await.map_err(DiscoverError::Stop)?;
        self.ledger.append(
            Kind::Note,
            json!({"source": "discover", "event": "rendered", "page": url, "as": principal,
                   "dom_sha256": hex::encode(Sha256::digest(dom.as_bytes())), "requests": tap.len()}),
        )?;
        Ok((dom, tap))
    }

    /// One request through the kernel, the Session Keeper and the client, in the ledger.
    async fn send(
        &mut self,
        what: &str,
        principal: &str,
        door: &str,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(Exchange, String), DiscoverError> {
        let Some(d) = self.scope.door(door) else { return stop(format!("door {door} isn't in the scope")) };
        let url = Url::parse(&format!("{}{path}", d.base.trim_end_matches('/')))
            .map_err(|e| DiscoverError::Stop(e.to_string()))?;
        vf_session::ensure(self.kernel, self.client, self.ledger, &mut *self.approver, principal)
            .await
            .map_err(|e| DiscoverError::Stop(e.to_string()))?;
        let mut intent = RequestIntent::new(method, url, principal, CapabilityClass::C2);
        intent.write = method.changes_state();
        if let Some(b) = body {
            intent.headers.push(("content-type".into(), "application/json".into()));
            intent.body = Some(b);
        }
        let armed = match self.kernel.authorize(intent.clone(), Utc::now(), None) {
            Ok(a) => a,
            Err(Denied::NeedsApproval(digest)) => {
                let Some(by) = self.approver.approve(&intent, &digest) else {
                    return stop(format!("write not approved: {:?} {}", intent.method, intent.url));
                };
                self.ledger
                    .append(Kind::Approval, json!({"digest": digest, "approved_by": by, "source": "discover"}))?;
                self.kernel
                    .authorize(intent, Utc::now(), Some(&Approval::for_digest(digest, by)))
                    .map_err(|e| DiscoverError::Stop(format!("kernel: {e}")))?
            }
            Err(e) => return stop(format!("kernel: {e}")),
        };
        let i = armed.intent();
        let b = i.body.as_deref().unwrap_or_default();
        self.ledger.append(
            Kind::Request,
            json!({"source": "discover", "what": what, "principal": principal, "method": format!("{method:?}"),
                   "url": i.url.as_str(), "body_sha256": hex::encode(Sha256::digest(b))}),
        )?;
        self.requests += 1;
        let x = self.client.send(&armed).await.map_err(|e| DiscoverError::Stop(format!("http: {e}")))?;
        let e = self.ledger.append(
            Kind::Response,
            json!({"source": "discover", "status": x.status, "length": x.body.len(), "sha256": hex::encode(Sha256::digest(x.body.as_bytes()))}),
        )?;
        Ok((x, e.hash))
    }

    fn canary(&self, owner: &str, resource: &str, field: &str, label: &str) -> String {
        vf_oracle::canary(&self.campaign_key, owner, &format!("{resource}.{field}"), &self.run_id, label)
    }

    /// The body of `a` with each planted field replaced by a fresh canary; returns the canaries by field.
    fn plant(
        &self,
        a: &Action,
        owner: &str,
        resource: &str,
        label: &str,
    ) -> (Option<Vec<u8>>, BTreeMap<String, String>) {
        let mut canaries = BTreeMap::new();
        let Some(j) = &a.json else { return (None, canaries) };
        fn walk(v: &mut Value, at: String, f: &mut dyn FnMut(&str) -> String) {
            match v {
                Value::String(s) if s == PLANT => *s = f(&at),
                Value::Object(o) => o.iter_mut().for_each(|(k, x)| walk(x, format!("{at}.{k}"), f)),
                _ => {}
            }
        }
        let mut body = j.clone();
        walk(&mut body, String::new(), &mut |at: &str| {
            let field = at.trim_start_matches('.').to_string();
            let c = self.canary(owner, resource, &field, &format!("{label}.{field}"));
            canaries.insert(field, c.clone());
            c
        });
        (Some(body.to_string().into_bytes()), canaries)
    }

    fn resolve(path: &str, objects: &BTreeMap<String, Object>) -> String {
        let mut p = path.to_string();
        for (name, o) in objects {
            p = p.replace(&format!("{{{name}}}"), &o.id);
        }
        p
    }

    /// Create (a copy of) the object `name` and plant its update canaries. Returns it under `as_name`.
    async fn create(
        &mut self,
        u: &UsageFile,
        creator: usize,
        updates: &[usize],
        as_name: &str,
        objects: &mut BTreeMap<String, Object>,
    ) -> Result<Object, DiscoverError> {
        let a = &u.action[creator];
        let c = a.creates.as_ref().expect("a creator creates");
        let (body, mut canaries) = self.plant(a, &a.as_principal, &c.resource, as_name);
        let path = Self::resolve(&a.path, objects);
        let (x, _) = self.send(&format!("create {as_name}"), &a.as_principal, &a.door, a.method, &path, body).await?;
        let id = serde_json::from_str::<Value>(&x.body)
            .ok()
            .and_then(|v| vf_core::jsonpath::parse(&c.id).and_then(|p| vf_core::jsonpath::get(&v, &p).cloned()))
            .map(|v| match v {
                Value::String(s) => s,
                other => other.to_string(),
            });
        let Some(id) = id else {
            return Err(DiscoverError::NoId(format!("creating {as_name}: no id at {} (status {})", c.id, x.status)));
        };
        let obj = Object {
            name: as_name.into(),
            resource: c.resource.clone(),
            owner: a.as_principal.clone(),
            id,
            canaries: BTreeMap::new(),
            creator: Some(creator),
            updates: updates.to_vec(),
        };
        // Updates refer to the object by its usage name: resolve against this copy.
        let mut view = objects.clone();
        if let Some(orig) = a.creates.as_ref().map(|c| c.name.clone()) {
            view.insert(orig, obj.clone());
        }
        for &ui in updates {
            let ua = &u.action[ui];
            let (body, more) = self.plant(ua, &obj.owner, &obj.resource, as_name);
            let path = Self::resolve(&ua.path, &view);
            self.send(&format!("update {as_name}"), &ua.as_principal, &ua.door, ua.method, &path, body).await?;
            canaries.extend(more);
        }
        Ok(Object { canaries, ..obj })
    }

    /// Run discovery: seed, fill the lattice, then run the usage's own deletes.
    pub async fn run(&mut self, u: &UsageFile) -> Result<Model, DiscoverError> {
        let mut m = Model::default();
        let mut principals: Vec<String> = self.scope.principal.iter().map(|p| p.name.clone()).collect();
        if !principals.iter().any(|p| p == "anonymous") {
            principals.push("anonymous".into());
        }
        m.principals = principals.clone();
        for e in &u.existing {
            m.objects.insert(
                e.name.clone(),
                Object {
                    name: e.name.clone(),
                    resource: e.resource.clone(),
                    owner: e.owner.clone(),
                    id: e.id.clone(),
                    canaries: BTreeMap::new(),
                    creator: None,
                    updates: vec![],
                },
            );
        }
        // Which actions update which object (planted fields on a path that names it).
        let mut updates: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, a) in u.action.iter().enumerate() {
            if a.creates.is_none() && !a.planted().is_empty() && a.method != Method::Delete {
                if let [only] = a.refs().as_slice() {
                    updates.entry(only.clone()).or_default().push(i);
                }
            }
        }

        // 1. Seed: the usage, in order, except deletes of its own objects (they run last).
        let mut deferred = Vec::new();
        for (i, a) in u.action.iter().enumerate() {
            if a.method == Method::Delete && !a.refs().is_empty() {
                deferred.push(i);
                continue;
            }
            if let Some(c) = &a.creates {
                let ups = updates.get(&c.name).cloned().unwrap_or_default();
                let o = self.create(u, i, &ups, &c.name, &mut m.objects).await?;
                m.objects.insert(c.name.clone(), o);
                continue;
            }
            if updates.values().any(|v| v.contains(&i)) {
                // Planted by its object's creation (or below, for an existing object).
                if let [only] = a.refs().as_slice()
                    && m.objects.get(only).is_some_and(|o| o.creator.is_none())
                {
                    let (owner, resource) = (m.objects[only].owner.clone(), m.objects[only].resource.clone());
                    let (body, more) = self.plant(a, &owner, &resource, only);
                    let path = Self::resolve(&a.path, &m.objects);
                    self.send("update existing", &a.as_principal, &a.door, a.method, &path, body).await?;
                    if let Some(o) = m.objects.get_mut(only) {
                        o.canaries.extend(more);
                    }
                }
                continue;
            }
            let path = Self::resolve(&a.path, &m.objects);
            let body = a.json.as_ref().map(|j| j.to_string().into_bytes());
            self.send("usage", &a.as_principal, &a.door, a.method, &path, body).await?;
        }

        // The doors usage shows for each object, and its collections.
        let reads = |name: &str| -> Vec<Door> {
            let mut v: Vec<Door> = u
                .action
                .iter()
                .filter(|a| a.method == Method::Get && a.refs() == [name.to_string()])
                .map(Door::from)
                .collect();
            v.dedup();
            v
        };
        let mut collections: Vec<Door> =
            u.action.iter().filter(|a| a.method == Method::Get && a.refs().is_empty()).map(Door::from).collect();
        collections.sort();
        collections.dedup();

        // 2. Read cells: every principal, every detail door of every object, and every collection.
        let names: Vec<String> = m.objects.keys().cloned().collect();
        for name in &names {
            for d in reads(name) {
                for q in &principals {
                    let path = Self::resolve(&d.path, &m.objects);
                    let (x, r) = self.send(&format!("lattice read {name}"), q, &d.door, d.method, &path, None).await?;
                    let o = &m.objects[name];
                    m.cells.push(read_cell(q, o, &d, &x, r));
                }
            }
        }
        for c in &collections {
            for q in &principals {
                let (x, r) = self.send("lattice list", q, &c.door, c.method, &c.path, None).await?;
                for o in m.objects.values() {
                    m.cells.push(read_cell(q, o, c, &x, r.clone()));
                }
            }
        }

        // 2b. Pages in a real browser, as every principal: the DOM, and what the page fetched on the way.
        if self.browser.is_some() {
            for page in &u.page {
                for q in &principals {
                    let (dom, tap) = self.render(q, &page.door, &page.path).await?;
                    let pd = Door { door: page.door.clone(), method: Method::Get, path: page.path.clone() };
                    for o in m.objects.values() {
                        m.cells.push(Cell { channel: Channel::Dom, ..read_text(q, o, &pd, &dom, 200, String::new()) });
                    }
                    for (url, headers, body) in &tap {
                        let Some(d) = door_of(&self.scope, url) else { continue };
                        let sse = headers
                            .iter()
                            .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.starts_with("text/event-stream"));
                        let channel = if sse { Channel::Sse } else { Channel::PageRequest };
                        for o in m.objects.values() {
                            m.cells.push(Cell { channel, ..read_text(q, o, &d, body, 200, String::new()) });
                        }
                    }
                }
            }
        }

        // 3. Delete cells, on sacrificial copies the owner then reads back.
        for name in &names {
            let o = m.objects[name].clone();
            let (Some(creator), Some(rd)) = (o.creator, reads(name).into_iter().next()) else { continue };
            let deletes: Vec<Door> = u
                .action
                .iter()
                .filter(|a| a.method == Method::Delete && a.refs() == [name.clone()])
                .map(Door::from)
                .collect();
            let owner_delete = deletes.first().cloned();
            for d in &deletes {
                for (k, q) in principals.iter().enumerate() {
                    if *q == o.owner {
                        continue;
                    }
                    let copy_name = format!("{name}~{}~{k}", d.door);
                    let copy = match self.create(u, creator, &o.updates, &copy_name, &mut m.objects).await {
                        Ok(copy) => copy,
                        // The app won't make another one (a uniqueness rule, say): this door gets no delete
                        // cells, which can only mean fewer candidates. Recorded, never guessed.
                        Err(DiscoverError::NoId(why)) => {
                            m.gaps.push(format!("no delete cells for {name} through {:?} {}: {why}", d.method, d.path));
                            break;
                        }
                        Err(e) => return Err(e),
                    };
                    let mut view = m.objects.clone();
                    view.insert(name.clone(), copy.clone());
                    let path = Self::resolve(&d.path, &view);
                    let (x, _) =
                        self.send(&format!("lattice delete {name}"), q, &d.door, Method::Delete, &path, None).await?;
                    let back = Self::resolve(&rd.path, &view);
                    let (check, r) =
                        self.send(&format!("read back {name}"), &o.owner, &rd.door, Method::Get, &back, None).await?;
                    let gone =
                        definitive(check.status) && !copy.canaries.values().any(|c| check.body.contains(c.as_str()));
                    m.cells.push(Cell {
                        principal: q.clone(),
                        object: name.clone(),
                        door: d.clone(),
                        access: Access::Delete,
                        allowed: gone,
                        fields: BTreeSet::new(),
                        id_visible: false,
                        record: None,
                        status: x.status,
                        ledger_ref: r,
                        channel: Channel::Http,
                    });
                    if !gone && let Some(od) = &owner_delete {
                        let p = Self::resolve(&od.path, &view);
                        self.send("clean up copy", &o.owner, &od.door, Method::Delete, &p, None).await?;
                    }
                }
            }
        }

        // 4. The usage's own deletes, last.
        for i in deferred {
            let a = &u.action[i];
            let path = Self::resolve(&a.path, &m.objects);
            self.send("usage cleanup", &a.as_principal, &a.door, a.method, &path, None).await?;
        }
        m.requests = self.requests;
        Ok(m)
    }
}

fn read_cell(q: &str, o: &Object, d: &Door, x: &Exchange, ledger_ref: String) -> Cell {
    read_text(q, o, d, &x.body, x.status, ledger_ref)
}

/// The scope door a URL is under (the longest base that prefixes it), with the path relative to it.
fn door_of(scope: &ScopeFile, url: &str) -> Option<Door> {
    let u = Url::parse(url).ok()?;
    let (d, base) = scope
        .door
        .iter()
        .filter_map(|d| Url::parse(&d.base).ok().map(|b| (d, b)))
        .filter(|(_, b)| b.origin() == u.origin() && u.path().starts_with(b.path().trim_end_matches('/')))
        .max_by_key(|(_, b)| b.path().len())?;
    let path = u.path()[base.path().trim_end_matches('/').len()..].to_string();
    let path = if path.is_empty() { "/".to_string() } else { path };
    Some(Door { door: d.id.clone(), method: Method::Get, path })
}

/// Whether a response shows the object's id. A distinctive id (8+ characters, not all digits: a UUID, a
/// random key) counts anywhere as a whole token. A short or numeric id (`6`, `1042`) would match counts,
/// prices and phone numbers, so it counts only as the value of a JSON field named like an id (`id`,
/// `BasketId`, `order_id`).
fn id_in(body: &str, id: &str) -> bool {
    if id.len() >= 8 && !id.chars().all(|c| c.is_ascii_digit()) {
        return !vf_oracle::find_token(body, id).is_empty();
    }
    fn walk(v: &Value, id: &str) -> bool {
        match v {
            Value::Object(o) => o.iter().any(|(k, x)| {
                let named = k.to_ascii_lowercase().ends_with("id");
                let same = match x {
                    Value::String(s) => s == id,
                    Value::Number(n) => n.to_string() == id,
                    _ => false,
                };
                (named && same) || walk(x, id)
            }),
            Value::Array(a) => a.iter().any(|x| walk(x, id)),
            _ => false,
        }
    }
    serde_json::from_str::<Value>(body).is_ok_and(|v| walk(&v, id))
}

/// The object's own record in a JSON body: the first object (depth first) with a field named like an id
/// (`id`, `carId`, `order_id`) whose value is exactly the object's id, as `(that field, its scalar fields)`.
pub(crate) fn record_of(body: &str, id: &str) -> Option<Record> {
    fn same(x: &Value, id: &str) -> bool {
        match x {
            Value::String(s) => s == id,
            Value::Number(n) => n.to_string() == id,
            _ => false,
        }
    }
    fn walk(v: &Value, id: &str) -> Option<Record> {
        match v {
            Value::Object(o) => {
                if let Some((k, _)) = o.iter().find(|(k, x)| k.to_ascii_lowercase().ends_with("id") && same(x, id)) {
                    let scalars = o
                        .iter()
                        .filter(|(_, x)| matches!(x, Value::String(_) | Value::Number(_) | Value::Bool(_)))
                        .map(|(k, x)| (k.clone(), x.clone()))
                        .collect();
                    return Some((k.clone(), scalars));
                }
                o.values().find_map(|x| walk(x, id))
            }
            Value::Array(a) => a.iter().find_map(|x| walk(x, id)),
            _ => None,
        }
    }
    serde_json::from_str::<Value>(body).ok().and_then(|v| walk(&v, id))
}

fn read_text(q: &str, o: &Object, d: &Door, body: &str, status: u16, ledger_ref: String) -> Cell {
    let fields: BTreeSet<String> =
        o.canaries.iter().filter(|(_, c)| body.contains(c.as_str())).map(|(f, _)| f.clone()).collect();
    let id_visible = id_in(body, &o.id);
    let allowed = if o.canaries.is_empty() { id_visible } else { !fields.is_empty() };
    let record = if (200..300).contains(&status) { record_of(body, &o.id) } else { None };
    Cell {
        principal: q.into(),
        object: o.name.clone(),
        door: d.clone(),
        access: Access::Read,
        allowed,
        fields,
        id_visible,
        record,
        status,
        ledger_ref,
        channel: Channel::Http,
    }
}

#[cfg(test)]
mod tests {
    use super::id_in;

    #[test]
    fn a_short_id_counts_only_as_an_id_field() {
        // Juice Shop: basket item 10 isn't "visible" in an address list that merely contains the number 10.
        assert!(!id_in(r#"{"data":[{"id":3,"mobileNum":10,"zipCode":"10"}]}"#, "10"));
        assert!(!id_in("<li>10 items</li>", "10"));
        assert!(id_in(r#"{"data":{"id":10,"ProductId":1}}"#, "10"));
        assert!(id_in(r#"{"data":[{"BasketItem":{"BasketId":"6"}}]}"#, "6"));
        assert!(id_in(r#"{"orders":[{"order_id":1042}]}"#, "1042"));
    }

    #[test]
    fn a_distinctive_id_counts_anywhere() {
        let uuid = "b81e2a12-4a31-422d-93f1-37d79f326b6d";
        assert!(id_in(&format!(r#"{{"author":{{"vehicleid":"{uuid}"}}}}"#), uuid));
        assert!(id_in(&format!("<a href=\"/v/{uuid}\">car</a>"), uuid));
        assert!(!id_in(&format!("{uuid}0"), uuid), "a whole token only");
    }
}
