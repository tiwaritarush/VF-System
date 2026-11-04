//! The Asset Graph: hosts → endpoints (method + path template) → parameters, with where each was seen. It's
//! deterministic (sorted maps) so a snapshot hash names exactly what recon knew, and two snapshots diff.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

pub use crate::extract::How;

/// Where an asset was learned.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum Source {
    Scope,
    Crawl(How),
    /// The Traffic Bus history (requests vf, a browser or a tool made).
    Bus,
    /// Discovery's Access Lattice (a door the usage exercised).
    Lattice,
    /// A Tool Fabric lead, by tool name.
    Tool(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Page,
    Api,
    Static,
    Doc,
    Stream,
    Host,
}

/// One endpoint: an origin, a method and a path template (`{name}` for a value).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub origin: String,
    pub method: String,
    pub template: String,
    pub kind: Kind,
    pub sources: BTreeSet<Source>,
    /// Query and body field names seen for it.
    pub params: BTreeSet<String>,
    /// Field names in responses a principal got (read-only, own data).
    pub response_fields: BTreeSet<String>,
    /// The last status vf saw for it, and as whom.
    pub status: BTreeMap<String, u16>,
    pub content_type: Option<String>,
    /// robots.txt asks crawlers to stay out of it.
    pub robots_disallowed: bool,
    /// An OpenAPI document describes it.
    pub documented: bool,
    /// Concrete URLs seen for it (at most a few).
    pub examples: BTreeSet<String>,
    /// sha-256 of the body vf last fetched, to recognize the same page served on another host.
    #[serde(default)]
    pub body_sha: Option<String>,
}

impl Asset {
    pub fn key(&self) -> String {
        key(&self.origin, &self.method, &self.template)
    }
    /// The template with parameter names dropped, for matching.
    pub fn shape(&self) -> String {
        shape(&self.template)
    }
}

pub fn key(origin: &str, method: &str, template: &str) -> String {
    format!("{method} {origin}{template}")
}

pub fn shape(template: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for ch in template.chars() {
        match ch {
            '{' => {
                depth += 1;
                if depth == 1 {
                    out.push_str("{}");
                }
            }
            '}' => depth -= 1,
            c if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub origin: String,
    pub sources: BTreeSet<Source>,
    /// Answered `/` (any status).
    pub alive: bool,
    /// Components fingerprinted from its responses (`name version`).
    pub components: BTreeSet<String>,
    /// It serves the same front page as this host: an alias, not new surface, so it isn't crawled.
    #[serde(default)]
    pub alias_of: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AssetGraph {
    pub hosts: BTreeMap<String, Host>,
    pub assets: BTreeMap<String, Asset>,
    /// Hosts referenced by in-scope content but outside the scope: candidates to add, never fetched.
    pub out_of_scope: BTreeMap<String, BTreeSet<Source>>,
    /// `page key → asset keys` it references.
    pub edges: BTreeMap<String, BTreeSet<String>>,
}

/// Does this path segment hold a value (an id, a token) rather than a name?
pub fn is_value(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let digits = seg.bytes().all(|b| b.is_ascii_digit());
    let uuid = seg.len() == 36 && seg.bytes().filter(|b| *b == b'-').count() == 4;
    let hex = seg.len() >= 12 && seg.bytes().all(|b| b.is_ascii_hexdigit());
    // A prefixed id: inv_3, prj_a2, vfk_...
    let prefixed = seg.split_once('_').is_some_and(|(p, rest)| {
        (2..=5).contains(&p.len())
            && p.bytes().all(|b| b.is_ascii_lowercase())
            && !rest.is_empty()
            && rest.bytes().any(|b| b.is_ascii_digit())
    });
    let token =
        seg.len() >= 20 && seg.bytes().all(|b| b.is_ascii_alphanumeric()) && seg.bytes().any(|b| b.is_ascii_digit());
    digits || uuid || hex || prefixed || token
}

/// A concrete path's template: value segments become `{id}`.
pub fn template_of(path: &str) -> String {
    let t: Vec<String> =
        path.split('/').map(|s| if is_value(s) { "{id}".to_string() } else { s.to_string() }).collect();
    t.join("/")
}

/// The kind an endpoint has before vf has fetched it.
pub fn kind_for(method: &str, template: &str) -> Kind {
    kind_of(method, template, None)
}

fn kind_of(method: &str, template: &str, content_type: Option<&str>) -> Kind {
    let ct = content_type.unwrap_or("");
    if ct.starts_with("text/event-stream") {
        return Kind::Stream;
    }
    if template == "/" {
        return Kind::Host;
    }
    let t = template.to_ascii_lowercase();
    if ["/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json", "/.well-known/"]
        .iter()
        .any(|d| t.starts_with(d))
    {
        return Kind::Doc;
    }
    let versioned =
        t.split('/').any(|s| s.len() >= 2 && s.starts_with('v') && s[1..].bytes().all(|b| b.is_ascii_digit()));
    if method != "GET" || versioned || t.starts_with("/api/") || t.starts_with("/auth/") || t.starts_with("/graphql") {
        return Kind::Api;
    }
    if ct.contains("json") && !t.ends_with(".json") {
        return Kind::Api;
    }
    if [".js", ".css", ".svg", ".ico", ".png", ".jpg", ".woff", ".woff2", ".json", ".map"]
        .iter()
        .any(|e| t.ends_with(e))
    {
        return Kind::Static;
    }
    Kind::Page
}

pub fn origin_of(u: &Url) -> String {
    let mut o = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default().to_ascii_lowercase());
    if let Some(p) = u.port() {
        o.push_str(&format!(":{p}"));
    }
    o
}

impl AssetGraph {
    pub fn host(&mut self, origin: &str, source: Source) -> &mut Host {
        let h = self
            .hosts
            .entry(origin.to_string())
            .or_insert_with(|| Host { origin: origin.into(), ..Default::default() });
        h.sources.insert(source);
        h
    }

    /// Add (or merge) an asset for `url` (a concrete URL or one with `{name}` placeholders).
    pub fn add(&mut self, url: &Url, method: &str, source: Source) -> String {
        let origin = origin_of(url);
        // Placeholders in a URL come back percent-encoded.
        let path = url.path().replace("%7B", "{").replace("%7D", "}");
        let template = if path.contains('{') { path.clone() } else { template_of(&path) };
        let k = key(&origin, method, &template);
        let a = self.assets.entry(k.clone()).or_insert_with(|| Asset {
            origin: origin.clone(),
            method: method.to_ascii_uppercase(),
            template: template.clone(),
            kind: kind_of(method, &template, None),
            sources: BTreeSet::new(),
            params: BTreeSet::new(),
            response_fields: BTreeSet::new(),
            status: BTreeMap::new(),
            content_type: None,
            robots_disallowed: false,
            documented: false,
            examples: BTreeSet::new(),
            body_sha: None,
        });
        if matches!(source, Source::Crawl(How::OpenApi)) {
            a.documented = true;
        }
        // An OpenAPI document or a JS API call describes an API, whatever its path looks like.
        if matches!(source, Source::Crawl(How::OpenApi | How::JsCall)) && a.kind == Kind::Page {
            a.kind = Kind::Api;
        }
        a.sources.insert(source);
        for (k, _) in url.query_pairs() {
            a.params.insert(k.into_owned());
        }
        if !path.contains('{') && a.examples.len() < 3 {
            a.examples.insert(url.as_str().to_string());
        }
        k
    }

    pub fn observe(&mut self, key: &str, as_: &str, status: u16, content_type: Option<&str>) {
        if let Some(a) = self.assets.get_mut(key) {
            a.status.insert(as_.to_string(), status);
            if let Some(ct) = content_type {
                a.content_type = Some(ct.split(';').next().unwrap_or(ct).trim().to_string());
                let k = kind_of(&a.method, &a.template, Some(ct));
                // What a document said it is (an API, a stream) stands unless the response says stream.
                if !(a.kind == Kind::Api && k == Kind::Page) && !(a.kind == Kind::Stream && k != Kind::Stream) {
                    a.kind = k;
                }
            }
        }
    }

    /// The snapshot hash: sha-256 over the graph's canonical JSON.
    pub fn snapshot(&self) -> String {
        hex::encode(Sha256::digest(serde_json::to_vec(self).unwrap_or_default()))
    }

    /// What changed since `old` (Recon-3 change watch).
    pub fn diff(&self, old: &AssetGraph) -> Diff {
        let keys = |g: &AssetGraph| g.assets.keys().cloned().collect::<BTreeSet<_>>();
        let hosts = |g: &AssetGraph| g.hosts.keys().cloned().collect::<BTreeSet<_>>();
        Diff {
            new_hosts: hosts(self).difference(&hosts(old)).cloned().collect(),
            gone_hosts: hosts(old).difference(&hosts(self)).cloned().collect(),
            new_assets: keys(self).difference(&keys(old)).cloned().collect(),
            gone_assets: keys(old).difference(&keys(self)).cloned().collect(),
            changed: self
                .assets
                .iter()
                .filter(|(k, a)| {
                    old.assets.get(*k).is_some_and(|o| {
                        o.params != a.params
                            || o.response_fields != a.response_fields
                            || o.content_type != a.content_type
                    })
                })
                .map(|(k, _)| k.clone())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Diff {
    pub new_hosts: Vec<String>,
    pub gone_hosts: Vec<String>,
    pub new_assets: Vec<String>,
    pub gone_assets: Vec<String>,
    pub changed: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.new_hosts.is_empty()
            && self.gone_hosts.is_empty()
            && self.new_assets.is_empty()
            && self.gone_assets.is_empty()
            && self.changed.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_become_parameters_and_names_stay() {
        assert_eq!(template_of("/api/v1/invoices/inv_3"), "/api/v1/invoices/{id}");
        assert_eq!(template_of("/api/v1/projects/prj_a2/notes"), "/api/v1/projects/{id}/notes");
        assert_eq!(template_of("/books/v1/9781234567897"), "/books/v1/{id}");
        assert_eq!(template_of("/help/two-factor"), "/help/two-factor", "a slug is a page, not an object");
        assert_eq!(template_of("/api/v2/invoices"), "/api/v2/invoices");
        assert_eq!(shape("/static/i18n/{lang}.json"), "/static/i18n/{}.json");
        let mut g = AssetGraph::default();
        let u = Url::parse("http://h.test:8081/api/v1/invoices/inv_1?expand=lines").unwrap();
        let k = g.add(&u, "GET", Source::Bus);
        g.add(&Url::parse("http://h.test:8081/api/v1/invoices/inv_2").unwrap(), "GET", Source::Crawl(How::JsCall));
        assert_eq!(g.assets.len(), 1);
        let a = &g.assets[&k];
        assert_eq!((a.origin.as_str(), a.kind, a.sources.len()), ("http://h.test:8081", Kind::Api, 2));
        assert!(a.params.contains("expand"));
        let before = g.clone();
        g.add(&Url::parse("http://h.test:8081/api/v1/keys").unwrap(), "POST", Source::Bus);
        let d = g.diff(&before);
        assert_eq!(d.new_assets, ["POST http://h.test:8081/api/v1/keys"]);
        assert_ne!(g.snapshot(), before.snapshot());
    }
}
