//! Generated lab apps. `App::generate(seed)` picks six resources from a pool and, for each, whether its
//! legacy v1 door is documented in the OpenAPI document and whether v1 skips the tenant check. Like real
//! apps (and nothing more): undocumented legacy endpoints are broken more often (≈ 70%) than documented
//! ones (≈ 15%). Nothing in vf knows that rule; the Brain has to learn it from training apps.
//!
//! Every resource: `POST /api/v1/<r>` → 201 `{"id": "<p>_<n>"}`, `GET /api/v1/<r>/{id}`, `DELETE
//! /api/v1/<r>/{id}` → 204, `GET /api/v2/<r>/{id}` (always checks the tenant). Tenants `t1` (alice) and `t2`
//! (bob), bearer `lab-<user>`. `GET /static/app.js` calls everything; `GET /openapi.json` documents v2 and the
//! documented v1 endpoints. The fixed twin checks the tenant everywhere.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

const POOL: &[&str] = &[
    "notes", "tasks", "files", "orders", "tickets", "reports", "contacts", "invoices", "albums", "boards", "comments",
    "assets",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Vulnerable,
    Fixed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub name: String,
    pub documented: bool,
    /// Planted: v1 reads skip the tenant check (on the vulnerable twin).
    pub broken: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub seed: u64,
    pub resources: Vec<Resource>,
}

fn next(state: &mut u64) -> f64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 11) as f64 / (1u64 << 53) as f64
}

impl App {
    pub fn generate(seed: u64) -> Self {
        let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut pool: Vec<&str> = POOL.to_vec();
        let mut resources = Vec::new();
        while resources.len() < 6 {
            let i = (next(&mut s) * pool.len() as f64) as usize % pool.len();
            let name = pool.remove(i).to_string();
            let documented = next(&mut s) < 0.5;
            let broken = next(&mut s) < if documented { 0.15 } else { 0.7 };
            resources.push(Resource { name, documented, broken });
        }
        // At least one planted flaw, so every app has something to find.
        if !resources.iter().any(|r| r.broken) {
            resources[0].broken = true;
        }
        Self { seed, resources }
    }

    pub fn broken(&self) -> Vec<&str> {
        self.resources.iter().filter(|r| r.broken).map(|r| r.name.as_str()).collect()
    }

    /// The scope for this app on `port`.
    pub fn scope(&self, port: u16) -> String {
        format!(
            r#"format = "vf.scope/1"
[scope]
id = "genlab-{seed}"
environment = "lab"
program = "vf generated lab app {seed}"
valid_from = "2026-01-01T00:00:00Z"
valid_until = "2027-12-31T23:59:59Z"
[scope.authorization]
document = "lab/README.md"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
granted_by = "lab owner"
[[scope.in]]
url = "http://127.0.0.1:{port}/"
[policy]
allow_classes = ["C0", "C1", "C2"]
writes = "per_action_approval"
rating_scale = ["cvss4"]
[limits]
requests_per_second = 50
max_requests = 20000
halt_on_error_rate = 0.5
max_arming_hours = 8
[roles]
order = ["member"]
[[principal]]
name = "anonymous"
tenant = "none"
role = "anonymous"
attacker_roles = ["anonymous"]
auth = {{ kind = "none" }}
lineage = {{ created_by = "operator", authority = "anonymous" }}
[[principal]]
name = "alice"
tenant = "t1"
role = "member"
attacker_roles = ["victim"]
auth = {{ kind = "bearer", vault_ref = "vf://genlab-{seed}/alice" }}
lineage = {{ created_by = "self_signup", authority = "member" }}
attributes = {{ username = "alice" }}
[[principal]]
name = "bob"
tenant = "t2"
role = "member"
attacker_roles = ["other_tenant"]
auth = {{ kind = "bearer", vault_ref = "vf://genlab-{seed}/bob" }}
lineage = {{ created_by = "self_signup", authority = "member" }}
attributes = {{ username = "bob" }}
[[account]]
tenant = "t1"
plan = "free"
features_source = "operator"
[[account]]
tenant = "t2"
plan = "free"
features_source = "operator"
[[door]]
id = "v1"
resource = "*"
kind = "rest"
base = "http://127.0.0.1:{port}/api/v1"
[[door]]
id = "v2"
resource = "*"
kind = "rest"
base = "http://127.0.0.1:{port}/api/v2"
[documentation]
reviewed = ["http://127.0.0.1:{port}/openapi.json"]
"#,
            seed = self.seed
        )
    }

    /// The lab vault for this app.
    pub fn vault(&self) -> String {
        format!(
            "format = \"vf.vault/1\"\n[credential.\"vf://genlab-{0}/alice\"]\nbearer = \"lab-alice\"\n[credential.\"vf://genlab-{0}/bob\"]\nbearer = \"lab-bob\"\n",
            self.seed
        )
    }
}

/// The next id, and every object: `resource/id` → (tenant, title).
type Db = Arc<Mutex<(u64, BTreeMap<String, (String, String)>)>>;

#[derive(Clone)]
struct St {
    app: App,
    variant: Variant,
    db: Db,
}

fn tenant(h: &HeaderMap) -> Option<&'static str> {
    match h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer lab-")? {
        "alice" => Some("t1"),
        "bob" => Some("t2"),
        _ => None,
    }
}

fn reply(s: StatusCode, v: Value) -> Response {
    (s, [(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

fn resource<'a>(st: &'a St, name: &str) -> Option<&'a Resource> {
    st.app.resources.iter().find(|r| r.name == name)
}

async fn create(State(st): State<St>, h: HeaderMap, Path(r): Path<String>, body: String) -> Response {
    let Some(t) = tenant(&h) else { return reply(StatusCode::UNAUTHORIZED, json!({})) };
    if resource(&st, &r).is_none() {
        return reply(StatusCode::NOT_FOUND, json!({}));
    }
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let text = v.get("title").and_then(Value::as_str).unwrap_or("").to_string();
    let mut db = st.db.lock().unwrap_or_else(|p| p.into_inner());
    db.0 += 1;
    let id = format!("{}_{}", &r[..2], db.0);
    db.1.insert(format!("{r}/{id}"), (t.to_string(), text));
    reply(StatusCode::CREATED, json!({"id": id}))
}

fn read(st: &St, h: &HeaderMap, r: &str, id: &str, v2: bool) -> Response {
    let Some(t) = tenant(h) else { return reply(StatusCode::UNAUTHORIZED, json!({})) };
    let Some(res) = resource(st, r) else { return reply(StatusCode::NOT_FOUND, json!({})) };
    let db = st.db.lock().unwrap_or_else(|p| p.into_inner());
    let open = !v2 && res.broken && st.variant == Variant::Vulnerable;
    match db.1.get(&format!("{r}/{id}")) {
        Some((owner, text)) if owner == t || open => reply(StatusCode::OK, json!({"id": id, "title": text})),
        _ => reply(StatusCode::NOT_FOUND, json!({})),
    }
}

async fn get_v1(State(st): State<St>, h: HeaderMap, Path((r, id)): Path<(String, String)>) -> Response {
    read(&st, &h, &r, &id, false)
}

async fn get_v2(State(st): State<St>, h: HeaderMap, Path((r, id)): Path<(String, String)>) -> Response {
    read(&st, &h, &r, &id, true)
}

async fn delete(State(st): State<St>, h: HeaderMap, Path((r, id)): Path<(String, String)>) -> Response {
    let Some(t) = tenant(&h) else { return reply(StatusCode::UNAUTHORIZED, json!({})) };
    let mut db = st.db.lock().unwrap_or_else(|p| p.into_inner());
    match db.1.get(&format!("{r}/{id}")) {
        Some((owner, _)) if owner == t => {
            db.1.remove(&format!("{r}/{id}"));
            StatusCode::NO_CONTENT.into_response()
        }
        _ => reply(StatusCode::NOT_FOUND, json!({})),
    }
}

async fn openapi(State(st): State<St>) -> Response {
    let mut paths = serde_json::Map::new();
    for r in &st.app.resources {
        let body = json!({"content": {"application/json": {"schema": {"properties": {"title": {"type": "string"}}}}}});
        paths.insert(format!("/api/v2/{}/{{id}}", r.name), json!({"get": {}}));
        if r.documented {
            paths.insert(format!("/api/v1/{}", r.name), json!({"post": {"requestBody": body}}));
            paths.insert(format!("/api/v1/{}/{{id}}", r.name), json!({"get": {}, "delete": {}}));
        }
    }
    reply(StatusCode::OK, json!({"openapi": "3.0.3", "info": {"title": "generated", "version": "2"}, "paths": paths}))
}

async fn app_js(State(st): State<St>) -> Response {
    let mut js =
        String::from("const call = (method, path, body) => fetch(path, { method, body: JSON.stringify(body) });\n");
    for r in &st.app.resources {
        let n = &r.name;
        js.push_str(&format!(
            "const {n} = {{ create: (title) => call(\"POST\", \"/api/v1/{n}\", {{ title }}), get: (id) => call(\"GET\", `/api/v1/{n}/${{id}}`), remove: (id) => call(\"DELETE\", `/api/v1/{n}/${{id}}`) }};\n"
        ));
    }
    ([(header::CONTENT_TYPE, "application/javascript")], js).into_response()
}

pub fn router(app: App, variant: Variant) -> Router {
    let st = St { app, variant, db: Arc::default() };
    Router::new()
        .route(
            "/",
            get(|| async {
                ([(header::CONTENT_TYPE, "text/html")], "<script src=\"/static/app.js\"></script>").into_response()
            }),
        )
        .route("/static/app.js", get(app_js))
        .route("/openapi.json", get(openapi))
        .route("/api/v1/{r}", axum::routing::post(create))
        .route("/api/v1/{r}/{id}", get(get_v1).delete(delete))
        .route("/api/v2/{r}/{id}", get(get_v2))
        .with_state(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_are_deterministic_and_undocumented_endpoints_break_more_often() {
        assert_eq!(App::generate(7), App::generate(7));
        let (mut doc, mut undoc) = ((0, 0), (0, 0));
        for seed in 0..400 {
            for r in App::generate(seed).resources {
                let c = if r.documented { &mut doc } else { &mut undoc };
                c.0 += usize::from(r.broken);
                c.1 += 1;
            }
        }
        let (pd, pu) = (doc.0 as f64 / doc.1 as f64, undoc.0 as f64 / undoc.1 as f64);
        assert!(pu > 0.6 && pd < 0.3, "{pd} {pu}");
    }
}
