//! Notes lab: tenants `t1` (alice, carol) and `t2` (bob); bearer tokens `lab-<user>`.
//!
//! - `POST /api/notes {"body": …}` → 201 `{"id": "nt_<n>"}`
//! - `GET /api/notes/{id}` (v1): **the vulnerable twin doesn't check the tenant**; the fixed twin answers 404
//! - `GET /api/v2/notes/{id}`: checks the tenant on both twins (the app's stricter door)
//! - `DELETE /api/notes/{id}` → 204 for the note's own tenant
//! - `GET /openapi.json` documents v2 and the create body.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Vulnerable,
    Fixed,
}

#[derive(Default)]
struct Db {
    next: u64,
    notes: BTreeMap<String, (String, String)>,
}

#[derive(Clone)]
struct App {
    variant: Variant,
    db: Arc<Mutex<Db>>,
}

fn tenant(h: &HeaderMap) -> Option<&'static str> {
    match h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer lab-")? {
        "alice" | "carol" => Some("t1"),
        "bob" => Some("t2"),
        _ => None,
    }
}

fn reply(s: StatusCode, v: Value) -> Response {
    (s, [(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

async fn create(State(a): State<App>, h: HeaderMap, body: String) -> Response {
    let Some(t) = tenant(&h) else { return reply(StatusCode::UNAUTHORIZED, json!({"error": "sign in"})) };
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let Some(text) = v.get("body").and_then(Value::as_str) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error": "body"}));
    };
    let mut db = a.db.lock().unwrap_or_else(|p| p.into_inner());
    db.next += 1;
    let id = format!("nt_{}", db.next);
    db.notes.insert(id.clone(), (t.to_string(), text.to_string()));
    reply(StatusCode::CREATED, json!({"id": id}))
}

fn read(a: &App, h: &HeaderMap, id: &str, strict: bool) -> Response {
    let Some(t) = tenant(h) else { return reply(StatusCode::UNAUTHORIZED, json!({"error": "sign in"})) };
    let db = a.db.lock().unwrap_or_else(|p| p.into_inner());
    match db.notes.get(id) {
        // FIX: the fixed twin (and v2 on both) checks the note's tenant.
        Some((owner, text)) if owner == t || (!strict && a.variant == Variant::Vulnerable) => {
            reply(StatusCode::OK, json!({"id": id, "body": text}))
        }
        _ => reply(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
}

async fn get_v1(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    read(&a, &h, &id, false)
}

async fn get_v2(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    read(&a, &h, &id, true)
}

async fn delete(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let Some(t) = tenant(&h) else { return reply(StatusCode::UNAUTHORIZED, json!({"error": "sign in"})) };
    let mut db = a.db.lock().unwrap_or_else(|p| p.into_inner());
    match db.notes.get(&id) {
        Some((owner, _)) if owner == t => {
            db.notes.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => reply(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
}

async fn home() -> Response {
    ([(header::CONTENT_TYPE, "text/html")], "<a href=\"/openapi.json\">API</a><script src=\"/static/app.js\"></script>")
        .into_response()
}

/// The app's client: it still reads and deletes through v1 (undocumented).
async fn app_js() -> Response {
    let js = "const call = (method, path, body) => fetch(path, { method, body: JSON.stringify(body) });\n\
              const notes = { create: (body) => call(\"POST\", \"/api/notes\", { body }), get: (id) => call(\"GET\", `/api/notes/${id}`), remove: (id) => call(\"DELETE\", `/api/notes/${id}`) };\n";
    ([(header::CONTENT_TYPE, "application/javascript")], js).into_response()
}

async fn openapi() -> Response {
    let doc = json!({
        "openapi": "3.0.3",
        "info": {"title": "Notes", "version": "2"},
        "paths": {
            "/api/notes": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"body": {"type": "string"}}}}}}}},
            "/api/v2/notes/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}}
        }
    });
    reply(StatusCode::OK, doc)
}

pub fn router(variant: Variant) -> Router {
    let app = App { variant, db: Arc::default() };
    Router::new()
        .route("/api/notes", axum::routing::post(create))
        .route("/api/notes/{id}", get(get_v1).delete(delete))
        .route("/api/v2/notes/{id}", get(get_v2))
        .route("/openapi.json", get(openapi))
        .route("/", get(home))
        .route("/static/app.js", get(app_js))
        .with_state(app)
}
