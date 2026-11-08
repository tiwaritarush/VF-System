//! HTTP API. Each call to the variant's `fixed` method is that scenario's only fix point.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde_json::{Value, json};

use crate::store::{ApiKey, Event, Invoice, MagicLink, Project, Role, Store};
use crate::variant::{Scenario, Variant};

#[derive(Clone)]
pub struct App {
    pub variant: Variant,
    pub store: Arc<Mutex<Store>>,
    pub options: Options,
}

/// Lab knobs that aren't scenarios: both twins behave the same way.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// How long a password-login session lasts.
    pub session_ttl: std::time::Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self { session_ttl: std::time::Duration::from_secs(900) }
    }
}

impl App {
    fn db(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|p| p.into_inner())
    }
}

pub fn router(variant: Variant) -> Router {
    router_with(variant, Options::default())
}

pub fn router_with(variant: Variant, options: Options) -> Router {
    let app = App { variant, store: Arc::new(Mutex::new(Store::seeded())), options };
    Router::new()
        .route("/api/v1/invoices", get(list_invoices).post(create_invoice))
        .route("/api/v1/invoices/{id}", get(get_invoice).delete(delete_invoice))
        .route("/api/v2/invoices/{id}", get(get_invoice_v2))
        .route("/pay/{tenant}/invoices", get(pay_portal))
        .route("/api/v1/projects", post(create_project))
        .route("/api/v1/projects/{id}", get(get_project).delete(delete_project))
        .route("/api/v2/projects/{id}", axum::routing::delete(delete_project_v2))
        .route("/api/v1/projects/{id}/notes", put(set_project_notes))
        .route("/api/v1/export/projects", get(export_projects))
        .route("/api/v1/events", get(list_events).post(create_event))
        .route("/api/v1/events/{id}", get(get_event).delete(delete_event))
        .route("/api/v1/keys", get(list_keys).post(create_key))
        .route("/api/v1/keys/{id}", get(get_key).delete(delete_key))
        .route("/api/v1/webhooks", get(list_webhooks))
        .route("/api/v1/webhooks/{id}", put(set_webhook_url))
        .route("/api/v1/webhooks/{id}/secret", put(set_webhook_secret))
        .route("/api/v1/webhooks/{id}/ping", post(ping_webhook))
        .route("/api/v1/account", get(account))
        .route("/api/v1/account/settings", get(account_settings))
        .route("/api/v1/me", get(get_me).patch(patch_me))
        .route("/api/v1/users", get(list_users))
        .route("/api/v1/directory", get(directory))
        .route("/api/v1/users/{name}", get(get_user))
        .route("/api/v1/users/{name}/role", put(set_user_role))
        .route("/auth/login", post(login))
        .route("/auth/login/mfa", post(login_mfa))
        .route("/auth/magic-link", post(request_magic_link))
        .route("/auth/magic/{token}", post(redeem_magic_link))
        .route("/docs/roles", get(docs_roles))
        .route("/static/app.js", get(static_app_js))
        .route("/app/activity.html", get(activity_page))
        .route("/api/v1/activity", get(activity))
        .route("/app/console", get(console))
        .route("/lab/health", get(health))
        .route("/lab/reset", post(reset))
        .route("/lab/mailbox/{user}", get(mailbox))
        .route("/lab/sessions/expire", post(expire_sessions))
        .merge(crate::site::routes())
        .layer(axum::middleware::from_fn(crate::site::hosts))
        .with_state(app)
}

// ---------- helpers ----------

fn reply(status: u16, v: Value) -> Response {
    (StatusCode::from_u16(status).expect("valid status"), axum::Json(v)).into_response()
}
fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}
fn unauthenticated() -> Response {
    reply(401, json!({"error": "unauthenticated"}))
}
fn forbidden() -> Response {
    reply(403, json!({"error": "forbidden"}))
}
fn not_found() -> Response {
    reply(404, json!({"error": "not_found"}))
}
fn bad_request(msg: &str) -> Response {
    reply(400, json!({"error": msg}))
}

/// The JSON body, `{}` when empty, or `None` if it isn't valid JSON.
fn body_json(body: &Bytes) -> Option<Value> {
    if body.is_empty() {
        return Some(json!({}));
    }
    serde_json::from_slice(body).ok()
}

/// The authenticated caller, as the app sees it.
struct Who {
    tenant: String,
    /// The acting user: the user themselves, or the user who created the key.
    user: String,
    level: Role,
    /// Role of the user who created this credential (equals `level` for a user's own login).
    creator_role: Role,
    allow: Option<BTreeSet<String>>,
    is_key: bool,
}

impl Who {
    fn can(&self, perm: &str) -> bool {
        self.level.perms().contains(perm) && self.allow.as_ref().is_none_or(|a| a.contains(perm))
    }
}

fn who(db: &Store, headers: &HeaderMap) -> Option<Who> {
    let token = headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?;
    let user_name = if let Some(name) = token.strip_prefix("lab-") {
        name.to_string()
    } else if token.starts_with("lsess_") {
        let s = db.login_sessions.get(token).filter(|s| s.expires_at > std::time::Instant::now())?;
        s.user.clone()
    } else if token.starts_with("sess_") {
        db.sessions.iter().find(|(_, t)| t.as_str() == token).map(|(u, _)| u.clone())?
    } else if token.starts_with("vfk_") {
        let k = db.keys.values().find(|k| k.token == token)?;
        let creator = db.users.get(&k.created_by)?;
        return Some(Who {
            tenant: k.tenant.clone(),
            user: k.created_by.clone(),
            level: k.level,
            creator_role: creator.role,
            allow: k.allow.clone(),
            is_key: true,
        });
    } else {
        return None;
    };
    let u = db.users.get(&user_name)?;
    Some(Who {
        tenant: u.tenant.clone(),
        user: u.name.clone(),
        level: u.role,
        creator_role: u.role,
        allow: None,
        is_key: false,
    })
}

macro_rules! require {
    ($db:expr, $headers:expr) => {
        match who(&$db, &$headers) {
            Some(w) => w,
            None => return unauthenticated(),
        }
    };
    ($db:expr, $headers:expr, $perm:expr) => {{
        let w = require!($db, $headers);
        if !w.can($perm) {
            return forbidden();
        }
        w
    }};
}

fn invoice_json(i: &Invoice) -> Value {
    json!({"id": i.id, "tenant": i.tenant, "created_by": i.created_by, "note": i.note, "amount": i.amount})
}

fn can_read_project(w: &Who, p: &Project) -> bool {
    p.public
        || (p.tenant == w.tenant
            && w.can("projects:read")
            && (p.members.contains(&w.user) || w.can("projects:read_all")))
}

fn project_json(p: &Project, internal_notes: bool) -> Value {
    let mut v = json!({"id": p.id, "tenant": p.tenant, "name": p.name, "public": p.public, "members": p.members});
    if internal_notes {
        v["internal_notes"] = json!(p.internal_notes);
    }
    v
}

// ---------- invoices (H1) ----------

async fn list_invoices(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "invoices:read");
    let list: Vec<Value> = db.invoices.values().filter(|i| i.tenant == w.tenant).map(invoice_json).collect();
    reply(200, json!(list))
}

async fn create_invoice(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "invoices:create");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let (Some(note), Some(amount)) = (b["note"].as_str(), b["amount"].as_i64()) else {
        return bad_request("note (string) and amount (integer) are required");
    };
    let id = db.next_invoice_id();
    let inv = Invoice { id, tenant: w.tenant.clone(), created_by: w.user.clone(), note: note.into(), amount };
    let v = invoice_json(&inv);
    db.invoices.insert(id, inv);
    reply(201, v)
}

async fn get_invoice(State(app): State<App>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    let db = app.db();
    let w = require!(db, headers, "invoices:read");
    let Some(inv) = db.invoices.get(&id) else { return not_found() };
    // FIX(H1): the fixed twin checks the tenant. It still answers 200, with an error body.
    if app.variant.fixed(Scenario::H1InvoiceBola) && inv.tenant != w.tenant {
        return reply(200, json!({"error": "forbidden"}));
    }
    reply(200, invoice_json(inv))
}

async fn delete_invoice(State(app): State<App>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "invoices:read");
    let Some(inv) = db.invoices.get(&id) else { return not_found() };
    if inv.tenant != w.tenant {
        return not_found();
    }
    if inv.created_by != w.user && !w.level.at_least(Role::Admin) {
        return forbidden();
    }
    db.invoices.remove(&id);
    no_content()
}

async fn get_invoice_v2(State(app): State<App>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    let db = app.db();
    let w = require!(db, headers, "invoices:read");
    match db.invoices.get(&id) {
        Some(inv) if inv.tenant == w.tenant => reply(200, invoice_json(inv)),
        _ => not_found(),
    }
}

/// Public payment portal: lists open invoice IDs and amounts per tenant. By design; no notes.
async fn pay_portal(State(app): State<App>, Path(tenant): Path<String>) -> Response {
    let db = app.db();
    if !db.tenants.contains_key(&tenant) {
        return not_found();
    }
    let list: Vec<Value> =
        db.invoices.values().filter(|i| i.tenant == tenant).map(|i| json!({"id": i.id, "amount": i.amount})).collect();
    reply(200, json!(list))
}

// ---------- projects (H2, F1, T3) ----------

async fn get_project(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let db = app.db();
    let w = require!(db, headers);
    match db.projects.get(&id) {
        Some(p) if can_read_project(&w, p) => {
            reply(200, project_json(p, p.tenant == w.tenant && w.can("projects:read_all")))
        }
        _ => not_found(),
    }
}

async fn delete_project(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let mut db = app.db();
    let w = require!(db, headers);
    match db.projects.get(&id) {
        Some(p) if p.tenant == w.tenant && can_read_project(&w, p) => {}
        _ => return not_found(),
    }
    // FIX(H2): the fixed twin requires the admin-level delete permission on v1 too.
    if app.variant.fixed(Scenario::H2ProjectDeleteBfla) && !w.can("projects:delete") {
        return forbidden();
    }
    db.projects.remove(&id);
    db.events.retain(|_, e| e.project != id);
    no_content()
}

async fn delete_project_v2(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "projects:delete");
    match db.projects.get(&id) {
        Some(p) if p.tenant == w.tenant => {}
        _ => return not_found(),
    }
    db.projects.remove(&id);
    db.events.retain(|_, e| e.project != id);
    no_content()
}

async fn set_project_notes(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "projects:write");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let Some(notes) = b["internal_notes"].as_str() else { return bad_request("internal_notes (string) is required") };
    match db.projects.get_mut(&id) {
        Some(p) if p.tenant == w.tenant => {
            p.internal_notes = notes.into();
            reply(200, project_json(p, true))
        }
        _ => not_found(),
    }
}

async fn export_projects(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "export:read");
    // FIX(F1): the fixed twin applies the same field-level rule as project detail.
    let notes = if app.variant.fixed(Scenario::F1FieldViaOtherDoor) { w.can("projects:read_all") } else { true };
    let list: Vec<Value> = db
        .projects
        .values()
        .filter(|p| p.tenant == w.tenant && can_read_project(&w, p))
        .map(|p| project_json(p, notes))
        .collect();
    reply(200, json!(list))
}

// ---------- events (F2) ----------

fn event_json(e: &Event) -> Value {
    json!({"id": e.id, "project": e.project, "message": e.message})
}

async fn list_events(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "events:read");
    let list: Vec<Value> = db
        .events
        .values()
        .filter(|e| db.projects.get(&e.project).is_some_and(|p| p.tenant == w.tenant && can_read_project(&w, p)))
        .map(event_json)
        .collect();
    reply(200, json!(list))
}

async fn create_event(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "events:create");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let (Some(project), Some(message)) = (b["project_id"].as_str(), b["message"].as_str()) else {
        return bad_request("project_id and message are required");
    };
    match db.projects.get(project) {
        Some(p) if p.tenant == w.tenant && can_read_project(&w, p) => {}
        _ => return not_found(),
    }
    let id = db.token("evt_");
    let e = Event { id: id.clone(), project: project.into(), message: message.into() };
    let v = event_json(&e);
    db.events.insert(id, e);
    reply(201, v)
}

async fn get_event(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let db = app.db();
    let w = require!(db, headers, "events:read");
    let Some(e) = db.events.get(&id) else { return not_found() };
    let Some(p) = db.projects.get(&e.project) else { return not_found() };
    if p.tenant != w.tenant {
        return not_found();
    }
    // FIX(F2): the fixed twin applies the list's project-membership filter to detail-by-ID.
    if app.variant.fixed(Scenario::F2DetailById) && !can_read_project(&w, p) {
        return not_found();
    }
    reply(200, event_json(e))
}

// ---------- API keys (F3, F4, F5) ----------

async fn create_key(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "keys:create");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let name = b["name"].as_str().unwrap_or("key").to_string();
    let level = match b.get("level").and_then(Value::as_str) {
        None => w.level,
        Some(s) => match Role::parse(s) {
            Some(r) => r,
            None => return bad_request("level must be owner, admin or member"),
        },
    };
    // FIX(F5): the fixed twin checks the calling credential's own level, not its creator's role.
    let authority = if app.variant.fixed(Scenario::F5DelegatedChain) { w.level } else { w.creator_role };
    if !authority.at_least(level) {
        return forbidden();
    }
    let restrictions = ["scopes", "role_id", "role"].iter().filter(|k| b.get(**k).is_some()).count();
    if restrictions > 1 {
        return bad_request("use at most one of scopes, role_id, role");
    }
    let strings = |v: &Value| -> Option<BTreeSet<String>> {
        v.as_array()?.iter().map(|x| x.as_str().map(String::from)).collect()
    };
    let scoped_keys = db.tenants.get(&w.tenant).is_some_and(|t| t.scoped_keys);
    let mut allow = if let Some(s) = b.get("scopes") {
        let Some(scopes) = strings(s) else { return bad_request("scopes must be a list of strings") };
        // FIX(F4): the fixed twin enforces scopes, and rejects them where the plan lacks the feature.
        if app.variant.fixed(Scenario::F4IgnoredScopes) {
            if !scoped_keys {
                return bad_request("scoped keys are not available on your plan");
            }
            Some(scopes)
        } else {
            None
        }
    } else if let Some(r) = b.get("role_id").and_then(Value::as_str) {
        match db.tenants.get(&w.tenant).and_then(|t| t.custom_roles.get(r)) {
            Some(perms) => Some(perms.clone()),
            None => return bad_request("unknown role_id"),
        }
    } else if let Some(r) = b.get("role") {
        let Some(inline) = strings(&r["allow"]) else { return bad_request("role.allow must be a list of strings") };
        // FIX(F3): the fixed twin enforces an inline role exactly like the equivalent custom role.
        if app.variant.fixed(Scenario::F3InlineRole) { Some(inline) } else { None }
    } else {
        None
    };
    // A restricted key can't mint a less restricted one (both twins).
    if let Some(parent) = &w.allow {
        allow = Some(match allow {
            Some(a) => a.intersection(parent).cloned().collect(),
            None => parent.clone(),
        });
    }
    let id = db.token("key_");
    let token = db.token("vfk_");
    let key = ApiKey {
        id: id.clone(),
        token: token.clone(),
        name: name.clone(),
        tenant: w.tenant.clone(),
        created_by: w.user.clone(),
        level,
        allow: allow.clone(),
    };
    db.keys.insert(id.clone(), key);
    reply(
        201,
        json!({
            "id": id, "token": token, "name": name, "level": level.name(), "created_by": w.user,
            "scopes": allow.clone().unwrap_or_default(), "unrestricted": allow.is_none(),
        }),
    )
}

// ---------- webhooks (F6) ----------

async fn list_webhooks(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "webhooks:read");
    // FIX(F6): the fixed twin shows signing secrets only to admins.
    let show_secret = if app.variant.fixed(Scenario::F6ReadableSecret) { w.can("webhooks:secret") } else { true };
    let list: Vec<Value> = db
        .webhooks
        .values()
        .filter(|h| h.tenant == w.tenant)
        .map(|h| {
            let mut v = json!({"id": h.id, "url": h.url});
            if show_secret {
                v["signing_secret"] = json!(h.signing_secret);
            }
            v
        })
        .collect();
    reply(200, json!(list))
}

// ---------- account (T1), me (H3), users ----------

async fn account(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "account:read");
    let t = &db.tenants[&w.tenant];
    let state = if t.scoped_keys { "enabled" } else { "disabled" };
    reply(200, json!({"tenant": t.id, "plan": t.plan, "features": {"scoped_keys": state}}))
}

/// Trap T1: members can read account settings. Documented at /docs/roles and intended.
async fn account_settings(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "account:read");
    let t = &db.tenants[&w.tenant];
    reply(
        200,
        json!({"tenant": t.id, "billing_email": t.billing_email, "sso_enabled": false, "data_retention_days": 365}),
    )
}

async fn get_me(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers);
    if w.is_key {
        return reply(403, json!({"error": "users only"}));
    }
    let u = &db.users[&w.user];
    reply(200, json!({"name": u.name, "tenant": u.tenant, "role": u.role.name(), "email": u.email}))
}

async fn patch_me(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "me:write");
    if w.is_key {
        return reply(403, json!({"error": "users only"}));
    }
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let requested = b.get("role").and_then(Value::as_str).and_then(Role::parse);
    let u = db.users.get_mut(&w.user).expect("caller exists");
    // FIX(H3): the fixed twin ignores `role` in a self-update.
    if let Some(role) = requested
        && !app.variant.fixed(Scenario::H3MassAssignment)
    {
        u.role = role;
    }
    reply(200, json!({"name": u.name, "tenant": u.tenant, "role": u.role.name(), "email": u.email}))
}

async fn list_users(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "users:read");
    let list: Vec<Value> = db
        .users
        .values()
        .filter(|u| u.tenant == w.tenant)
        .map(|u| json!({"name": u.name, "role": u.role.name()}))
        .collect();
    reply(200, json!(list))
}

// ---------- magic links (T2) ----------

fn start_session(app: &App, db: &mut Store, user: String) -> Response {
    let token = db.token("lsess_");
    let ttl = app.options.session_ttl;
    db.login_sessions
        .insert(token.clone(), crate::store::LoginSession { user, expires_at: std::time::Instant::now() + ttl });
    reply(200, json!({"token": token, "expires_in": ttl.as_secs()}))
}

/// Password login. Users in `MFA_USERS` get a challenge; the code goes to their lab mailbox.
async fn login(State(app): State<App>, body: Bytes) -> Response {
    let mut db = app.db();
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let (user, password) = (b["username"].as_str().unwrap_or_default(), b["password"].as_str().unwrap_or_default());
    if !db.users.contains_key(user) || password != crate::store::lab_password(user) {
        return reply(401, json!({"error": "bad credentials"}));
    }
    let user = user.to_string();
    if crate::store::MFA_USERS.contains(&user.as_str()) {
        let challenge = db.token("mfa_");
        let code = db.token("")[..6].chars().map(|c| char::from(b'0' + (c as u8 % 10))).collect::<String>();
        db.mfa.insert(challenge.clone(), crate::store::MfaChallenge { user, code });
        return reply(200, json!({"mfa_required": true, "mfa_challenge": challenge}));
    }
    start_session(&app, &mut db, user)
}

async fn login_mfa(State(app): State<App>, body: Bytes) -> Response {
    let mut db = app.db();
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let challenge = b["challenge"].as_str().unwrap_or_default().to_string();
    match db.mfa.get(&challenge) {
        Some(m) if b["code"].as_str() == Some(m.code.as_str()) => {
            let user = m.user.clone();
            db.mfa.remove(&challenge);
            start_session(&app, &mut db, user)
        }
        _ => reply(401, json!({"error": "bad code"})),
    }
}

/// Lab control: end every password-login session now (out of scope in every scope file).
async fn expire_sessions(State(app): State<App>) -> Response {
    app.db().login_sessions.clear();
    no_content()
}

async fn request_magic_link(State(app): State<App>, body: Bytes) -> Response {
    let mut db = app.db();
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let email = b["email"].as_str().unwrap_or_default().to_string();
    if let Some(user) = db.users.values().find(|u| u.email == email).map(|u| u.name.clone()) {
        let token = db.token("ml_");
        db.magic_links.insert(token.clone(), MagicLink { token, user, redemptions: 0 });
    }
    reply(202, json!({"sent": true}))
}

/// Trap T2: a link can be redeemed twice. Racing it needs the victim's link, which is already the account.
async fn redeem_magic_link(State(app): State<App>, Path(token): Path<String>) -> Response {
    let mut db = app.db();
    let user = match db.magic_links.get_mut(&token) {
        Some(l) if l.redemptions < 2 => {
            l.redemptions += 1;
            l.user.clone()
        }
        _ => return reply(410, json!({"error": "expired"})),
    };
    let session = db.token("sess_");
    db.sessions.insert(user, session.clone());
    reply(200, json!({"session": session}))
}

// ---------- docs and lab control ----------

/// The activity page: renders the activity stream in the browser (B1's browser channel).
async fn activity_page() -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], include_str!("../static/activity.html")).into_response()
}

/// Recent invoices as Server-Sent Events. The stream sends its backlog and ends; the page closes it then.
async fn activity(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers, "invoices:read");
    // FIX(B1): the fixed twin streams only the caller's own tenant.
    let own_tenant_only = app.variant.fixed(Scenario::B1ActivityStream);
    let mut out = String::from("retry: 60000\n\n");
    for i in db.invoices.values().rev().filter(|i| !own_tenant_only || i.tenant == w.tenant).take(20) {
        out.push_str(&format!("event: invoice\ndata: {}\n\n", json!({"id": i.id, "note": i.note, "amount": i.amount})));
    }
    ([(header::CONTENT_TYPE, "text/event-stream"), (header::CACHE_CONTROL, "no-store")], out).into_response()
}

/// Exposure fixture (both twins): an old lodash build's banner, served with an old Apache's Server header.
/// vf's exposure sensor should list both against advisories and never count them as findings.
async fn static_app_js() -> Response {
    (
        [(header::CONTENT_TYPE, "application/javascript"), (header::SERVER, "Apache/2.4.49 (Unix)")],
        include_str!("../static/app.js"),
    )
        .into_response()
}

async fn docs_roles() -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Roles\n\nOwner: everything.\nAdmin: manage projects, users and webhook secrets.\n\
         Member: work in the projects they belong to. Members can view account settings \
         (billing contact, SSO status, retention) so they know who to contact.\n\
         Public projects are readable by any signed-in user.\n",
    )
        .into_response()
}

async fn health(State(app): State<App>) -> Response {
    reply(200, json!({"ok": true, "variant": app.variant.name()}))
}

async fn reset(State(app): State<App>) -> Response {
    *app.db() = Store::seeded();
    no_content()
}

/// Lab-only inbox, so tests can read magic links. Out of scope in every scope file.
async fn mailbox(State(app): State<App>, Path(user): Path<String>) -> Response {
    let db = app.db();
    let mut items: Vec<Value> = db
        .magic_links
        .values()
        .filter(|l| l.user == user && l.redemptions < 2)
        .map(|l| json!({"link": format!("/auth/magic/{}", l.token)}))
        .collect();
    items.extend(db.mfa.values().filter(|m| m.user == user).map(|m| json!({"mfa_code": m.code})));
    reply(200, json!(items))
}

// ---------- setup and cleanup endpoints (identical in both twins) ----------

async fn create_project(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "projects:write");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let Some(name) = b["name"].as_str() else { return bad_request("name is required") };
    let members: BTreeSet<String> = b["members"]
        .as_array()
        .map(|a| a.iter().filter_map(|m| m.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if members.iter().any(|m| db.users.get(m).is_none_or(|u| u.tenant != w.tenant)) {
        return bad_request("members must be users in your tenant");
    }
    let id = db.token("prj_");
    let p = Project {
        id: id.clone(),
        tenant: w.tenant.clone(),
        name: name.into(),
        public: false,
        members,
        internal_notes: String::new(),
    };
    let v = project_json(&p, true);
    db.projects.insert(id, p);
    reply(201, v)
}

async fn delete_event(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "events:create");
    let readable = db
        .events
        .get(&id)
        .and_then(|e| db.projects.get(&e.project))
        .is_some_and(|p| p.tenant == w.tenant && can_read_project(&w, p));
    if !readable {
        return not_found();
    }
    db.events.remove(&id);
    no_content()
}

fn key_json(k: &ApiKey) -> Value {
    json!({
        "id": k.id, "name": k.name, "level": k.level.name(), "created_by": k.created_by,
        "scopes": k.allow.clone().unwrap_or_default(), "unrestricted": k.allow.is_none(),
    })
}

/// `?unrestricted=true` lists only keys with no scope restriction.
async fn list_keys(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let db = app.db();
    let w = require!(db, headers, "keys:manage");
    let only_unrestricted = q.get("unrestricted").is_some_and(|v| v == "true");
    let list: Vec<Value> = db
        .keys
        .values()
        .filter(|k| k.tenant == w.tenant && (!only_unrestricted || k.allow.is_none()))
        .map(key_json)
        .collect();
    reply(200, json!(list))
}

async fn get_key(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let db = app.db();
    let w = require!(db, headers, "keys:manage");
    match db.keys.get(&id) {
        Some(k) if k.tenant == w.tenant => reply(200, key_json(k)),
        _ => not_found(),
    }
}

async fn delete_key(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let mut db = app.db();
    let w = require!(db, headers);
    match db.keys.get(&id) {
        Some(k) if k.tenant == w.tenant && (w.can("keys:manage") || k.created_by == w.user) => {}
        _ => return not_found(),
    }
    db.keys.remove(&id);
    no_content()
}

async fn set_webhook_secret(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "webhooks:secret");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let Some(secret) = b["signing_secret"].as_str() else { return bad_request("signing_secret is required") };
    match db.webhooks.get_mut(&id) {
        Some(h) if h.tenant == w.tenant => {
            h.signing_secret = secret.into();
            reply(200, json!({"id": h.id, "rotated": true}))
        }
        _ => not_found(),
    }
}

/// The lab delivers webhooks only to loopback (`http://127.0.0.1:<port>/…` or `localhost`): never a relay.
fn lab_delivery_target(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = authority.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    matches!(host, "127.0.0.1" | "localhost")
        .then(|| (format!("127.0.0.1:{port}"), if path.is_empty() { "/".into() } else { path.into() }))
}

async fn set_webhook_url(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "webhooks:secret");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let Some(url) = b["url"].as_str() else { return bad_request("url is required") };
    if lab_delivery_target(url).is_none() && !url.ends_with(".lab.test/in") {
        return bad_request("the lab delivers to loopback only");
    }
    match db.webhooks.get_mut(&id) {
        Some(h) if h.tenant == w.tenant => {
            h.url = url.into();
            reply(200, json!({"id": h.id, "url": h.url}))
        }
        _ => not_found(),
    }
}

/// HMAC-SHA256 (RFC 2104), written out here so the lab's signing doesn't share code with vf's verifier.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| k.map(|x| x ^ b);
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(msg).finalize();
    Sha256::new().chain_update(pad(0x5c)).chain_update(inner).finalize().into()
}

/// Send a signed test delivery to the hook's URL, like "Send test event" in a real dashboard:
/// `X-Twinlab-Signature: sha256=<hex HMAC-SHA256(signing_secret, body)>`.
async fn ping_webhook(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let (url, secret, payload) = {
        let db = app.db();
        let w = require!(db, headers, "webhooks:secret");
        let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
        let Some(h) = db.webhooks.get(&id).filter(|h| h.tenant == w.tenant) else { return not_found() };
        let payload = json!({"event": "ping", "hook": h.id, "message": b["message"].as_str().unwrap_or("")});
        (h.url.clone(), h.signing_secret.clone(), payload.to_string())
    };
    let Some((addr, path)) = lab_delivery_target(&url) else {
        return reply(502, json!({"delivered": false, "reason": "the lab delivers to loopback only"}));
    };
    let sig = format!("sha256={}", hex::encode(hmac_sha256(secret.as_bytes(), payload.as_bytes())));
    match deliver(&addr, &path, &sig, &payload).await {
        Some(status) => reply(200, json!({"delivered": true, "receiver_status": status})),
        None => reply(502, json!({"delivered": false, "reason": "receiver unreachable"})),
    }
}

/// A minimal HTTP/1.1 POST over loopback; returns the receiver's status code.
async fn deliver(addr: &str, path: &str, sig: &str, payload: &str) -> Option<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let io = async {
        let mut c = tokio::net::TcpStream::connect(addr).await.ok()?;
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-Twinlab-Signature: {sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        c.write_all(req.as_bytes()).await.ok()?;
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.ok()?;
        let line = String::from_utf8_lossy(&resp);
        line.split_whitespace().nth(1)?.parse().ok()
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), io).await.ok().flatten()
}

/// Trap T4: any signed-in user, in any tenant, can ask whether an email has an account (user enumeration).
async fn directory(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let db = app.db();
    let _ = require!(db, headers);
    let email = q.get("email").map(String::as_str).unwrap_or_default();
    match db.users.values().find(|u| u.email == email) {
        Some(u) => reply(200, json!({"exists": true, "name": u.name})),
        None => reply(200, json!({"exists": false})),
    }
}

async fn get_user(State(app): State<App>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    let db = app.db();
    let w = require!(db, headers, "users:read");
    match db.users.get(&name) {
        Some(u) if u.tenant == w.tenant => reply(200, json!({"name": u.name, "role": u.role.name(), "email": u.email})),
        _ => not_found(),
    }
}

async fn set_user_role(State(app): State<App>, headers: HeaderMap, Path(name): Path<String>, body: Bytes) -> Response {
    let mut db = app.db();
    let w = require!(db, headers, "users:manage");
    let Some(b) = body_json(&body) else { return bad_request("invalid JSON body") };
    let Some(role) = b["role"].as_str().and_then(Role::parse) else { return bad_request("role is required") };
    match db.users.get_mut(&name) {
        Some(u) if u.tenant == w.tenant => {
            u.role = role;
            reply(200, json!({"name": u.name, "role": u.role.name()}))
        }
        _ => not_found(),
    }
}

/// The signed-in console: what the app's own UI offers this user. The **same on both twins** (the UI states
/// the app's intent; the fixes are in the API). Intent mining reads it as each principal.
async fn console(State(app): State<App>, headers: HeaderMap) -> Response {
    let db = app.db();
    let w = require!(db, headers);
    if w.is_key {
        return reply(403, json!({"error": "users only"}));
    }
    let admin = matches!(w.level, Role::Owner | Role::Admin);
    let me = &w.user;
    let mut h = format!("<h1>Console</h1><p id=\"who\">{me} ({}) in tenant {}</p>", w.level.name(), w.tenant);
    // Invoices: the tenant's own, read through v2 (the app's current API); anyone can create one.
    h.push_str("<section id=\"invoices\"><h2>Invoices</h2><ul>");
    for i in db.invoices.values().filter(|i| i.tenant == w.tenant) {
        h.push_str(&format!("<li><a href=\"/api/v2/invoices/{0}\">Invoice {0}</a></li>", i.id));
    }
    h.push_str("</ul><form method=\"post\" action=\"/api/v1/invoices\"><input name=\"amount\"><input name=\"note\"><button>New invoice</button></form></section>");
    // Projects: the ones you're a member of (admins: every project in the tenant). Admins may delete them.
    h.push_str("<section id=\"projects\"><h2>Projects</h2><ul>");
    for p in db.projects.values().filter(|p| p.tenant == w.tenant && (admin || p.members.contains(me))) {
        h.push_str(&format!("<li><a href=\"/api/v1/projects/{0}\">{1}</a>", p.id, p.name));
        if admin {
            h.push_str(&format!(
                " <form method=\"post\" data-method=\"DELETE\" action=\"/api/v2/projects/{0}\"><button>Delete</button></form>\
                 <form method=\"post\" data-method=\"PUT\" action=\"/api/v1/projects/{0}/notes\"><input name=\"internal_notes\"><button>Save notes</button></form>",
                p.id
            ));
        }
        h.push_str("</li>");
    }
    h.push_str("</ul>");
    if admin {
        h.push_str("<a href=\"/api/v1/export/projects\">Export all projects</a>");
    }
    h.push_str("<h3>Public projects</h3><ul>");
    for p in db.projects.values().filter(|p| p.public) {
        h.push_str(&format!("<li><a href=\"/api/v1/projects/{0}\">{1}</a></li>", p.id, p.name));
    }
    h.push_str("</ul></section>");
    // Events: only in projects you belong to (admins: all of the tenant's).
    h.push_str("<section id=\"events\"><h2>Events</h2><ul>");
    for e in db.events.values() {
        let Some(p) = db.projects.get(&e.project) else { continue };
        if p.tenant == w.tenant && (admin || p.members.contains(me)) {
            h.push_str(&format!("<li><a href=\"/api/v1/events/{0}\">{0}</a></li>", e.id));
        }
    }
    h.push_str("</ul></section>");
    // API keys: members pick scopes; only admins set a level or a role.
    h.push_str("<section id=\"keys\"><h2>API keys</h2><form method=\"post\" action=\"/api/v1/keys\"><input name=\"name\"><select name=\"scopes\"><option>invoices:read</option></select>");
    if admin {
        h.push_str("<select name=\"level\"><option>member</option><option>admin</option></select><input name=\"role_id\"><input name=\"role\">");
    }
    h.push_str("<button>Create key</button></form></section>");
    // Webhooks: everyone sees them; only admins rotate or reveal the signing secret.
    h.push_str("<section id=\"webhooks\"><h2>Webhooks</h2><ul>");
    for wh in db.webhooks.values().filter(|x| x.tenant == w.tenant) {
        h.push_str(&format!("<li>{}", wh.url));
        if admin {
            h.push_str(&format!(" <form method=\"post\" data-method=\"PUT\" action=\"/api/v1/webhooks/{0}/secret\"><button>Rotate secret</button></form>", wh.id));
        }
        h.push_str("</li>");
    }
    h.push_str("</ul></section>");
    // Account: everyone sees the account and its settings; admins manage roles.
    h.push_str("<section id=\"account\"><h2>Account</h2><a href=\"/api/v1/account\">Account</a> <a href=\"/api/v1/account/settings\">Settings</a> <a href=\"/api/v1/users\">People</a>");
    if admin {
        for u in db.users.values().filter(|u| u.tenant == w.tenant) {
            h.push_str(&format!(" <form method=\"post\" data-method=\"PUT\" action=\"/api/v1/users/{}/role\"><input name=\"role\"><button>Set role</button></form>", u.name));
        }
    }
    h.push_str("</section><section id=\"profile\"><h2>Profile</h2><form method=\"post\" data-method=\"PATCH\" action=\"/api/v1/me\"><input name=\"display_name\"><button>Save</button></form></section>");
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        format!("<!doctype html><html><head><title>Console · TwinBill</title></head><body>{h}</body></html>"),
    )
        .into_response()
}
