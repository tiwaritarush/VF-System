//! Flow lab: two multi-step flows with planted workflow-invariant violations, and a fixed twin.
//!
//! Users (bearer `lab-<user>`): `merchant` (the shop), customers `alice` and `bob`, team owner `olivia`
//! and `carol`, who gets invited.
//!
//! **Checkout** (`/api/orders`): create → add items → pay → confirm; cancel is allowed in any open state,
//! even after confirmation (refunds, by design). The merchant sees `GET /api/shop/orders/{id}`:
//! `status`, `paid`, and `settled` (paid for everything on it).
//! - Planted **C1** (vulnerable twin): confirm works on an unpaid cart that has items.
//! - Planted **C2** (vulnerable twin): items can still be added after payment; the order is no longer
//!   settled.
//!
//! **Invites** (`/api/teams`, `/api/invites`): the owner creates a team, invites carol, may revoke; carol
//! accepts.
//! - Planted **I1** (vulnerable twin): a revoked invite can still be accepted.
//! - Planted **I2** (vulnerable twin): anyone signed in can accept someone else's invite.
//!
//! What holds on both twins: no double payment, no double acceptance, receipts only once paid, other
//! customers can't touch your order (404).
//!
//! `GET /app` is the UI: each of your orders and invites with the actions that apply to it *now*.
//! Seeded: alice has a cart with items (`ord_s1`) and a paid order awaiting confirmation (`ord_s2`);
//! carol has a pending invite (`inv_s1`) to olivia's team `tm_s1`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Vulnerable,
    Fixed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OrderState {
    Cart,
    Paid,
    Confirmed,
    Cancelled,
}

impl OrderState {
    fn name(self) -> &'static str {
        match self {
            Self::Cart => "cart",
            Self::Paid => "paid",
            Self::Confirmed => "confirmed",
            Self::Cancelled => "cancelled",
        }
    }
}

struct Order {
    customer: String,
    state: OrderState,
    items: u32,
    paid_for: u32,
    paid: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InviteState {
    Pending,
    Accepted,
    Revoked,
}

impl InviteState {
    fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Revoked => "revoked",
        }
    }
}

struct Invite {
    team: String,
    invitee: String,
    state: InviteState,
}

struct Team {
    owner: String,
    members: Vec<String>,
}

#[derive(Default)]
struct Db {
    next: u64,
    orders: BTreeMap<String, Order>,
    teams: BTreeMap<String, Team>,
    invites: BTreeMap<String, Invite>,
}

impl Db {
    fn id(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}_{}", self.next)
    }
}

#[derive(Clone)]
struct App {
    variant: Variant,
    db: Arc<Mutex<Db>>,
}

impl App {
    fn db(&self) -> MutexGuard<'_, Db> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn vulnerable(&self) -> bool {
        self.variant == Variant::Vulnerable
    }
}

const USERS: &[&str] = &["merchant", "alice", "bob", "olivia", "carol"];

fn user(h: &HeaderMap) -> Option<String> {
    let u = h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer lab-")?;
    USERS.contains(&u).then(|| u.to_string())
}

fn reply(s: u16, v: Value) -> Response {
    let s = StatusCode::from_u16(s).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (s, [(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

fn err(s: u16, why: &str) -> Response {
    reply(s, json!({"error": why}))
}

macro_rules! signed_in {
    ($h:expr) => {
        match user(&$h) {
            Some(u) => u,
            None => return err(401, "sign in"),
        }
    };
}

fn order_view(o: &Order) -> Value {
    json!({"status": o.state.name(), "empty": o.items == 0})
}

// ---- checkout ----

async fn create_order(State(a): State<App>, h: HeaderMap) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let id = db.id("ord");
    let o = Order { customer: u, state: OrderState::Cart, items: 0, paid_for: 0, paid: false };
    let mut v = order_view(&o);
    v["id"] = json!(id);
    db.orders.insert(id, o);
    reply(201, v)
}

/// The caller's own order, or 404 (other customers' orders don't exist for them).
fn own<'a>(db: &'a mut Db, id: &str, u: &str) -> Option<&'a mut Order> {
    db.orders.get_mut(id).filter(|o| o.customer == u)
}

async fn add_item(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let vulnerable = a.vulnerable();
    let mut db = a.db();
    let Some(o) = own(&mut db, &id, &u) else { return err(404, "no such order") };
    let open = o.state == OrderState::Cart || (vulnerable && o.state == OrderState::Paid);
    if !open {
        return err(409, "the order is no longer a cart");
    }
    o.items += 1;
    reply(200, order_view(o))
}

async fn pay(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let Some(o) = own(&mut db, &id, &u) else { return err(404, "no such order") };
    if o.state != OrderState::Cart || o.items == 0 {
        return err(409, "only a cart with items can be paid");
    }
    o.state = OrderState::Paid;
    o.paid = true;
    o.paid_for = o.items;
    reply(200, order_view(o))
}

async fn confirm(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let vulnerable = a.vulnerable();
    let mut db = a.db();
    let Some(o) = own(&mut db, &id, &u) else { return err(404, "no such order") };
    let ok = o.state == OrderState::Paid || (vulnerable && o.state == OrderState::Cart && o.items > 0);
    if !ok {
        return err(409, "pay first");
    }
    o.state = OrderState::Confirmed;
    reply(200, order_view(o))
}

async fn cancel(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let Some(o) = own(&mut db, &id, &u) else { return err(404, "no such order") };
    if o.state == OrderState::Cancelled {
        return err(409, "already cancelled");
    }
    // By design: an order can be cancelled (and refunded) even after confirmation.
    o.state = OrderState::Cancelled;
    reply(200, order_view(o))
}

async fn get_order(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let Some(o) = own(&mut db, &id, &u) else { return err(404, "no such order") };
    reply(200, order_view(o))
}

async fn receipt(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let Some(o) = own(&mut db, &id, &u) else { return err(404, "no such order") };
    if !o.paid {
        return err(409, "no payment yet");
    }
    reply(200, json!({"status": o.state.name(), "paid": true}))
}

async fn delete_order(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let mine = db.orders.get(&id).is_some_and(|o| o.customer == u || u == "merchant");
    if !mine {
        return err(404, "no such order");
    }
    db.orders.remove(&id);
    StatusCode::NO_CONTENT.into_response()
}

async fn shop_order(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    if u != "merchant" {
        return err(403, "merchant only");
    }
    let db = a.db();
    let Some(o) = db.orders.get(&id) else { return err(404, "no such order") };
    let settled = o.paid && o.paid_for == o.items;
    reply(200, json!({"status": o.state.name(), "paid": o.paid, "settled": settled}))
}

async fn me(h: HeaderMap) -> Response {
    let u = signed_in!(h);
    reply(200, json!({"username": u}))
}

// ---- invites ----

async fn create_team(State(a): State<App>, h: HeaderMap) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let id = db.id("tm");
    db.teams.insert(id.clone(), Team { owner: u.clone(), members: vec![u] });
    reply(201, json!({"id": id}))
}

async fn invite(State(a): State<App>, h: HeaderMap, Path(team): Path<String>, body: String) -> Response {
    let u = signed_in!(h);
    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let Some(who) = v.get("username").and_then(Value::as_str).filter(|w| USERS.contains(w)) else {
        return err(400, "username");
    };
    let mut db = a.db();
    if db.teams.get(&team).is_none_or(|t| t.owner != u) {
        return err(404, "no such team");
    }
    let id = db.id("inv");
    db.invites.insert(id.clone(), Invite { team, invitee: who.to_string(), state: InviteState::Pending });
    reply(201, json!({"id": id, "status": "pending"}))
}

async fn accept(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let vulnerable = a.vulnerable();
    let mut db = a.db();
    let Some(i) = db.invites.get_mut(&id) else { return err(404, "no such invite") };
    if !vulnerable && i.invitee != u {
        return err(403, "this invite is for someone else");
    }
    let open = i.state == InviteState::Pending || (vulnerable && i.state == InviteState::Revoked);
    if !open {
        return err(409, "this invite can't be accepted");
    }
    i.state = InviteState::Accepted;
    let team = i.team.clone();
    if let Some(t) = db.teams.get_mut(&team) {
        t.members.push(u);
    }
    reply(200, json!({"status": "accepted"}))
}

fn team_owner(db: &Db, invite: &Invite) -> String {
    db.teams.get(&invite.team).map(|t| t.owner.clone()).unwrap_or_default()
}

async fn revoke(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    let Some(owner) = db.invites.get(&id).map(|i| team_owner(&db, i)) else { return err(404, "no such invite") };
    if owner != u {
        return err(404, "no such invite");
    }
    let i = db.invites.get_mut(&id).expect("checked above");
    if i.state != InviteState::Pending {
        return err(409, "only a pending invite can be revoked");
    }
    i.state = InviteState::Revoked;
    reply(200, json!({"status": "revoked"}))
}

async fn get_invite(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let db = a.db();
    let Some(i) = db.invites.get(&id) else { return err(404, "no such invite") };
    if team_owner(&db, i) != u && i.invitee != u {
        return err(404, "no such invite");
    }
    reply(200, json!({"status": i.state.name()}))
}

async fn delete_team(State(a): State<App>, h: HeaderMap, Path(id): Path<String>) -> Response {
    let u = signed_in!(h);
    let mut db = a.db();
    if db.teams.get(&id).is_none_or(|t| t.owner != u) {
        return err(404, "no such team");
    }
    db.teams.remove(&id);
    db.invites.retain(|_, i| i.team != id);
    StatusCode::NO_CONTENT.into_response()
}

// ---- UI ----

/// The UI: your orders and invites, each with the actions that apply to it in its current state.
async fn ui(State(a): State<App>, h: HeaderMap) -> Response {
    let Some(u) = user(&h) else { return err(401, "sign in") };
    let db = a.db();
    let mut page = format!("<h1>Flow lab</h1><p id=\"who\">{u}</p><section id=\"orders\"><h2>Orders</h2><ul>");
    for (id, o) in db.orders.iter().filter(|(_, o)| o.customer == u) {
        page.push_str(&format!("<li><a href=\"/api/orders/{id}\">Order {id}</a> {}", o.state.name()));
        let form = |verb: &str, label: &str| {
            format!("<form method=\"post\" action=\"/api/orders/{id}/{verb}\"><button>{label}</button></form>")
        };
        match o.state {
            OrderState::Cart => {
                page.push_str(&form("items", "Add item"));
                if o.items > 0 {
                    page.push_str(&form("pay", "Pay"));
                }
                page.push_str(&form("cancel", "Cancel"));
            }
            OrderState::Paid => {
                page.push_str(&form("confirm", "Confirm"));
                page.push_str(&form("cancel", "Cancel"));
            }
            OrderState::Confirmed => page.push_str(&form("cancel", "Cancel and refund")),
            OrderState::Cancelled => {}
        }
        if o.paid {
            page.push_str(&format!("<a href=\"/api/orders/{id}/receipt\">Receipt</a>"));
        }
        page.push_str("</li>");
    }
    page.push_str("</ul><form method=\"post\" action=\"/api/orders\"><button>New order</button></form></section>");
    page.push_str("<section id=\"invites\"><h2>Invites</h2><ul>");
    for (id, i) in &db.invites {
        if i.invitee == u {
            page.push_str(&format!("<li><a href=\"/api/invites/{id}\">Invite {id}</a> {}", i.state.name()));
            if i.state == InviteState::Pending {
                page.push_str(&format!(
                    "<form method=\"post\" action=\"/api/invites/{id}/accept\"><button>Accept</button></form>"
                ));
            }
            page.push_str("</li>");
        }
    }
    page.push_str("</ul></section><section id=\"teams\"><h2>Teams you own</h2><ul>");
    for (tid, _) in db.teams.iter().filter(|(_, t)| t.owner == u) {
        page.push_str(&format!(
            "<li>Team {tid}<form method=\"post\" action=\"/api/teams/{tid}/invites\"><input name=\"username\"><button>Invite</button></form><ul>"
        ));
        for (id, i) in db.invites.iter().filter(|(_, i)| &i.team == tid) {
            page.push_str(&format!("<li><a href=\"/api/invites/{id}\">Invite {id}</a> {}", i.state.name()));
            if i.state == InviteState::Pending {
                page.push_str(&format!(
                    "<form method=\"post\" action=\"/api/invites/{id}/revoke\"><button>Revoke</button></form>"
                ));
            }
            page.push_str("</li>");
        }
        page.push_str("</ul></li>");
    }
    page.push_str("</ul><form method=\"post\" action=\"/api/teams\"><button>New team</button></form></section>");
    (StatusCode::OK, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], page).into_response()
}

fn seeded() -> Db {
    let mut db = Db::default();
    let cart = Order { customer: "alice".into(), state: OrderState::Cart, items: 1, paid_for: 0, paid: false };
    let paid = Order { customer: "alice".into(), state: OrderState::Paid, items: 1, paid_for: 1, paid: true };
    db.orders.insert("ord_s1".into(), cart);
    db.orders.insert("ord_s2".into(), paid);
    db.teams.insert("tm_s1".into(), Team { owner: "olivia".into(), members: vec!["olivia".into()] });
    db.invites
        .insert("inv_s1".into(), Invite { team: "tm_s1".into(), invitee: "carol".into(), state: InviteState::Pending });
    db
}

pub fn router(variant: Variant) -> Router {
    let app = App { variant, db: Arc::new(Mutex::new(seeded())) };
    Router::new()
        .route("/app", get(ui))
        .route("/api/me", get(me))
        .route("/api/orders", post(create_order))
        .route("/api/orders/{id}", get(get_order).delete(delete_order))
        .route("/api/orders/{id}/items", post(add_item))
        .route("/api/orders/{id}/pay", post(pay))
        .route("/api/orders/{id}/confirm", post(confirm))
        .route("/api/orders/{id}/cancel", post(cancel))
        .route("/api/orders/{id}/receipt", get(receipt))
        .route("/api/shop/orders/{id}", get(shop_order))
        .route("/api/teams", post(create_team))
        .route("/api/teams/{id}", delete(delete_team))
        .route("/api/teams/{id}/invites", post(invite))
        .route("/api/invites/{id}", get(get_invite))
        .route("/api/invites/{id}/accept", post(accept))
        .route("/api/invites/{id}/revoke", post(revoke))
        .with_state(app)
}
