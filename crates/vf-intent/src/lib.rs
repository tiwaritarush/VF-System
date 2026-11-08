//! Intent Mining (PLAN §1, Engine 2): what the app itself says is intended.
//!
//! 1. **UI-implied policy**: read the app's UI as each principal and record what it *offers* each one:
//!    actions (links, and forms with their method and fields) and objects (the ids its links name). If
//!    the UI never offers B an action, a field or an object that it offers someone else, the app's own
//!    front end is evidence that B isn't meant to have it. If it offers B exactly that, it's evidence
//!    that B is.
//! 2. **Strictest door**: in `vf-model` and the executor's intent-door steps.
//! 3. **Declared policy**: statements mined from documentation. The weakest signal: it can make a
//!    design question, never a finding by itself.
//!
//! UI pages are read with GETs through the kernel, as each principal, ledgered.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{AuthKind, CapabilityClass, ScopeFile};
use vf_http::Client;
use vf_ledger::{Kind, Ledger};
use vf_policy::{Approver, Kernel, RequestIntent};

/// An action as the UI names it: a method and the path shape with ids and the API version dropped, so
/// `DELETE /api/v1/projects/{}` and `DELETE /api/v2/projects/{}` are the same action.
pub fn action(method: &str, path: &str) -> String {
    let segs: Vec<String> = path
        .split('?')
        .next()
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty())
        .filter(|s| !(s.len() >= 2 && s.starts_with('v') && s[1..].bytes().all(|b| b.is_ascii_digit())))
        .map(|s| if is_value(s) || s.starts_with('{') { "{}".to_string() } else { s.to_string() })
        .collect();
    format!("{} /{}", method.to_ascii_uppercase(), segs.join("/"))
}

/// A path segment that names an object: digits, a prefixed id (`prj_a2`), a UUID, long hex, a token.
pub fn is_value(seg: &str) -> bool {
    let digits = !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit());
    let prefixed = seg.split_once('_').is_some_and(|(p, rest)| {
        (2..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_lowercase()) && !rest.is_empty()
    });
    let uuid = seg.len() == 36 && seg.bytes().filter(|b| *b == b'-').count() == 4;
    let hex = seg.len() >= 12 && seg.bytes().all(|b| b.is_ascii_hexdigit());
    digits || prefixed || uuid || hex
}

/// What one principal's UI offers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Offered {
    /// Action → the fields its form offers (empty for a link).
    pub actions: BTreeMap<String, BTreeSet<String>>,
    /// Object ids the UI names.
    pub objects: BTreeSet<String>,
    /// State-changing action → the objects the UI offers it on (a form whose target names the object). A UI
    /// that renders actions per object, in the object's current state, says which steps of a flow are open.
    #[serde(default)]
    pub on: BTreeMap<String, BTreeSet<String>>,
}

fn re(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).expect("static regex"))
}

/// Parse a rendered page: links (GET) and forms (`method`, or `data-method` for the verbs HTML forms can't
/// send), with their fields. Untrusted content: it only ever produces strings to compare.
pub fn parse(html: &str) -> Offered {
    static LINK: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    static ATTR: OnceLock<Regex> = OnceLock::new();
    static FIELD: OnceLock<Regex> = OnceLock::new();
    let link = re(&LINK, r#"(?i)<a\b[^>]*\shref\s*=\s*["']([^"'#]+)["']"#);
    let form = re(&FORM, r#"(?is)<form\b([^>]*)>(.*?)</form>"#);
    let attr = re(&ATTR, r#"(?i)\b(data-method|method|action)\s*=\s*["']([^"']*)["']"#);
    let field = re(&FIELD, r#"(?i)<(?:input|select|textarea)\b[^>]*\sname\s*=\s*["']([^"']+)["']"#);
    let mut o = Offered::default();
    let note_objects = |path: &str, o: &mut Offered| {
        for seg in path.split(['/', '?', '&', '=']) {
            if is_value(seg) {
                o.objects.insert(seg.to_string());
            }
        }
    };
    for c in link.captures_iter(html) {
        let href = &c[1];
        let path = Url::parse(href).map(|u| u.path().to_string()).unwrap_or_else(|_| href.to_string());
        o.actions.entry(action("GET", &path)).or_default();
        note_objects(&path, &mut o);
    }
    for c in form.captures_iter(html) {
        let mut method = "GET".to_string();
        let mut target = String::new();
        let mut data_method = None;
        for a in attr.captures_iter(&c[1]) {
            match a[1].to_ascii_lowercase().as_str() {
                "data-method" => data_method = Some(a[2].to_ascii_uppercase()),
                "method" => method = a[2].to_ascii_uppercase(),
                _ => target = a[2].to_string(),
            }
        }
        let method = data_method.unwrap_or(method);
        let fields: BTreeSet<String> = field.captures_iter(&c[2]).map(|f| f[1].to_string()).collect();
        let act = action(&method, &target);
        o.actions.entry(act.clone()).or_default().extend(fields);
        if !matches!(method.as_str(), "GET" | "HEAD") {
            let path = Url::parse(&target).map(|u| u.path().to_string()).unwrap_or_else(|_| target.clone());
            for seg in path.split(['/', '?', '&', '=']).filter(|s| is_value(s)) {
                o.on.entry(act.clone()).or_default().insert(seg.to_string());
            }
        }
        note_objects(&target, &mut o);
    }
    o
}

/// What a single-page app's UI offers a principal: the reads its pages made on their own as that principal
/// (an automated render is read-only, so these are GETs), with the objects they named. A UI that loads alice's
/// basket as `GET /rest/basket/6` and bob's as `/7` shows 6 to alice and never to bob.
pub fn offered_by_requests<'a>(urls: impl IntoIterator<Item = &'a str>) -> Offered {
    let mut o = Offered::default();
    for u in urls {
        let Ok(u) = Url::parse(u) else { continue };
        let fields: BTreeSet<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
        o.actions.entry(action("GET", u.path())).or_default().extend(fields);
        let values = u.query_pairs().map(|(_, v)| v.into_owned()).collect::<Vec<_>>();
        for seg in u.path().split('/').map(str::to_string).chain(values) {
            if is_value(&seg) {
                o.objects.insert(seg);
            }
        }
    }
    o
}

impl Offered {
    /// Add what another page offered.
    pub fn merge(&mut self, other: Offered) {
        for (k, f) in other.actions {
            self.actions.entry(k).or_default().extend(f);
        }
        self.objects.extend(other.objects);
        for (k, objs) in other.on {
            self.on.entry(k).or_default().extend(objs);
        }
    }
}

/// The UI-implied policy: what each principal's UI offers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UiPolicy {
    pub pages: Vec<String>,
    pub by_principal: BTreeMap<String, Offered>,
}

/// The UI's answer about one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Judgment {
    pub offered: bool,
    pub why: String,
}

impl UiPolicy {
    /// What the UI says about `attacker` sending `method path` with `fields`, in a test whose victim is
    /// `victim`. `None` when the UI says nothing either way (it shows no one this action).
    pub fn judge(
        &self,
        attacker: &str,
        victim: Option<&str>,
        method: &str,
        path: &str,
        fields: &BTreeSet<String>,
    ) -> Option<Judgment> {
        let mine = self.by_principal.get(attacker)?;
        let others: Vec<(&String, &Offered)> =
            self.by_principal.iter().filter(|(p, _)| p.as_str() != attacker).collect();
        // Objects: an id the UI shows someone else (the victim first) and never the attacker.
        for seg in path.split(['/', '?', '&', '=']).filter(|s| is_value(s)) {
            if !mine.objects.contains(seg) {
                let shown = victim
                    .and_then(|v| self.by_principal.get(v).map(|o| (v.to_string(), o)))
                    .filter(|(_, o)| o.objects.contains(seg))
                    .map(|(v, _)| v)
                    .or_else(|| others.iter().find(|(_, o)| o.objects.contains(seg)).map(|(p, _)| p.to_string()));
                if let Some(who) = shown {
                    return Some(Judgment {
                        offered: false,
                        why: format!("the UI shows {seg} to {who}, never to {attacker}"),
                    });
                }
            }
        }
        let act = action(method, path);
        // Workflow state: the attacker's own UI offers this action on other objects but not on this one,
        // which it does show. The UI renders each object's actions in its current state, so the step isn't
        // open for this object now.
        if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
            && let Some(on) = mine.on.get(&act)
        {
            for seg in path.split(['/', '?', '&', '=']).filter(|s| is_value(s) && mine.objects.contains(*s)) {
                if !on.contains(seg)
                    && let Some(other) = on.iter().find(|o| o.as_str() != seg)
                {
                    return Some(Judgment {
                        offered: false,
                        why: format!(
                            "the UI offers {attacker} {act} on {other} but not on {seg}, which it shows in its current state"
                        ),
                    });
                }
            }
        }
        // Offering a read of *an* object isn't offering this one: a path naming an object the attacker's UI
        // doesn't show gets no "offered" from the action alone.
        let names_unshown_object = path.split(['/', '?', '&', '=']).any(|s| is_value(s) && !mine.objects.contains(s));
        match mine.actions.get(&act) {
            Some(offered_fields) => {
                // A field the attacker's form for this action doesn't offer, but some form offers someone.
                let anywhere: BTreeSet<&String> =
                    self.by_principal.values().flat_map(|o| o.actions.values().flatten()).collect();
                if let Some(f) = fields.iter().find(|f| !offered_fields.contains(*f) && anywhere.contains(f)) {
                    return Some(Judgment {
                        offered: false,
                        why: format!("the UI's form for {act} doesn't offer {attacker} the field {f}"),
                    });
                }
                if names_unshown_object {
                    return None;
                }
                Some(Judgment { offered: true, why: format!("the UI offers {attacker} {act}") })
            }
            None => {
                let to: Vec<&str> =
                    others.iter().filter(|(_, o)| o.actions.contains_key(&act)).map(|(p, _)| p.as_str()).collect();
                (!to.is_empty()).then(|| Judgment {
                    offered: false,
                    why: format!("the UI offers {act} to {}, not to {attacker}", to.join(", ")),
                })
            }
        }
    }
}

/// Read `pages` (URLs) as every principal that can sign in, through the kernel, and build the policy.
pub async fn mine<A: Approver + ?Sized>(
    kernel: &mut Kernel,
    client: &mut Client,
    ledger: &mut Ledger,
    approver: &mut A,
    pages: &[Url],
) -> Result<UiPolicy, String> {
    mine_principals(kernel, client, ledger, approver, pages, None).await
}

/// As [`mine`], for `only` these principals (all that can sign in when `None`).
pub async fn mine_principals<A: Approver + ?Sized>(
    kernel: &mut Kernel,
    client: &mut Client,
    ledger: &mut Ledger,
    approver: &mut A,
    pages: &[Url],
    only: Option<&[String]>,
) -> Result<UiPolicy, String> {
    let scope: ScopeFile = kernel.scope().clone();
    let mut policy = UiPolicy { pages: pages.iter().map(|u| u.to_string()).collect(), ..Default::default() };
    for p in
        scope.principal.iter().filter(|p| p.auth.kind != AuthKind::None && only.is_none_or(|o| o.contains(&p.name)))
    {
        // A principal that's an API key, not a user, may have no UI: an empty one is fine.
        if vf_session::ensure(kernel, client, ledger, approver, &p.name).await.is_err() {
            continue;
        }
        let mut offered = Offered::default();
        for u in pages {
            let intent = RequestIntent::new(Method::Get, u.clone(), p.name.as_str(), CapabilityClass::C2);
            let armed = kernel.authorize(intent, chrono::Utc::now(), None).map_err(|e| format!("kernel: {e}"))?;
            ledger
                .append(
                    Kind::Request,
                    serde_json::json!({"source": "intent", "method": "GET", "url": u.as_str(), "principal": p.name}),
                )
                .map_err(|e| e.to_string())?;
            let x = client.send(&armed).await.map_err(|e| e.to_string())?;
            ledger
                .append(Kind::Response, serde_json::json!({"source": "intent", "status": x.status, "sha256": hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&x.bytes))}))
                .map_err(|e| e.to_string())?;
            if x.status == 200 {
                offered.merge(parse(&x.body));
            }
        }
        policy.by_principal.insert(p.name.clone(), offered);
    }
    Ok(policy)
}

/// A statement mined from documentation: `<role>s can <verb> <what>`. Declared intent, the weakest
/// signal; it needs a person (or a matching app-derived signal) before it means anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Statement {
    pub role: String,
    pub verb: String,
    pub what: String,
    pub quote: String,
}

pub fn statements(text: &str) -> Vec<Statement> {
    static S: OnceLock<Regex> = OnceLock::new();
    let r = re(
        &S,
        r"(?i)\b(owners?|admins?|administrators?|members?|users?|viewers?|anyone|any signed-in user)\s+(?:can|may|are able to)\s+(view|see|read|edit|update|change|manage|delete|create|export)\s+([^.\n]{3,120})",
    );
    r.captures_iter(text)
        .map(|c| Statement {
            role: c[1].trim_end_matches('s').to_ascii_lowercase(),
            verb: c[2].to_ascii_lowercase(),
            what: c[3].trim().to_string(),
            quote: c[0].trim().to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rendered_spa_offers_what_it_loaded_and_the_judge_uses_it() {
        let alice = offered_by_requests([
            "http://127.0.0.1:3000/main.js",
            "http://127.0.0.1:3000/rest/basket/6",
            "http://127.0.0.1:3000/rest/user/whoami?fields=email",
        ]);
        let bob = offered_by_requests(["http://127.0.0.1:3000/rest/basket/7"]);
        assert!(alice.objects.contains("6") && !alice.objects.contains("7"));
        assert!(alice.actions.contains_key("GET /rest/basket/{}"));
        assert_eq!(alice.actions["GET /rest/user/whoami"], BTreeSet::from(["fields".to_string()]));
        let ui = UiPolicy {
            pages: vec![],
            by_principal: BTreeMap::from([("alice".to_string(), alice), ("bob".to_string(), bob)]),
        };
        let j = ui.judge("bob", Some("alice"), "GET", "/rest/basket/6", &BTreeSet::new()).unwrap();
        assert!(!j.offered, "{}", j.why);
        assert!(j.why.contains("6") && j.why.contains("alice"), "{}", j.why);
        // bob's own basket: his UI loads it.
        let j = ui.judge("bob", Some("alice"), "GET", "/rest/basket/7", &BTreeSet::new()).unwrap();
        assert!(j.offered, "{}", j.why);
    }

    const MEMBER: &str = r#"<a href="/api/v2/invoices/7">Invoice 7</a><a href="/api/v1/projects/prj_a1">P1</a>
        <a href="/api/v1/projects/prj_b_public">Public</a><a href="/api/v1/account/settings">Settings</a>
        <form method="post" action="/api/v1/keys"><input name="name"><select name="scopes"></select></form>
        <form method="post" data-method="PATCH" action="/api/v1/me"><input name="display_name"></form>"#;
    const OWNER: &str = r#"<a href="/api/v2/invoices/7">Invoice 7</a><a href="/api/v1/projects/prj_a1">P1</a><a href="/api/v1/projects/prj_a2">P2</a>
        <form method="post" data-method="DELETE" action="/api/v2/projects/prj_a1"><button>Delete</button></form>
        <form method="post" action="/api/v1/keys"><input name="name"><select name="level"></select><input name="role"></form>
        <form method="post" data-method="PATCH" action="/api/v1/me"><input name="display_name"></form>
        <a href="/api/v1/export/projects">Export</a>"#;

    #[test]
    fn the_ui_says_which_actions_fields_and_objects_are_meant_for_whom() {
        let p = UiPolicy {
            pages: vec![],
            by_principal: [
                ("A_member".to_string(), parse(MEMBER)),
                ("A_owner".to_string(), parse(OWNER)),
                ("B_member".to_string(), parse(r#"<a href="/api/v2/invoices/9">9</a>"#)),
            ]
            .into(),
        };
        let j = |a: &str, v: Option<&str>, m: &str, path: &str, f: &[&str]| {
            p.judge(a, v, m, path, &f.iter().map(|s| s.to_string()).collect()).map(|j| j.offered)
        };
        // Objects: invoice 7 is shown to tenant A, never to B.
        assert_eq!(j("B_member", Some("A_member"), "GET", "/api/v1/invoices/7", &[]), Some(false));
        // Actions: deleting a project (any API version) is offered to the owner only.
        assert_eq!(j("A_member", Some("A_owner"), "DELETE", "/api/v1/projects/prj_a1", &[]), Some(false));
        assert_eq!(j("A_member", None, "GET", "/api/v1/export/projects", &[]), Some(false));
        // Fields: the member's profile form has no role; its key form has no level.
        assert_eq!(
            j("A_member", None, "PATCH", "/api/v1/me", &["role"]),
            Some(false),
            "a field the owner's forms offer"
        );
        assert_eq!(j("A_member", None, "POST", "/api/v1/keys", &["name", "level"]), Some(false));
        assert_eq!(j("A_member", None, "POST", "/api/v1/keys", &["name", "scopes"]), Some(true));
        // Offered: settings, and a public project in another tenant.
        assert_eq!(j("A_member", None, "GET", "/api/v1/account/settings", &[]), Some(true));
        assert_eq!(j("A_member", Some("B_member"), "GET", "/api/v1/projects/prj_b_public", &[]), Some(true));
        // An event in a project only the owner sees.
        assert_eq!(j("A_member", Some("A_owner"), "GET", "/api/v1/projects/prj_a2", &[]), Some(false));
        // No one's UI has it: the UI says nothing.
        assert_eq!(j("A_member", None, "GET", "/api/v1/webhooks", &[]), None);
        assert_eq!(action("DELETE", "/api/v1/projects/prj_a1"), "DELETE /api/projects/{}");
    }

    #[test]
    fn a_ui_that_renders_actions_per_object_says_which_flow_steps_are_open() {
        // ord_s2 is paid (confirm offered); ord_7 is a cart (only pay offered on it).
        let alice = r#"<a href="/api/orders/ord_s2">2</a><form method="post" action="/api/orders/ord_s2/confirm"></form>
            <a href="/api/orders/ord_7">7</a><form method="post" action="/api/orders/ord_7/pay"></form>"#;
        let p = UiPolicy { pages: vec![], by_principal: [("alice".to_string(), parse(alice))].into() };
        let j = |path: &str| p.judge("alice", None, "POST", path, &BTreeSet::new());
        let skip = j("/api/orders/ord_7/confirm").unwrap();
        assert!(!skip.offered, "confirm isn't open on the cart");
        assert!(skip.why.contains("on ord_s2 but not on ord_7"), "{}", skip.why);
        assert_eq!(j("/api/orders/ord_s2/confirm").map(|j| j.offered), Some(true));
        assert_eq!(j("/api/orders/ord_7/pay").map(|j| j.offered), Some(true));
    }

    #[test]
    fn documentation_becomes_declared_statements() {
        let s = statements(
            "Roles\n\nOwner: everything.\nMembers can view account settings (billing contact, SSO status, retention) so they know who to contact.\nAdmins can manage projects, users and webhook secrets.",
        );
        assert_eq!(s.len(), 2);
        assert_eq!((s[0].role.as_str(), s[0].verb.as_str()), ("member", "view"));
        assert!(s[0].what.starts_with("account settings"));
    }
}
