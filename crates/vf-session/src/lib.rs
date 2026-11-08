//! Session Keeper (PLAN §0c): keep every test principal logged in for the whole campaign.
//!
//! This crate is the deterministic part: the login request a principal's `[[login]]` recipe declares, and
//! what its response means. The executor drives it: a principal with `auth.login` is logged in at the start
//! of each clean session and again when the app answers 401; a second factor is handed to a person
//! ([`vf_policy::Approver::ask_human`]), never answered by vf; a principal that can't get a session pauses
//! only its own work.
//!
//! Secrets stay out of everything here: the request carries `{login.username}` and `{login.password}`
//! unfilled (the client fills them from the vault when it sends), and a session token goes straight into
//! the client's session cache.

use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use vf_core::jsonpath;
use vf_core::scope::{AuthKind, CapabilityClass, LoginRecipe, ScopeFile};
use vf_http::{Client, Credential, Exchange};
use vf_ledger::{Kind, Ledger, LedgerError};
use vf_policy::{Approver, Kernel, RequestIntent};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("{0} doesn't log in through the Session Keeper")]
    NoRecipe(String),
    #[error("{0}: the recipe has no second-factor step")]
    NoMfaStep(String),
    #[error("{0}: bad login URL: {1}")]
    Url(String, String),
}

/// What a login response means.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A session: what requests will carry, and how long the app says it lasts.
    Session {
        credential: Credential,
        lifetime: Option<Duration>,
    },
    /// The app asks for a second factor; a person has to supply the code.
    NeedsSecondFactor {
        challenge: String,
    },
    Failed(String),
}

/// The principal's recipe, if it logs in.
pub fn recipe<'a>(scope: &'a ScopeFile, principal: &str) -> Option<&'a LoginRecipe> {
    scope.login_recipe(scope.principal(principal)?.auth.login.as_deref()?)
}

/// The declared login request for `principal` (`second_factor`: the MFA step), unfilled.
pub fn login_intent(scope: &ScopeFile, principal: &str, second_factor: bool) -> Result<RequestIntent, SessionError> {
    let r = recipe(scope, principal).ok_or_else(|| SessionError::NoRecipe(principal.into()))?;
    let door = scope.door(&r.door).ok_or_else(|| SessionError::NoRecipe(principal.into()))?;
    let (path, json) = if second_factor {
        let m = r.mfa.as_ref().ok_or_else(|| SessionError::NoMfaStep(principal.into()))?;
        (&m.path, &m.json)
    } else {
        (&r.path, &r.json)
    };
    let url = Url::parse(&format!("{}{path}", door.base.trim_end_matches('/')))
        .map_err(|e| SessionError::Url(principal.into(), e.to_string()))?;
    let mut i = RequestIntent::new(r.method, url, principal, CapabilityClass::C2);
    i.headers.push(("content-type".into(), "application/json".into()));
    i.body = Some(json.to_string().into_bytes());
    i.login = Some(r.id.clone());
    Ok(i)
}

/// Why a principal couldn't get a session. Its work waits; everything else can go on.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("session: {principal} can't log in: {why}")]
    Login { principal: String, why: String },
    #[error("session: {0} needs a second factor and no one supplied it (vf never answers one itself)")]
    NoSecondFactor(String),
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
}

/// Make sure `principal` has a live session, logging in through its declared recipe if it needs one.
/// A second factor goes to a person through `approver`. Returns how many requests the login took (0 if the
/// session was live or the principal doesn't log in). Every request goes through `kernel` and is in `ledger`
/// (the unfilled body's hash; the response only as a hash, since it holds the session).
pub async fn ensure<A: Approver + ?Sized>(
    kernel: &mut Kernel,
    client: &mut Client,
    ledger: &mut Ledger,
    approver: &mut A,
    principal: &str,
) -> Result<u32, Failure> {
    if !client.needs_login(principal) {
        return Ok(0);
    }
    let scope = kernel.scope().clone();
    let Some(r) = recipe(&scope, principal).cloned() else { return Ok(0) };
    let kind = scope.principal(principal).map(|p| p.auth.kind).unwrap_or(AuthKind::None);
    let fail = |why: String| Failure::Login { principal: principal.to_string(), why };
    let mut sent = 1;
    let x = send(kernel, client, ledger, &scope, principal, false, &[]).await.map_err(fail)?;
    let x = x?;
    let mut outcome = read(&r, kind, &x, false);
    let mut last = x.body;
    if let Outcome::NeedsSecondFactor { challenge } = &outcome {
        ledger.append(
            Kind::Note,
            json!({"event": "session", "principal": principal, "action": "asked_a_person", "reason": "second factor"}),
        )?;
        let question = format!("{principal} needs a second factor to log in. Code:");
        let Some(code) = approver.ask_human(principal, &question) else {
            return Err(Failure::NoSecondFactor(principal.to_string()));
        };
        let extra = [("login.challenge", challenge.as_str()), ("login.code", code.trim())];
        sent += 1;
        let x = send(kernel, client, ledger, &scope, principal, true, &extra).await.map_err(fail)?;
        let x = x?;
        outcome = read(&r, kind, &x, true);
        last = x.body;
    }
    match outcome {
        Outcome::Session { credential, lifetime } => {
            client.set_session(principal, credential, lifetime);
            if scope.principal(principal).is_some_and(|p| p.browser_session)
                && let Some(b) = &r.browser
            {
                client.set_browser_session(principal, browser_entries(b, &last));
            }
            ledger.append(
                Kind::Note,
                json!({"event": "session", "principal": principal, "action": "logged_in",
                       "lifetime_s": lifetime.map(|l| l.as_secs())}),
            )?;
            Ok(sent)
        }
        Outcome::Failed(why) => Err(fail(why)),
        Outcome::NeedsSecondFactor { .. } => Err(fail("second factor asked twice".into())),
    }
}

/// One declared login request. The outer error is a reason to give up; the inner one is the ledger's.
async fn send(
    kernel: &mut Kernel,
    client: &mut Client,
    ledger: &mut Ledger,
    scope: &ScopeFile,
    principal: &str,
    second_factor: bool,
    extra: &[(&str, &str)],
) -> Result<Result<Exchange, LedgerError>, String> {
    let intent = login_intent(scope, principal, second_factor).map_err(|e| e.to_string())?;
    let armed = kernel.authorize(intent, chrono::Utc::now(), None).map_err(|e| format!("kernel: {e}"))?;
    let i = armed.intent();
    let body = i.body.as_deref().unwrap_or_default();
    let step = if second_factor { "session-second-factor" } else { "session-login" };
    if let Err(e) = ledger.append(
        Kind::Request,
        json!({
            "step": step, "role": "session", "method": format!("{:?}", i.method), "url": i.url.as_str(),
            "principal": i.principal, "kernel_seq": armed.seq(), "login": i.login,
            "body_sha256": hex::encode(Sha256::digest(body)), "body_len": body.len(),
        }),
    ) {
        return Ok(Err(e));
    }
    let x = client.send_login(&armed, extra).await.map_err(|e| e.to_string())?;
    if let Err(e) = ledger.append(
        Kind::Response,
        json!({"step": step, "status": x.status, "length": x.body.len(), "sha256": hex::encode(Sha256::digest(x.body.as_bytes()))}),
    ) {
        return Ok(Err(e));
    }
    Ok(Ok(x))
}

/// What the app's page keeps of a session, read from the login response: `(where, key, value)`. A value the
/// response doesn't have is left out (the page then behaves as the app's own login would have left it).
pub fn browser_entries(b: &vf_core::scope::BrowserSession, login_body: &str) -> Vec<(String, String, String)> {
    let body: Value = serde_json::from_str(login_body).unwrap_or(Value::Null);
    b.entries()
        .filter_map(|(place, key, path)| {
            let v = match at(&body, path)? {
                Value::String(s) => s.clone(),
                Value::Null => return None,
                other => other.to_string(),
            };
            Some((place.to_string(), key.clone(), v))
        })
        .collect()
}

fn at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    jsonpath::get(v, &jsonpath::parse(path)?)
}

/// Read a login (or second-factor) response. `kind` is the session kind the principal declares.
pub fn read(r: &LoginRecipe, kind: AuthKind, x: &Exchange, after_second_factor: bool) -> Outcome {
    if !(200..300).contains(&x.status) {
        return Outcome::Failed(format!("the login answered {}", x.status));
    }
    let body: Value = serde_json::from_str(&x.body).unwrap_or(Value::Null);
    if !after_second_factor
        && let Some(m) = &r.mfa
        && let Some(ch) = at(&body, &m.challenge).and_then(Value::as_str)
    {
        return Outcome::NeedsSecondFactor { challenge: ch.to_string() };
    }
    let lifetime = r.expires_in.as_deref().and_then(|p| at(&body, p)).and_then(Value::as_u64).map(Duration::from_secs);
    let credential = match (kind, &r.token, &r.cookie) {
        (AuthKind::Bearer, Some(p), _) => match at(&body, p).and_then(Value::as_str) {
            Some(t) if !t.is_empty() => Credential::Bearer(t.to_string()),
            _ => return Outcome::Failed(format!("no session token at {p}")),
        },
        (AuthKind::Cookie, _, Some(name)) => {
            let found = x
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .filter_map(|(_, v)| v.split(';').next())
                .find(|pair| pair.split_once('=').is_some_and(|(n, v)| n.trim() == name && !v.is_empty()));
            match found {
                Some(pair) => Credential::Cookie(pair.trim().to_string()),
                None => return Outcome::Failed(format!("no {name} cookie in the response")),
            }
        }
        _ => return Outcome::Failed("the recipe doesn't say where the session is".into()),
    };
    Outcome::Session { credential, lifetime }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_entries_come_from_the_login_response() {
        let mut b = vf_core::scope::BrowserSession::default();
        b.local_storage.insert("token".into(), "$.authentication.token".into());
        b.session_storage.insert("bid".into(), "$.authentication.bid".into());
        b.cookies.insert("missing".into(), "$.nowhere".into());
        let got = browser_entries(&b, r#"{"authentication":{"token":"eyJ.a.b","bid":6}}"#);
        assert_eq!(
            got,
            [
                ("local_storage".to_string(), "token".to_string(), "eyJ.a.b".to_string()),
                ("session_storage".to_string(), "bid".to_string(), "6".to_string()),
            ]
        );
        assert!(browser_entries(&b, "not json").is_empty());
    }

    const SCOPE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");
    const LOGIN: &str = r#"
[[login]]
id = "password"
door = "invoices-v1"
method = "POST"
path = "/login"
json = { username = "{login.username}", password = "{login.password}" }
token = "$.token"
expires_in = "$.expires_in"
mfa = { challenge = "$.mfa_challenge", path = "/login/mfa", json = { challenge = "{login.challenge}", code = "{login.code}" } }

[[login]]
id = "cookie"
door = "invoices-v1"
method = "POST"
path = "/session"
json = { u = "{login.username}", p = "{login.password}" }
cookie = "sid"
"#;

    fn scope() -> ScopeFile {
        let text = SCOPE.replacen(
            "vault_ref = \"vf://twinlab-vuln/B_member\"",
            "vault_ref = \"vf://twinlab-vuln/B_member\", login = \"password\"",
            1,
        );
        assert_ne!(text, SCOPE, "the example scope has B_member");
        ScopeFile::load(&format!("{text}{LOGIN}")).unwrap()
    }

    fn x(status: u16, headers: &[(&str, &str)], body: &str) -> Exchange {
        Exchange {
            status,
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: body.into(),
            bytes: body.as_bytes().to_vec(),
            truncated: false,
        }
    }

    #[test]
    fn the_login_request_is_the_declared_one_and_carries_no_secret() {
        let s = scope();
        let i = login_intent(&s, "B_member", false).unwrap();
        assert_eq!(i.url.as_str(), "http://127.0.0.1:8081/api/v1/login");
        assert_eq!(i.login.as_deref(), Some("password"));
        let body = String::from_utf8(i.body.clone().unwrap()).unwrap();
        assert!(body.contains("{login.password}"), "unfilled: {body}");
        assert_eq!(login_intent(&s, "B_member", true).unwrap().url.path(), "/api/v1/login/mfa");
        assert_eq!(login_intent(&s, "A_member", false).unwrap_err(), SessionError::NoRecipe("A_member".into()));
    }

    #[test]
    fn responses_become_sessions_challenges_or_failures() {
        let s = scope();
        let r = s.login_recipe("password").unwrap();
        assert_eq!(
            read(r, AuthKind::Bearer, &x(200, &[], r#"{"token":"lsess_1","expires_in":60}"#), false),
            Outcome::Session {
                credential: Credential::Bearer("lsess_1".into()),
                lifetime: Some(Duration::from_secs(60))
            }
        );
        assert_eq!(
            read(r, AuthKind::Bearer, &x(200, &[], r#"{"mfa_required":true,"mfa_challenge":"mfa_1"}"#), false),
            Outcome::NeedsSecondFactor { challenge: "mfa_1".into() }
        );
        assert!(matches!(read(r, AuthKind::Bearer, &x(401, &[], "{}"), false), Outcome::Failed(_)));
        assert!(matches!(read(r, AuthKind::Bearer, &x(200, &[], "{}"), true), Outcome::Failed(_)));
        let c = s.login_recipe("cookie").unwrap();
        assert_eq!(
            read(
                c,
                AuthKind::Cookie,
                &x(200, &[("set-cookie", "other=1"), ("set-cookie", "sid=abc; Path=/; HttpOnly")], ""),
                false
            ),
            Outcome::Session { credential: Credential::Cookie("sid=abc".into()), lifetime: None }
        );
    }

    #[test]
    fn recipes_are_validated() {
        let bad = |from: &str, to: &str| {
            let text = format!("{SCOPE}{}", LOGIN.replacen(from, to, 1));
            ScopeFile::load(&text).map(|_| ()).unwrap_err().to_string()
        };
        assert!(bad("password = \"{login.password}\" }\ntoken", "password = \"{owner}\" }\ntoken").contains("only"));
        assert!(bad("path = \"/login\"", "path = \"/login/{x}\"").contains("fixed path"));
        assert!(bad("cookie = \"sid\"", "").contains("exactly one of token"));
        assert!(bad("door = \"invoices-v1\"", "door = \"nope\"").contains("unknown door"));
    }
}
