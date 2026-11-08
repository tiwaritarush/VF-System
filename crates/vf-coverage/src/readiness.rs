//! R1, launch readiness (PLAN §0c), before recon starts: written authorization and a signed scope; every base
//! principal can authenticate (the Session Keeper logs in the ones with recipes); feature and plan state
//! recorded per test account; the Infrastructure Kit the scope declares is up. Whatever is missing comes
//! back as a short readiness request, not more plans. (R2, per play, is in `play::r2`.)

use serde::Serialize;
use vf_core::scope::{AuthKind, Environment};
use vf_http::Client;
use vf_ledger::Ledger;
use vf_policy::{Approver, Kernel};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Readiness {
    pub ok: bool,
    pub requests: Vec<String>,
    /// What was checked and passed.
    pub passed: Vec<String>,
}

pub async fn r1<A: Approver + ?Sized>(
    kernel: &mut Kernel,
    client: &mut Client,
    ledger: &mut Ledger,
    approver: &mut A,
    scope_signed: bool,
    infrastructure_up: Option<bool>,
) -> Readiness {
    let scope = kernel.scope().clone();
    let mut r = Readiness::default();
    if scope_signed {
        r.passed.push("the scope is signed by a trusted key".into());
    } else {
        r.requests.push("sign the scope with a key in the trust file (vf scope sign)".into());
    }
    let a = &scope.scope.authorization;
    let hash_ok =
        a.sha256.len() == 64 && a.sha256.bytes().all(|b| b.is_ascii_hexdigit()) && a.sha256.bytes().any(|b| b != b'0');
    if a.document.trim().is_empty() || a.granted_by.trim().is_empty() {
        r.requests.push("name the written authorization (scope.authorization.document, granted_by)".into());
    } else if scope.scope.environment == Environment::Authorized && !hash_ok {
        r.requests.push(format!("record the sha-256 of the authorization document {} in the scope", a.document));
    } else {
        r.passed.push(format!("authorization: {} (granted by {})", a.document, a.granted_by));
    }
    for p in scope.principal.iter().filter(|p| p.auth.kind != AuthKind::None) {
        let ok = if p.auth.login.is_some() {
            vf_session::ensure(kernel, client, ledger, approver, &p.name).await.is_ok()
                && client.has_credential(&p.name)
        } else {
            client.has_credential(&p.name)
        };
        if ok {
            r.passed.push(format!("{} can authenticate", p.name));
        } else {
            r.requests.push(format!(
                "{} can't authenticate: put its credential in the vault (or fix its login recipe)",
                p.name
            ));
        }
    }
    let tenants: std::collections::BTreeSet<&str> =
        scope.principal.iter().map(|p| p.tenant.as_str()).filter(|t| *t != "none").collect();
    for t in tenants {
        if scope.account.iter().any(|a| a.tenant == t) {
            r.passed.push(format!("tenant {t}: plan and feature state recorded"));
        } else {
            r.requests.push(format!("record tenant {t}'s plan and feature state ([[account]] in the scope)"));
        }
    }
    match (&scope.infrastructure, infrastructure_up) {
        (None, _) => {}
        (Some(_), Some(true)) => r.passed.push("vf's own listener is up".into()),
        (Some(i), _) => r.requests.push(format!("start vf's listener and make {} reachable", i.public_base)),
    }
    r.ok = r.requests.is_empty();
    r
}
