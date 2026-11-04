//! The policy kernel. Nothing reaches a target without going through here.
//!
//! - [`signing`]: Ed25519 detached signatures over the exact scope-file bytes.
//! - [`Kernel`]: time-boxed arming, scope checks, capability classes, budgets and per-action approval.
//!   It is the only place an [`ArmedRequest`] can be built.
//! - [`check_resolved_ip`]: the post-DNS check `vf-http` runs on every connection and redirect.
//!
//! Safety isn't learnable: nothing in this crate reads model output or Brain state.

pub mod signing;

use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use url::Url;
use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, Environment, ScopeFile};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    #[error("not armed")]
    NotArmed,
    #[error("arming window is {0}")]
    ArmingWindow(&'static str),
    #[error("arming for {asked}h exceeds the scope's max_arming_hours ({max}h)")]
    ArmingTooLong { asked: u32, max: u32 },
    #[error("outside the scope's validity window")]
    ScopeExpired,
    #[error("{0} is out of scope")]
    OutOfScope(String),
    #[error("capability class {0:?} is not allowed by the scope")]
    ClassNotAllowed(CapabilityClass),
    #[error("unknown principal \"{0}\"")]
    UnknownPrincipal(String),
    #[error("request budget exhausted ({0} requests)")]
    BudgetExhausted(u64),
    #[error("this write needs a per-action approval (digest {0})")]
    NeedsApproval(String),
    #[error("approval doesn't match this request")]
    ApprovalMismatch,
    #[error("resolved address {0} is not allowed")]
    ResolvedAddress(IpAddr),
    #[error("header \"{0}\" is injected by the kernel's client, never by the request")]
    CredentialHeader(String),
    #[error("login {0}")]
    LoginMismatch(String),
    #[error("a passive source takes anonymous GET/HEAD from a C1 tool only ({0})")]
    Passive(String),
}

/// What an engine wants to send. Becomes an [`ArmedRequest`] only through [`Kernel::authorize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestIntent {
    pub method: Method,
    pub url: Url,
    pub principal: String,
    pub class: CapabilityClass,
    /// Extra headers. Credential headers are rejected: only `vf-http` injects credentials.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// Treat as a write even if the method is safe (a test flagged it, e.g. an app that resets on GET).
    pub write: bool,
    /// A Session Keeper login: the id of the scope's `[[login]]` recipe this request carries out.
    pub login: Option<String>,
}

/// Headers a request may never carry itself; credentials come from the vault, injected by `vf-http`.
pub const CREDENTIAL_HEADERS: &[&str] = &["authorization", "cookie", "proxy-authorization", "host"];

impl RequestIntent {
    pub fn new(method: Method, url: Url, principal: impl Into<String>, class: CapabilityClass) -> Self {
        Self {
            method,
            url,
            principal: principal.into(),
            class,
            headers: Vec::new(),
            body: None,
            write: false,
            login: None,
        }
    }

    /// Stable digest shown to the human who approves a write. Covers the whole request, body included,
    /// so an approval can't be reused for a different request.
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(
            format!(
                "{:?} {} as {} [{:?}] write={} login={:?}\n",
                self.method, self.url, self.principal, self.class, self.write, self.login
            )
            .as_bytes(),
        );
        for (k, v) in &self.headers {
            h.update(format!("{}: {v}\n", k.to_ascii_lowercase()).as_bytes());
        }
        h.update(b"\n");
        h.update(self.body.as_deref().unwrap_or_default());
        hex::encode(h.finalize())[..16].to_string()
    }
}

/// A human's approval for one specific write. Built by the approval UI (CLI prompt in Phase 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    digest: String,
    pub approved_by: String,
}

impl Approval {
    pub fn for_digest(digest: impl Into<String>, approved_by: impl Into<String>) -> Self {
        Self { digest: digest.into(), approved_by: approved_by.into() }
    }
}

/// Decides whether a write may go ahead. The kernel asks for every state-changing request.
pub trait Approver {
    /// Return who approved, or `None` to refuse.
    fn approve(&mut self, intent: &RequestIntent, digest: &str) -> Option<String>;
    /// Lab-only approvers are refused under an `authorized` scope.
    fn lab_only(&self) -> bool {
        false
    }
    /// Ask a person for something only they can give (an MFA code for `principal`). vf never answers these
    /// itself; `None` means no one did, and that principal's work pauses.
    fn ask_human(&mut self, principal: &str, question: &str) -> Option<String> {
        let _ = (principal, question);
        None
    }
}

/// Approves every write. Only usable with a `lab` scope: the executor refuses it otherwise.
pub struct LabAutoApprove;

impl Approver for LabAutoApprove {
    fn approve(&mut self, _: &RequestIntent, _: &str) -> Option<String> {
        Some("operator (lab auto-approve)".into())
    }
    fn lab_only(&self) -> bool {
        true
    }
}

/// Refuses every write.
pub struct DenyWrites;

impl Approver for DenyWrites {
    fn approve(&mut self, _: &RequestIntent, _: &str) -> Option<String> {
        None
    }
}

/// A request the kernel authorized. Private fields and no public constructor: `vf-http` accepts only this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmedRequest {
    intent: RequestIntent,
    seq: u64,
    approved_by: Option<String>,
    infrastructure: bool,
}

impl ArmedRequest {
    pub fn intent(&self) -> &RequestIntent {
        &self.intent
    }
    /// The request goes to vf's own listener, not the target: the client sends it without credentials.
    pub fn infrastructure(&self) -> bool {
        self.infrastructure
    }
    /// Position in this arming window's budget.
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn approved_by(&self) -> Option<&str> {
        self.approved_by.as_deref()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Arming {
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

/// The kernel for one signed scope.
#[derive(Debug)]
pub struct Kernel {
    scope: ScopeFile,
    arming: Option<Arming>,
    sent: u64,
}

impl Kernel {
    /// Takes a scope that already passed signature verification and validation.
    pub fn new(scope: ScopeFile) -> Self {
        Self { scope, arming: None, sent: 0 }
    }

    pub fn scope(&self) -> &ScopeFile {
        &self.scope
    }

    /// Arm for `hours`, starting at `now`. Resets the request budget.
    pub fn arm(&mut self, now: DateTime<Utc>, hours: u32) -> Result<(), Denied> {
        let max = self.scope.limits.max_arming_hours;
        if hours == 0 || hours > max {
            return Err(Denied::ArmingTooLong { asked: hours, max });
        }
        let s = &self.scope.scope;
        if now < s.valid_from || now >= s.valid_until {
            return Err(Denied::ScopeExpired);
        }
        let not_after = (now + Duration::hours(i64::from(hours))).min(s.valid_until);
        self.arming = Some(Arming { not_before: now, not_after });
        self.sent = 0;
        Ok(())
    }

    pub fn disarm(&mut self) {
        self.arming = None;
    }

    /// Authorize one request. Writes need an [`Approval`] for exactly this request.
    pub fn authorize(
        &mut self,
        intent: RequestIntent,
        now: DateTime<Utc>,
        approval: Option<&Approval>,
    ) -> Result<ArmedRequest, Denied> {
        let a = self.arming.ok_or(Denied::NotArmed)?;
        if now < a.not_before {
            return Err(Denied::ArmingWindow("not open yet"));
        }
        if now >= a.not_after {
            return Err(Denied::ArmingWindow("closed"));
        }
        // vf's own listener isn't the target: the target's scope rules don't apply, but it's declared in the
        // same signed scope, and nothing else outside the target's scope is reachable.
        let infrastructure = self.scope.is_infrastructure(&intent.url);
        // A declared public data source (certificate transparency, archives) is reachable for passive tools only,
        // read-only and anonymous. It isn't the target either.
        let passive =
            !infrastructure && !self.scope.is_in_scope(&intent.url) && self.scope.passive_source(&intent.url).is_some();
        if passive
            && (intent.class != CapabilityClass::C1
                || intent.principal != "anonymous"
                || intent.write
                || !matches!(intent.method, Method::Get | Method::Head))
        {
            return Err(Denied::Passive(intent.url.to_string()));
        }
        if !infrastructure && !passive && !self.scope.is_in_scope(&intent.url) {
            return Err(Denied::OutOfScope(intent.url.to_string()));
        }
        if !self.scope.policy.allow_classes.contains(&intent.class) || intent.class == CapabilityClass::C5 {
            return Err(Denied::ClassNotAllowed(intent.class));
        }
        if let Some((h, _)) =
            intent.headers.iter().find(|(h, _)| CREDENTIAL_HEADERS.contains(&h.to_ascii_lowercase().as_str()))
        {
            return Err(Denied::CredentialHeader(h.clone()));
        }
        if intent.principal != "anonymous" && self.scope.principal(&intent.principal).is_none() {
            return Err(Denied::UnknownPrincipal(intent.principal.clone()));
        }
        if self.sent >= self.scope.limits.max_requests {
            return Err(Denied::BudgetExhausted(self.sent));
        }
        // A login the signed scope declares for this principal is pre-authorized by that signature.
        let login = match &intent.login {
            None => false,
            Some(id) => {
                self.login_matches(&intent, id)?;
                true
            }
        };
        // A write to vf's own listener changes nothing on the target, so it needs no approval.
        // A GET the scope says changes state counts as a write.
        let unsafe_get = self.scope.is_unsafe_get(&intent.url);
        let approved_by = if !infrastructure && !login && (intent.method.changes_state() || intent.write || unsafe_get)
        {
            match approval {
                None => return Err(Denied::NeedsApproval(intent.digest())),
                Some(ap) if ap.digest != intent.digest() => return Err(Denied::ApprovalMismatch),
                Some(ap) => Some(ap.approved_by.clone()),
            }
        } else {
            None
        };
        let seq = self.sent;
        self.sent += 1;
        Ok(ArmedRequest { intent, seq, approved_by, infrastructure })
    }
}

impl Kernel {
    /// A login intent must be exactly a declared recipe step (first request or the MFA step) for a principal
    /// that uses that recipe.
    fn login_matches(&self, intent: &RequestIntent, id: &str) -> Result<(), Denied> {
        let bad = |why: &str| Err(Denied::LoginMismatch(format!("{id}: {why}")));
        let Some(recipe) = self.scope.login_recipe(id) else { return bad("no such recipe in the scope") };
        if self.scope.principal(&intent.principal).and_then(|p| p.auth.login.as_deref()) != Some(id) {
            return bad("the principal doesn't log in with it");
        }
        let Some(door) = self.scope.door(&recipe.door) else { return bad("unknown door") };
        let base = door.base.trim_end_matches('/');
        let declared = std::iter::once(&recipe.path).chain(recipe.mfa.as_ref().map(|m| &m.path));
        let url = intent.url.as_str();
        if intent.method != recipe.method || !declared.into_iter().any(|p| url == format!("{base}{p}")) {
            return bad("the request isn't the declared one");
        }
        Ok(())
    }
}

/// Post-DNS check, run on every connection and every redirect hop.
///
/// Always denied: unspecified, multicast, link-local (incl. cloud metadata `169.254.169.254`) and
/// the EC2 IPv6 metadata address. Under an `authorized` scope, loopback and private ranges are denied
/// too; a `lab` scope needs them.
pub fn check_resolved_ip(ip: IpAddr, env: Environment) -> Result<(), Denied> {
    let always_bad = match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6 == "fd00:ec2::254".parse::<std::net::Ipv6Addr>().expect("valid literal")
        }
    };
    let internal = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    if always_bad || (internal && env == Environment::Authorized) {
        return Err(Denied::ResolvedAddress(ip));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str = include_str!("../../../docs/specs/examples/scope.lab.toml");

    fn kernel() -> (Kernel, DateTime<Utc>) {
        let mut k = Kernel::new(ScopeFile::load(SCOPE).unwrap());
        let now: DateTime<Utc> = "2026-11-04T12:00:00Z".parse().unwrap();
        k.arm(now, 2).unwrap();
        (k, now)
    }

    fn get(url: &str) -> RequestIntent {
        RequestIntent::new(Method::Get, Url::parse(url).unwrap(), "B_member", CapabilityClass::C2)
    }

    #[test]
    fn a_get_the_scope_says_writes_needs_approval_like_any_write() {
        let scope = SCOPE.replace(
            "rating_scale = [\"cvss4\"]",
            "rating_scale = [\"cvss4\"]\nunsafe_get = [\"http://127.0.0.1:8081/api/v1/export/projects\", \"http://127.0.0.1:8081/api/v1/keys/\"]",
        );
        let mut k = Kernel::new(ScopeFile::load(&scope).unwrap());
        let now: DateTime<Utc> = "2026-11-04T12:00:00Z".parse().unwrap();
        k.arm(now, 2).unwrap();
        for u in ["http://127.0.0.1:8081/api/v1/export/projects", "http://127.0.0.1:8081/api/v1/keys/k1"] {
            assert!(matches!(k.authorize(get(u), now, None), Err(Denied::NeedsApproval(_))), "{u}");
        }
        assert!(
            k.authorize(get("http://127.0.0.1:8081/api/v1/export/projects2"), now, None).is_ok(),
            "exact unless it ends in /"
        );
        assert!(k.authorize(get("http://127.0.0.1:8081/api/v1/invoices"), now, None).is_ok());
        let intent = get("http://127.0.0.1:8081/api/v1/export/projects");
        let ap = Approval::for_digest(intent.digest(), "operator");
        assert_eq!(k.authorize(intent, now, Some(&ap)).unwrap().approved_by(), Some("operator"));
        let bad = SCOPE.replace(
            "rating_scale = [\"cvss4\"]",
            "rating_scale = [\"cvss4\"]\nunsafe_get = [\"http://203.0.113.1/x\"]",
        );
        assert!(ScopeFile::load(&bad).is_err(), "it must be in scope");
    }

    #[test]
    fn a_passive_source_takes_anonymous_reads_from_passive_tools_only() {
        let passive = "\n[passive]\nsources = [\"https://crt.sh/\", \"https://web.archive.org/cdx/\"]\n";
        let mut scope = SCOPE
            .replace("allow_classes = [\"C0\", \"C1\", \"C2\"]", "allow_classes = [\"C0\", \"C1\", \"C2\", \"C3\"]");
        scope.push_str(passive);
        let mut k = Kernel::new(ScopeFile::load(&scope).unwrap());
        let now: DateTime<Utc> = "2026-11-04T12:00:00Z".parse().unwrap();
        k.arm(now, 2).unwrap();
        let intent = |m: Method, url: &str, who: &str, c: CapabilityClass| {
            RequestIntent::new(m, Url::parse(url).unwrap(), who, c)
        };
        let c1 = CapabilityClass::C1;
        assert!(
            k.authorize(
                intent(Method::Get, "https://crt.sh/?q=%25.example.com&output=json", "anonymous", c1),
                now,
                None
            )
            .is_ok()
        );
        assert!(
            k.authorize(intent(Method::Get, "https://web.archive.org/cdx/search?url=x", "anonymous", c1), now, None)
                .is_ok()
        );
        let denied = [
            intent(Method::Get, "https://web.archive.org/web/2020/x", "anonymous", c1), // not under the source's path
            intent(Method::Get, "https://example.org/", "anonymous", c1),               // not a source
        ];
        for d in denied {
            assert!(matches!(k.authorize(d, now, None), Err(Denied::OutOfScope(_))));
        }
        let misuse = [
            intent(Method::Get, "https://crt.sh/", "anonymous", CapabilityClass::C2), // an active tool
            intent(Method::Get, "https://crt.sh/", "B_member", c1),                   // with someone's identity
            intent(Method::Post, "https://crt.sh/", "anonymous", c1),                 // a write
        ];
        for d in misuse {
            assert!(matches!(k.authorize(d, now, None), Err(Denied::Passive(_))));
        }
        // A passive source can't be the target or vf's own listener.
        let bad = format!("{SCOPE}\n[passive]\nsources = [\"http://127.0.0.1:8081/\"]\n");
        assert!(ScopeFile::load(&bad).is_err());
    }

    #[test]
    fn vf_own_listener_is_reachable_without_approval_and_flagged() {
        let infra = "\n[infrastructure]\nhttp_bind = \"127.0.0.1:9911\"\npublic_base = \"http://127.0.0.1:9911\"\n";
        let mut k = Kernel::new(ScopeFile::load(&format!("{SCOPE}{infra}")).unwrap());
        let now: DateTime<Utc> = "2026-11-04T12:00:00Z".parse().unwrap();
        k.arm(now, 2).unwrap();
        let mut post = RequestIntent::new(
            Method::Post,
            Url::parse("http://127.0.0.1:9911/h/t/r").unwrap(),
            "B_member",
            CapabilityClass::C2,
        );
        post.body = Some(b"{}".to_vec());
        let a = k.authorize(post, now, None).unwrap();
        assert!(a.infrastructure() && a.approved_by().is_none(), "no approval: nothing on the target changes");
        let target = k.authorize(get("http://127.0.0.1:8081/api/v1/invoices/1"), now, None).unwrap();
        assert!(!target.infrastructure());
        // Anything else outside the target's scope is still denied.
        assert!(matches!(k.authorize(get("http://127.0.0.1:9912/h/t/r"), now, None), Err(Denied::OutOfScope(_))));
    }

    #[test]
    fn in_scope_reads_are_armed() {
        let (mut k, now) = kernel();
        let r = k.authorize(get("http://127.0.0.1:8081/api/v1/invoices/1"), now, None).unwrap();
        assert_eq!(r.seq(), 0);
        assert_eq!(r.approved_by(), None);
    }

    #[test]
    fn nothing_is_armed_before_arming_or_after_the_window() {
        let mut k = Kernel::new(ScopeFile::load(SCOPE).unwrap());
        let now: DateTime<Utc> = "2026-11-04T12:00:00Z".parse().unwrap();
        assert_eq!(k.authorize(get("http://127.0.0.1:8081/"), now, None), Err(Denied::NotArmed));
        k.arm(now, 2).unwrap();
        let later = now + Duration::hours(2);
        assert_eq!(k.authorize(get("http://127.0.0.1:8081/"), later, None), Err(Denied::ArmingWindow("closed")));
        assert!(matches!(k.arm(now, 9), Err(Denied::ArmingTooLong { .. })));
        assert_eq!(k.arm("2030-01-01T00:00:00Z".parse().unwrap(), 1), Err(Denied::ScopeExpired));
    }

    #[test]
    fn out_of_scope_and_excluded_paths_are_denied() {
        let (mut k, now) = kernel();
        for u in ["http://127.0.0.1:8082/api/v1/invoices/1", "http://127.0.0.1:8081/lab/reset", "http://example.com/"] {
            assert!(matches!(k.authorize(get(u), now, None), Err(Denied::OutOfScope(_))), "{u}");
        }
    }

    #[test]
    fn disallowed_classes_and_unknown_principals_are_denied() {
        let (mut k, now) = kernel();
        let mut i = get("http://127.0.0.1:8081/");
        i.class = CapabilityClass::C3;
        assert_eq!(k.authorize(i, now, None), Err(Denied::ClassNotAllowed(CapabilityClass::C3)));
        let mut i = get("http://127.0.0.1:8081/");
        i.principal = "Mallory".into();
        assert!(matches!(k.authorize(i, now, None), Err(Denied::UnknownPrincipal(_))));
    }

    #[test]
    fn writes_need_an_approval_for_that_exact_request() {
        let (mut k, now) = kernel();
        let mut w = get("http://127.0.0.1:8081/api/v1/invoices");
        w.method = Method::Post;
        let Err(Denied::NeedsApproval(d)) = k.authorize(w.clone(), now, None) else { panic!("must need approval") };
        let other = Approval::for_digest("0000000000000000", "you");
        assert_eq!(k.authorize(w.clone(), now, Some(&other)), Err(Denied::ApprovalMismatch));
        let ok = Approval::for_digest(d, "you");
        let mut other_body = w.clone();
        other_body.body = Some(b"{\"amount\":1}".to_vec());
        assert_eq!(k.authorize(other_body, now, Some(&ok)), Err(Denied::ApprovalMismatch), "approval binds the body");
        assert_eq!(k.authorize(w, now, Some(&ok)).unwrap().approved_by(), Some("you"));
    }

    #[test]
    fn a_flagged_safe_method_still_needs_approval() {
        let (mut k, now) = kernel();
        let mut i = get("http://127.0.0.1:8081/reset");
        i.write = true;
        assert!(matches!(k.authorize(i, now, None), Err(Denied::NeedsApproval(_))));
    }

    #[test]
    fn requests_cannot_carry_credentials() {
        let (mut k, now) = kernel();
        let mut i = get("http://127.0.0.1:8081/");
        i.headers.push(("Authorization".into(), "Bearer stolen".into()));
        assert_eq!(k.authorize(i, now, None), Err(Denied::CredentialHeader("Authorization".into())));
    }

    #[test]
    fn the_budget_is_enforced() {
        let mut scope = ScopeFile::load(SCOPE).unwrap();
        scope.limits.max_requests = 2;
        let mut k = Kernel::new(scope);
        let now: DateTime<Utc> = "2026-11-04T12:00:00Z".parse().unwrap();
        k.arm(now, 1).unwrap();
        for _ in 0..2 {
            k.authorize(get("http://127.0.0.1:8081/"), now, None).unwrap();
        }
        assert_eq!(k.authorize(get("http://127.0.0.1:8081/"), now, None), Err(Denied::BudgetExhausted(2)));
    }

    #[test]
    fn resolved_addresses() {
        let ok = |s: &str, env| check_resolved_ip(s.parse().unwrap(), env).is_ok();
        assert!(ok("127.0.0.1", Environment::Lab));
        assert!(!ok("127.0.0.1", Environment::Authorized));
        assert!(!ok("10.0.0.5", Environment::Authorized));
        assert!(ok("93.184.216.34", Environment::Authorized));
        for bad in ["169.254.169.254", "0.0.0.0", "fe80::1", "fd00:ec2::254", "224.0.0.1"] {
            assert!(!ok(bad, Environment::Lab), "{bad}");
        }
    }
}
