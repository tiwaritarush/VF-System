//! Tier 1 basic checks (PLAN §0b ④): cheap, high-precision, across the whole entry before anything deep.
//!
//! - **Open to anonymous?** An API read that answers a signed-in principal with data and answers anonymous
//!   with 200 too is a lead (a canary test proves it later); one that answers 401/403 is a proven boundary.
//! - **Public files and config**, proven by content (a `.git/HEAD` that is one, an `.env` with variables),
//!   never by status code.
//! - **Header hygiene**, in its own hygiene report, never findings.
//!
//! Version exposures come from recon's fingerprints and the knowledge base, in their own section.

use serde::Serialize;
use url::Url;
use vf_policy::Approver;
use vf_recon::{Kind, Recon};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Basic {
    pub leads: Vec<String>,
    pub hygiene: Vec<String>,
    /// API reads anonymous was refused: boundaries that exist.
    pub protected: usize,
    pub requests: u32,
}

/// A file that's exposed, and how its content proves it.
const EXPOSURES: &[(&str, &str)] = &[
    ("/.git/HEAD", "ref: refs/"),
    ("/.env", "="),
    ("/server-status", "Apache Server Status"),
    ("/.DS_Store", "Bud1"),
    ("/config.json", "\"password\""),
    ("/backup.sql", "INSERT INTO"),
];

pub async fn run<A: Approver + ?Sized>(r: &mut Recon<'_, A>, hosts: &[String]) -> Basic {
    let mut b = Basic::default();
    let before = r.observed.len();
    let assets: Vec<vf_recon::Asset> = r.graph.assets.values().filter(|a| hosts.contains(&a.origin)).cloned().collect();
    for a in &assets {
        if a.method != "GET" || a.template.contains('{') || !matches!(a.kind, Kind::Api | Kind::Stream) {
            continue;
        }
        let signed_in = a.status.iter().any(|(p, s)| p != "anonymous" && *s == 200) && !a.response_fields.is_empty();
        match a.status.get("anonymous") {
            Some(200) if signed_in => {
                b.leads.push(format!("anonymous reads {} like a signed-in principal (prove with a canary)", a.key()))
            }
            Some(401 | 403) => b.protected += 1,
            _ => {}
        }
    }
    for h in hosts {
        if r.graph.hosts.get(h).is_some_and(|x| x.alias_of.is_some()) {
            continue;
        }
        for (path, proof) in EXPOSURES {
            let Ok(u) = Url::parse(&format!("{h}{path}")) else { continue };
            if let Some(x) = r.fetch(&u, "anonymous").await {
                if x.status == 200 && x.body.contains(proof) && !x.body.trim_start().starts_with('<') {
                    b.leads.push(format!("public file {h}{path} (its content shows it: {proof:?})"));
                }
            }
        }
        let Ok(root) = Url::parse(&format!("{h}/")) else { continue };
        if let Some(x) = r.fetch(&root, "anonymous").await {
            let has = |n: &str| x.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
            let csp = x
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            if csp.is_empty() {
                b.hygiene.push(format!("{h}/: no Content-Security-Policy"));
            }
            if !has("x-content-type-options") {
                b.hygiene.push(format!("{h}/: no X-Content-Type-Options: nosniff"));
            }
            if !has("x-frame-options") && !csp.contains("frame-ancestors") {
                b.hygiene.push(format!("{h}/: framing not restricted (no X-Frame-Options or frame-ancestors)"));
            }
            if h.starts_with("https://") && !has("strict-transport-security") {
                b.hygiene.push(format!("{h}/: no Strict-Transport-Security"));
            }
            for (_, c) in x.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")) {
                let l = c.to_ascii_lowercase();
                if !l.contains("httponly") || (h.starts_with("https://") && !l.contains("secure")) {
                    b.hygiene.push(format!(
                        "{h}/: a cookie without HttpOnly/Secure ({})",
                        c.split('=').next().unwrap_or("")
                    ));
                }
            }
        }
    }
    b.requests = (r.observed.len() - before) as u32;
    b
}
