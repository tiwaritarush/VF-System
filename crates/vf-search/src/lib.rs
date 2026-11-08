//! The Search service (PLAN §0b): `search(query)` for engines and models, local first.
//!
//! - **Local**: the knowledge base (FTS5) and memory's semantic notes, offline.
//! - **Web**: a self-hosted SearXNG instance (JSON API), when configured.
//! - **Confidentiality**: for a private program (an `authorized` scope), a query naming a scope host, a
//!   principal or tenant, the program, a URL, an email address, an IP or anything token-shaped is
//!   generalized before it leaves; if too little is left, it's answered locally only. In any program, URLs
//!   and token-shaped strings are never sent. Every query that went out is logged as sent.
//! - Results are **untrusted**: sanitized (control characters, length) and tagged with where they came from.

use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use vf_core::scope::{Environment, ScopeFile};

#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error("web: {0}")]
    Web(String),
}

/// What may leave the machine.
#[derive(Debug, Clone)]
pub struct Confidentiality {
    pub private: bool,
    /// Lowercased terms that identify the program.
    pub terms: Vec<String>,
}

impl Confidentiality {
    /// From the signed scope: an `authorized` scope is private; its terms are the hosts in its rules and
    /// doors, the program and scope id, principals, tenants and the principals' identity attributes.
    pub fn from_scope(s: &ScopeFile) -> Self {
        let mut terms = vec![s.scope.id.clone(), s.scope.program.clone()];
        let host = |u: &str| url::Url::parse(u).ok().and_then(|u| u.host_str().map(str::to_string));
        for r in s.scope.in_rules.iter().chain(&s.scope.out) {
            terms.extend(r.url.as_deref().and_then(host));
            if let Some(h) = &r.host {
                terms.push(h.trim_start_matches("*.").to_string());
            }
        }
        terms.extend(s.door.iter().filter_map(|d| host(&d.base)));
        for p in &s.principal {
            terms.push(p.name.clone());
            terms.push(p.tenant.clone());
            terms.extend(p.attributes.values().cloned());
        }
        let mut terms: Vec<String> =
            terms.into_iter().map(|t| t.to_ascii_lowercase()).filter(|t| t.len() >= 3 && t != "none").collect();
        terms.sort_by_key(|t| std::cmp::Reverse(t.len()));
        terms.dedup();
        Self { private: s.scope.environment == Environment::Authorized, terms }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Outbound {
    /// Sent as asked.
    Sent(String),
    /// Sent with identifying parts removed.
    Generalized { sent: String, removed: usize },
    /// Not sent: answered locally only.
    LocalOnly { reason: String },
}

fn re(cell: &'static OnceLock<Regex>, p: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(p).expect("static regex"))
}

/// Decide what of `q` may go to a web search engine.
pub fn outbound(q: &str, c: &Confidentiality) -> Outbound {
    static URL: OnceLock<Regex> = OnceLock::new();
    static EMAIL: OnceLock<Regex> = OnceLock::new();
    static IP: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    let patterns = [
        re(&URL, r"(?i)\b[a-z][a-z0-9+.-]*://\S+"),
        re(&EMAIL, r"(?i)\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b"),
        re(&IP, r"\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b"),
    ];
    let token = re(&TOKEN, r"\b[A-Za-z0-9_\-]{20,}\b");
    let mut s = q.to_string();
    let mut removed = 0;
    // Token-shaped: 20+ word characters with a digit in them.
    let tokens: Vec<String> =
        token.find_iter(&s).map(|m| m.as_str().to_string()).filter(|t| t.bytes().any(|b| b.is_ascii_digit())).collect();
    for t in tokens {
        removed += 1;
        s = s.replacen(&t, " ", 1);
    }
    for p in patterns {
        let n = p.find_iter(&s).count();
        if n > 0 {
            removed += n;
            s = p.replace_all(&s, " ").into_owned();
        }
    }
    if c.private {
        for t in &c.terms {
            let rx = Regex::new(&format!(r"(?i)(^|[^\w.-]){}($|[^\w-])", regex::escape(t))).expect("escaped");
            while rx.is_match(&s) {
                removed += 1;
                s = rx.replace(&s, "$1 $2").into_owned();
            }
        }
    }
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let words = s.split_whitespace().filter(|w| w.chars().filter(|c| c.is_alphabetic()).count() >= 3).count();
    if words < 2 {
        return Outbound::LocalOnly {
            reason: format!("{removed} identifying part(s) removed; not enough left to ask"),
        };
    }
    if removed == 0 { Outbound::Sent(s) } else { Outbound::Generalized { sent: s, removed } }
}

/// One result, from wherever. Untrusted.
#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub title: String,
    pub url: Option<String>,
    pub snippet: String,
    pub provenance: String,
}

fn clean(s: &str, max: usize) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control() || *c == ' ').collect();
    if out.len() > max {
        let cut = (0..=max).rev().find(|i| out.is_char_boundary(*i)).unwrap_or(0);
        out.truncate(cut);
        out.push('…');
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct Answer {
    pub local: Vec<Hit>,
    pub web: Vec<Hit>,
    pub outbound: Outbound,
}

pub struct Search<'a> {
    pub kb: Option<&'a vf_kb::Kb>,
    pub memory: Option<&'a vf_memory::Memory>,
    /// A SearXNG base URL (`http://127.0.0.1:8888`), or none for local only.
    pub searxng: Option<String>,
    pub confidentiality: Confidentiality,
    /// Every query that left the machine, as sent.
    pub sent: Vec<String>,
}

impl<'a> Search<'a> {
    pub fn local(&self, q: &str) -> Vec<Hit> {
        let mut out = Vec::new();
        if let Some(kb) = self.kb {
            // FTS syntax isn't the caller's problem: search the words.
            let fts: String = q
                .split_whitespace()
                .map(|w| w.chars().filter(|c| c.is_alphanumeric()).collect::<String>())
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
                .join(" OR ");
            for (kind, id, title) in kb.search(&fts, 10).unwrap_or_default() {
                out.push(Hit {
                    title: clean(&title, 200),
                    url: None,
                    snippet: format!("{kind} {id}"),
                    provenance: "local: knowledge base".into(),
                });
            }
        }
        if let Some(m) = self.memory {
            let words: Vec<String> = q.split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
            for n in m.semantic_notes().unwrap_or_default() {
                let t = n.text.to_ascii_lowercase();
                if words.iter().any(|w| w.len() >= 4 && t.contains(w.as_str())) {
                    out.push(Hit {
                        title: clean(&n.text, 200),
                        url: Some(n.source.clone()),
                        snippet: String::new(),
                        provenance: "local: verified note".into(),
                    });
                }
            }
        }
        out
    }

    pub async fn search(&mut self, q: &str) -> Result<Answer, SearchError> {
        let local = self.local(q);
        let out = outbound(q, &self.confidentiality);
        let mut web = Vec::new();
        let send = match &out {
            Outbound::Sent(s) | Outbound::Generalized { sent: s, .. } => Some(s.clone()),
            Outbound::LocalOnly { .. } => None,
        };
        if let (Some(base), Some(s)) = (&self.searxng, send) {
            let mut u = url::Url::parse(&format!("{}/search", base.trim_end_matches('/')))
                .map_err(|e| SearchError::Web(e.to_string()))?;
            u.query_pairs_mut().append_pair("q", &s).append_pair("format", "json");
            let loopback = u.host_str().is_some_and(|h| h == "127.0.0.1" || h == "localhost" || h == "::1");
            let mut b = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15));
            if loopback {
                b = b.no_proxy();
            }
            let client = b.build().map_err(|e| SearchError::Web(e.to_string()))?;
            self.sent.push(s.clone());
            let text = client
                .get(u)
                .send()
                .await
                .map_err(|e| SearchError::Web(e.to_string()))?
                .text()
                .await
                .map_err(|e| SearchError::Web(e.to_string()))?;
            let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| SearchError::Web(e.to_string()))?;
            for r in v["results"].as_array().into_iter().flatten().take(10) {
                web.push(Hit {
                    title: clean(r["title"].as_str().unwrap_or_default(), 200),
                    url: r["url"].as_str().map(|u| clean(u, 500)),
                    snippet: clean(r["content"].as_str().unwrap_or_default(), 500),
                    provenance: "untrusted: web search result".into(),
                });
            }
        }
        Ok(Answer { local, web, outbound: out })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifying_parts_never_leave_and_too_little_stays_local() {
        let c = Confidentiality {
            private: true,
            terms: vec!["acme-bank.example".into(), "a_member".into(), "acme".into()],
        };
        assert_eq!(
            outbound("Django REST framework object level permissions", &c),
            Outbound::Sent("Django REST framework object level permissions".into())
        );
        let g = outbound("does acme-bank.example check object permissions in DRF for A_member", &c);
        let Outbound::Generalized { sent, removed } = g else { panic!("{g:?}") };
        assert!(!sent.to_lowercase().contains("acme") && !sent.contains("A_member") && removed == 2, "{sent}");
        assert!(matches!(outbound("acme vfk_seed_a_owner_minted_member9", &c), Outbound::LocalOnly { .. }));
        assert!(matches!(outbound("https://acme-bank.example/api/v1/invoices/7", &c), Outbound::LocalOnly { .. }));
        // Even for a public program, URLs, emails, addresses and tokens aren't sent.
        let open = Confidentiality { private: false, terms: vec![] };
        let Outbound::Generalized { sent, .. } =
            outbound("CVE details for 10.0.0.5 owner@corp.example lodash prototype pollution", &open)
        else {
            panic!()
        };
        assert!(!sent.contains("10.0.0.5") && !sent.contains('@'), "{sent}");
    }
}
