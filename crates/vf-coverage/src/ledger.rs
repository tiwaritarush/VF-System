//! The Scope Coverage Ledger (PLAN §0c): every scope item, and every in-scope host found under a wildcard, is
//! an entry with a coverage state per tier. A campaign isn't done until every entry reached its minimum tier
//! or was deprioritized with a written reason; the table is the first thing in every report.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;
use vf_core::scope::ScopeFile;
use vf_recon::AssetGraph;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Mapped: its hosts answered and recon read them.
    Recon,
    /// Tier 1 basic checks ran on all of its assets.
    Basic,
    /// Every ready one-boundary play on its assets reached a conclusion.
    Systematic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    /// The scope rule or host, as written.
    pub label: String,
    /// Origins under it.
    pub hosts: Vec<String>,
    pub assets: usize,
    pub minimum: Tier,
    pub reached: Option<Tier>,
    /// Requests spent on it, and the minimum before ranking may spend elsewhere.
    pub spent: u32,
    pub min_budget: u32,
    pub plays_ready: usize,
    pub plays_done: usize,
    pub plays_blocked: usize,
    pub deprioritized: Option<String>,
}

impl Entry {
    pub fn satisfied(&self) -> bool {
        self.deprioritized.is_some() || (self.reached >= Some(self.minimum) && self.spent >= self.min_budget)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub entries: BTreeMap<String, Entry>,
}

/// Which entry an origin belongs to: a host found under a wildcard is its own entry; otherwise the rule
/// that covers it.
pub fn entry_for(scope: &ScopeFile, origin: &str) -> Option<String> {
    let u = Url::parse(&format!("{origin}/")).ok()?;
    for (i, r) in scope.scope.in_rules.iter().enumerate() {
        if r.matches(&u) {
            return Some(if r.host.as_deref().is_some_and(|h| h.starts_with("*.")) {
                format!("host:{origin}")
            } else {
                format!("in[{i}]")
            });
        }
    }
    None
}

impl CoverageLedger {
    /// Build (or refresh) the entries from the scope and what recon found. State already recorded is kept.
    pub fn refresh(&mut self, scope: &ScopeFile, g: &AssetGraph, minimum: Tier, min_budget: u32) {
        for (i, r) in scope.scope.in_rules.iter().enumerate() {
            let id = format!("in[{i}]");
            let label = r.url.clone().or(r.host.clone()).unwrap_or_default()
                + &r.ports.as_ref().map(|p| format!(" ports {p:?}")).unwrap_or_default();
            self.entries.entry(id.clone()).or_insert_with(|| Entry {
                id,
                label,
                hosts: vec![],
                assets: 0,
                minimum: if r.host.as_deref().is_some_and(|h| h.starts_with("*.")) { Tier::Recon } else { minimum },
                reached: None,
                spent: 0,
                min_budget: if r.host.as_deref().is_some_and(|h| h.starts_with("*.")) { 0 } else { min_budget },
                plays_ready: 0,
                plays_done: 0,
                plays_blocked: 0,
                deprioritized: None,
            });
        }
        for origin in g.hosts.keys() {
            let Some(id) = entry_for(scope, origin) else { continue };
            if id.starts_with("host:") {
                self.entries.entry(id.clone()).or_insert_with(|| Entry {
                    id: id.clone(),
                    label: origin.clone(),
                    hosts: vec![],
                    assets: 0,
                    minimum,
                    reached: None,
                    spent: 0,
                    min_budget,
                    plays_ready: 0,
                    plays_done: 0,
                    plays_blocked: 0,
                    deprioritized: None,
                });
            }
            let e = self.entries.get_mut(&id).expect("just inserted");
            if !e.hosts.contains(origin) {
                e.hosts.push(origin.clone());
            }
        }
        for e in self.entries.values_mut() {
            e.assets = g.assets.values().filter(|a| e.hosts.contains(&a.origin)).count();
            // An alias (the same front page as another host) isn't new surface: it's covered through the host
            // it mirrors, and says so.
            if e.id.starts_with("host:") && e.deprioritized.is_none() {
                if let Some(of) = e.hosts.first().and_then(|h| g.hosts.get(h)).and_then(|h| h.alias_of.clone()) {
                    e.deprioritized = Some(format!(
                        "alias of {of}: it serves the same front page, so it's covered through that host"
                    ));
                }
            }
        }
        // A wildcard entry is mapped once recon looked for its hosts.
        for (i, r) in scope.scope.in_rules.iter().enumerate() {
            if r.host.as_deref().is_some_and(|h| h.starts_with("*.")) {
                let found = self.entries.keys().filter(|k| k.starts_with("host:")).count();
                if let Some(e) = self.entries.get_mut(&format!("in[{i}]")) {
                    e.hosts.sort();
                    if !g.hosts.is_empty() {
                        e.reached = e.reached.max(Some(Tier::Recon));
                    }
                    e.label = format!("{} ({found} hosts found)", r.host.as_deref().unwrap_or_default());
                }
            }
        }
    }

    pub fn reach(&mut self, id: &str, tier: Tier) {
        if let Some(e) = self.entries.get_mut(id) {
            e.reached = e.reached.max(Some(tier));
        }
    }

    pub fn spend(&mut self, id: &str, requests: u32) {
        if let Some(e) = self.entries.get_mut(id) {
            e.spent += requests;
        }
    }

    pub fn deprioritize(&mut self, id: &str, reason: &str) -> bool {
        match self.entries.get_mut(id) {
            Some(e) if !reason.trim().is_empty() => {
                e.deprioritized = Some(reason.trim().to_string());
                true
            }
            _ => false,
        }
    }

    /// Done means every entry reached its minimum tier (and budget), or was deprioritized with a reason.
    pub fn done(&self) -> bool {
        !self.entries.is_empty() && self.entries.values().all(Entry::satisfied)
    }

    /// Entries under their minimum, most behind first.
    pub fn neglected(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.entries.values().filter(|e| !e.satisfied()).collect();
        v.sort_by_key(|e| (e.reached, e.spent, e.id.clone()));
        v
    }

    pub fn summary(&self) -> String {
        let ok = self.entries.values().filter(|e| e.satisfied()).count();
        format!("{ok}/{} scope entries at their minimum", self.entries.len())
    }

    /// The coverage table: first in every report.
    pub fn markdown(&self) -> String {
        let mut s = String::from(
            "## Coverage\n\n| Scope entry | Hosts | Assets | Reached | Minimum | Requests | Plays (done / ready / blocked) | Status |\n|---|---|---|---|---|---|---|---|\n",
        );
        for e in self.entries.values() {
            let status = match (&e.deprioritized, e.satisfied()) {
                (Some(r), _) => format!("deprioritized: {r}"),
                (None, true) => "**at minimum**".into(),
                (None, false) => "**under minimum**".into(),
            };
            s.push_str(&format!(
                "| `{}` | {} | {} | {} | {:?} | {} / {} | {} / {} / {} | {} |\n",
                e.label,
                e.hosts.len(),
                e.assets,
                e.reached.map(|t| format!("{t:?}")).unwrap_or_else(|| "—".into()),
                e.minimum,
                e.spent,
                e.min_budget,
                e.plays_done,
                e.plays_ready,
                e.plays_blocked,
                status
            ));
        }
        s
    }
}
