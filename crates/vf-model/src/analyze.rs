//! Contradictions in the lattice: the app allows through one door what another of its doors denies the same
//! principal. The stricter door is the app's own statement of policy (Intent Mining signal 2), so each
//! contradiction comes with its intent signal built in.
//!
//! - **Read**: principal Q sees field F of object O through door A, while through door D the owner sees F
//!   and Q doesn't (a stricter detail door, a list that hides it, a page that hides that field).
//! - **Delete**: Q deletes O through door A, and door D refuses Q the same delete.
//!
//! Cross-principal flow without a contradiction (Q sees F everywhere the owner does) is reported as a
//! **lead**: there's no app-derived signal that it isn't intended.

use std::collections::BTreeSet;

use serde::Serialize;
use vf_core::evidence::AttackerKind;
use vf_core::scope::ScopeFile;

use crate::{Access, Cell, Door, Model};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Kind {
    /// Q reads this field of the object through `door`.
    Read { field: String },
    /// Q deletes the object through `door`.
    Delete,
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub kind: Kind,
    pub object: String,
    pub resource: String,
    pub owner: String,
    pub attacker: String,
    pub attacker_kind: AttackerKind,
    /// The door that allows it.
    pub door: Door,
    /// Doors that deny the same thing (the app-derived intent signal).
    pub intent: Vec<Door>,
    /// A principal the allowing door refuses (the negative control).
    pub negative: String,
    /// Collection doors where the object's id was visible to the attacker (or to anyone): its ID source.
    pub id_sources: Vec<(Door, String)>,
    /// The ledger entries of the cells that show it.
    pub evidence: Vec<String>,
}

/// A cross-principal flow with no contradiction: a lead, not a candidate.
#[derive(Debug, Clone, Serialize)]
pub struct Lead {
    pub object: String,
    pub field: String,
    pub owner: String,
    pub viewer: String,
    pub door: Door,
}

/// How Q relates to the owner P, or `None` if Q's access is presumed authorized (Q outranks P in P's tenant).
pub fn attacker_kind(scope: &ScopeFile, q: &str, p: &str) -> Option<AttackerKind> {
    if q == "anonymous" {
        return Some(AttackerKind::Anonymous);
    }
    let (qp, pp) = (scope.principal(q)?, scope.principal(p)?);
    if qp.tenant != pp.tenant {
        return Some(AttackerKind::OtherTenant);
    }
    // In the same tenant: a peer or lower role is a low-privilege member; a higher role is presumed allowed.
    (!scope.roles.outranks(&qp.role, &pp.role)).then_some(AttackerKind::LowPrivilegeMember)
}

pub struct Analysis {
    pub candidates: Vec<Candidate>,
    pub leads: Vec<Lead>,
    /// Read and delete cells tested ÷ cells the usage implies.
    pub cells: usize,
}

pub fn analyze(m: &Model, scope: &ScopeFile) -> Analysis {
    let cell = |q: &str, o: &str, d: &Door, a: Access| {
        m.cells.iter().find(|c| c.principal == q && c.object == o && c.door == *d && c.access == a)
    };
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut leads = Vec::new();
    let mut seen: BTreeSet<(String, String, String, Door, String)> = BTreeSet::new();
    for o in m.objects.values() {
        let p = &o.owner;
        let doors: BTreeSet<&Door> =
            m.cells.iter().filter(|c| c.object == o.name && c.access == Access::Read).map(|c| &c.door).collect();
        let delete_doors: BTreeSet<&Door> =
            m.cells.iter().filter(|c| c.object == o.name && c.access == Access::Delete).map(|c| &c.door).collect();
        for q in &m.principals {
            if q == p {
                continue;
            }
            let Some(kind) = attacker_kind(scope, q, p) else { continue };
            let id_sources: Vec<(Door, String)> = m
                .cells
                .iter()
                .filter(|c| {
                    c.object == o.name
                        && c.door.is_collection()
                        && c.id_visible
                        && (c.principal == *q || c.principal == "anonymous")
                })
                .map(|c| (c.door.clone(), c.principal.clone()))
                .collect();
            // Reads, field by field.
            for f in o.canaries.keys() {
                let sees =
                    |who: &str, d: &Door| cell(who, &o.name, d, Access::Read).is_some_and(|c| c.fields.contains(f));
                let allow: Vec<&Door> = doors.iter().copied().filter(|d| sees(q, d)).collect();
                let deny: Vec<&Door> = doors.iter().copied().filter(|d| sees(p, d) && !sees(q, d)).collect();
                // Prefer a detail door (it names the object) over a collection.
                let Some(door) = allow.iter().copied().min_by_key(|d| d.is_collection()) else { continue };
                if deny.is_empty() {
                    leads.push(Lead {
                        object: o.name.clone(),
                        field: f.clone(),
                        owner: p.clone(),
                        viewer: q.clone(),
                        door: door.clone(),
                    });
                    continue;
                }
                let key =
                    (o.resource.clone(), f.clone(), format!("{kind:?}"), door.generic(&o.name), "read".to_string());
                if !seen.insert(key) {
                    continue;
                }
                let negative = m
                    .principals
                    .iter()
                    .filter(|r| *r != p && *r != q && !sees(r, door))
                    .min_by_key(|r| *r != "anonymous")
                    .cloned()
                    .unwrap_or_else(|| "anonymous".into());
                let evidence = [cell(q, &o.name, door, Access::Read), cell(q, &o.name, deny[0], Access::Read)]
                    .into_iter()
                    .flatten()
                    .map(|c| c.ledger_ref.clone())
                    .collect();
                candidates.push(Candidate {
                    kind: Kind::Read { field: f.clone() },
                    object: o.name.clone(),
                    resource: o.resource.clone(),
                    owner: p.clone(),
                    attacker: q.clone(),
                    attacker_kind: kind,
                    door: door.clone(),
                    intent: deny.into_iter().take(2).cloned().collect(),
                    negative,
                    id_sources: id_sources.clone(),
                    evidence,
                });
            }
            // Deletes.
            let allowed = |who: &str, d: &Door| cell(who, &o.name, d, Access::Delete).is_some_and(|c| c.allowed);
            let tested = |who: &str, d: &Door| cell(who, &o.name, d, Access::Delete).is_some();
            let allow: Vec<&Door> = delete_doors.iter().copied().filter(|d| allowed(q, d)).collect();
            let deny: Vec<&Door> = delete_doors.iter().copied().filter(|d| tested(q, d) && !allowed(q, d)).collect();
            if let (Some(door), Some(strict)) = (allow.first(), deny.first()) {
                let key = (
                    o.resource.clone(),
                    String::new(),
                    format!("{kind:?}"),
                    door.generic(&o.name),
                    "delete".to_string(),
                );
                if seen.insert(key) {
                    let negative = m
                        .principals
                        .iter()
                        .filter(|r| *r != p && *r != q && tested(r, door) && !allowed(r, door))
                        .min_by_key(|r| *r != "anonymous")
                        .cloned()
                        .unwrap_or_else(|| "anonymous".into());
                    let evidence = [cell(q, &o.name, door, Access::Delete), cell(q, &o.name, strict, Access::Delete)]
                        .into_iter()
                        .flatten()
                        .map(|c| c.ledger_ref.clone())
                        .collect();
                    candidates.push(Candidate {
                        kind: Kind::Delete,
                        object: o.name.clone(),
                        resource: o.resource.clone(),
                        owner: p.clone(),
                        attacker: q.clone(),
                        attacker_kind: kind,
                        door: (*door).clone(),
                        intent: vec![(*strict).clone()],
                        negative,
                        id_sources,
                        evidence,
                    });
                }
            }
        }
    }
    let cells = m.cells.iter().filter(|c: &&Cell| c.access == Access::Read || c.access == Access::Delete).count();
    Analysis { candidates, leads, cells }
}

/// The lattice as Markdown: per object, principal × door, `✓` allowed, `·` denied; read cells list the fields
/// seen. Contradictions and leads follow.
pub fn markdown(m: &Model, a: &Analysis, scope: &ScopeFile) -> String {
    let mut s = format!(
        "## Access Lattice\n\n{} cells tested ({} requests), every cell the usage implies. {} contradictions, {} cross-principal flows without one (leads).\n",
        a.cells,
        m.requests,
        a.candidates.len(),
        a.leads.len()
    );
    for o in m.objects.values() {
        // A collection belongs in this object's table only if its owner sees the object there.
        let relevant = |c: &Cell| {
            !c.door.is_collection()
                || m.cells.iter().any(|x| x.object == o.name && x.door == c.door && x.principal == o.owner && x.allowed)
        };
        let doors: Vec<&Door> = {
            let mut v: Vec<&Door> =
                m.cells.iter().filter(|c| c.object == o.name && relevant(c)).map(|c| &c.door).collect();
            v.sort();
            v.dedup();
            v
        };
        if doors.is_empty() {
            continue;
        }
        s.push_str(&format!("\n**{} `{}`** (owner {})\n\n| Principal |", o.resource, o.name, o.owner));
        for d in &doors {
            s.push_str(&format!(" {} |", d.describe(scope).replace('|', "\\|")));
        }
        s.push_str("\n|---|");
        s.push_str(&"---|".repeat(doors.len()));
        s.push('\n');
        for q in &m.principals {
            s.push_str(&format!("| {q} |"));
            for d in &doors {
                let c = m.cells.iter().find(|c| c.principal == *q && c.object == o.name && c.door == **d);
                let mark = match c {
                    None => "".to_string(),
                    Some(c) if c.access == Access::Delete => {
                        if c.allowed {
                            "✓ deleted".into()
                        } else {
                            "·".into()
                        }
                    }
                    Some(c) if c.fields.is_empty() => {
                        if c.allowed {
                            "✓".into()
                        } else {
                            "·".into()
                        }
                    }
                    Some(c) => format!("✓ {}", c.fields.iter().cloned().collect::<Vec<_>>().join(", ")),
                };
                s.push_str(&format!(" {mark} |"));
            }
            s.push('\n');
        }
    }
    if !a.candidates.is_empty() {
        s.push_str("\n**Contradictions** (each becomes a generated test)\n\n");
        for c in &a.candidates {
            let what = match &c.kind {
                Kind::Read { field } => format!("reads `{field}` of {}", c.object),
                Kind::Delete => format!("deletes {}", c.object),
            };
            let strict: Vec<String> = c.intent.iter().map(|d| d.describe(scope)).collect();
            s.push_str(&format!(
                "- {} ({:?}) {what} through {}; denied through {}\n",
                c.attacker,
                c.attacker_kind,
                c.door.describe(scope),
                strict.join(", ")
            ));
        }
    }
    if !a.leads.is_empty() {
        s.push_str(
            "\n**Leads** (another principal sees it, but no door of the app's own denies it: no intent signal)\n\n",
        );
        for l in &a.leads {
            s.push_str(&format!(
                "- {} sees `{}` of {} (owner {}) through {}\n",
                l.viewer,
                l.field,
                l.object,
                l.owner,
                l.door.describe(scope)
            ));
        }
    }
    s
}
