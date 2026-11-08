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

use crate::{Access, Cell, Channel, Door, Model};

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
    /// Where the negative control acts, when it isn't the allowing door: an anonymous attacker has no one
    /// below it for that door to refuse, so its negative control is itself through the stricter door, which
    /// does refuse it (the thing isn't simply public).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_door: Option<Door>,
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

/// A canary another principal saw in a browser channel: the rendered DOM, or a stream the page opened.
#[derive(Debug, Clone, Serialize)]
pub struct BrowserSighting {
    pub object: String,
    pub field: String,
    pub owner: String,
    pub viewer: String,
    pub door: Door,
    pub channel: Channel,
}

pub struct Analysis {
    pub candidates: Vec<Candidate>,
    pub leads: Vec<Lead>,
    /// Cross-principal canaries in browser channels (DOM, SSE), wherever they were.
    pub browser: Vec<BrowserSighting>,
    /// Read and delete cells tested ÷ cells the usage implies.
    pub cells: usize,
}

pub fn analyze(m: &Model, scope: &ScopeFile) -> Analysis {
    let cell = |q: &str, o: &str, d: &Door, a: Access| {
        m.cells.iter().find(|c| c.principal == q && c.object == o && c.door == *d && c.access == a)
    };
    let mut candidates: Vec<Candidate> = Vec::new();
    // A rendered page can't be re-requested as proof (its data comes from the requests behind it), so DOM
    // cells never become a test's door; they're reported as browser-channel sightings.
    let is_dom = |d: &Door| m.cells.iter().any(|c| c.door == *d && c.channel == Channel::Dom);
    let mut browser = Vec::new();
    for c in &m.cells {
        if !matches!(c.channel, Channel::Dom | Channel::Sse) || c.fields.is_empty() {
            continue;
        }
        let Some(o) = m.objects.get(&c.object) else { continue };
        if c.principal == o.owner || attacker_kind(scope, &c.principal, &o.owner).is_none() {
            continue;
        }
        for f in &c.fields {
            browser.push(BrowserSighting {
                object: o.name.clone(),
                field: f.clone(),
                owner: o.owner.clone(),
                viewer: c.principal.clone(),
                door: c.door.clone(),
                channel: c.channel,
            });
        }
    }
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
                let allow: Vec<&Door> = doors.iter().copied().filter(|d| !is_dom(d) && sees(q, d)).collect();
                let deny: Vec<&Door> =
                    doors.iter().copied().filter(|d| !is_dom(d) && sees(p, d) && !sees(q, d)).collect();
                if allow.is_empty() {
                    continue;
                }
                if deny.is_empty() {
                    // Seen everywhere the owner sees it: no door of the app's own says otherwise.
                    let door = allow.iter().copied().min_by_key(|d| d.is_collection()).expect("non-empty");
                    leads.push(Lead {
                        object: o.name.clone(),
                        field: f.clone(),
                        owner: p.clone(),
                        viewer: q.clone(),
                        door: door.clone(),
                    });
                    continue;
                }
                // Every door that shows it is its own exposure (a detail page, a stream, an export).
                for door in allow {
                    let key =
                        (o.resource.clone(), f.clone(), format!("{kind:?}"), door.generic(&o.name), "read".to_string());
                    if !seen.insert(key) {
                        continue;
                    }
                    let refused = m
                        .principals
                        .iter()
                        .filter(|r| *r != p && *r != q && !sees(r, door))
                        .min_by_key(|r| *r != "anonymous")
                        .cloned();
                    let (negative, negative_door) = negative_control(refused, q, deny[0]);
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
                        intent: deny.iter().take(2).map(|d| (*d).clone()).collect(),
                        negative,
                        negative_door,
                        id_sources: id_sources.clone(),
                        evidence,
                    });
                }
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
                    let refused = m
                        .principals
                        .iter()
                        .filter(|r| *r != p && *r != q && tested(r, door) && !allowed(r, door))
                        .min_by_key(|r| *r != "anonymous")
                        .cloned();
                    let (negative, negative_door) = negative_control(refused, q, strict);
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
                        negative_door,
                        id_sources,
                        evidence,
                    });
                }
            }
        }
    }
    let cells = m.cells.iter().filter(|c: &&Cell| c.access == Access::Read || c.access == Access::Delete).count();
    Analysis { candidates, leads, browser, cells }
}

/// The negative control for attacker `q`: a principal the allowing door refuses; failing that, anonymous on
/// the same door (if anonymous sees it too, G5 says so and the anonymous candidate is the real one). When the
/// attacker is anonymous itself there's no one below it: the control is anonymous through the stricter door,
/// which refuses it by construction. Never the attacker on the allowing door, which would always fire.
fn negative_control(refused: Option<String>, q: &str, stricter: &Door) -> (String, Option<Door>) {
    match refused {
        Some(r) => (r, None),
        None if q != "anonymous" => ("anonymous".into(), None),
        None => ("anonymous".into(), Some(stricter.clone())),
    }
}

/// The lattice as Markdown: per object, principal × door, `✓` allowed, `·` denied; read cells list the fields
/// seen. Contradictions and leads follow.
pub fn markdown(m: &Model, a: &Analysis, scope: &ScopeFile) -> String {
    let coverage = if m.gaps.is_empty() {
        "every cell the usage implies".to_string()
    } else {
        format!("every cell the usage implies except {} gap(s), listed below", m.gaps.len())
    };
    let mut s = format!(
        "## Access Lattice\n\n{} cells tested ({} requests), {coverage}. {} contradictions, {} cross-principal flows without one (leads).\n",
        a.cells,
        m.requests,
        a.candidates.len(),
        a.leads.len()
    );
    if !m.gaps.is_empty() {
        s.push_str("\n**Not tested**\n\n");
        for g in &m.gaps {
            s.push_str(&format!("- {g}\n"));
        }
    }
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
    if !a.browser.is_empty() {
        s.push_str("\n**Browser channel** (seen by another principal in a real browser, through vf's proxy)\n\n");
        for b in &a.browser {
            s.push_str(&format!(
                "- {} sees `{}` of {} (owner {}) in the {} of {}\n",
                b.viewer,
                b.field,
                b.object,
                b.owner,
                match b.channel {
                    Channel::Dom => "rendered DOM",
                    Channel::Sse => "event stream",
                    _ => "page traffic",
                },
                b.door.describe(scope)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn door(path: &str) -> Door {
        Door { door: "api".into(), method: vf_core::dsl::Method::Get, path: path.into() }
    }

    #[test]
    fn the_negative_control_is_never_the_attacker_on_the_allowing_door() {
        let strict = door("/reports/{rep}");
        // A principal the door refuses is the control, on the same door.
        assert_eq!(negative_control(Some("C_member".into()), "B_member", &strict), ("C_member".into(), None));
        // None refused, attacker signed in: anonymous on the same door (G5 then says if it's public).
        assert_eq!(negative_control(None, "B_member", &strict), ("anonymous".into(), None));
        // The attacker is anonymous: anonymous through the stricter door, which refuses it.
        assert_eq!(negative_control(None, "anonymous", &strict), ("anonymous".into(), Some(strict.clone())));
    }
}
