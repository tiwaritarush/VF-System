//! Classification of a verified finding: derived from its oracle class and vulnerability type, never from
//! text. The first hop (type → CWE) and the WSTG, NIST SP 800-53 and Cheat Sheet links are **vf-authored**
//! and labeled so; OWASP Top 10, API Top 10 and ASVS come from the publishers' own CWE lists in the snapshot.

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::{Kb, KbError};

/// The version of vf's own mapping tables below. Recorded with every classification.
pub const MAPPING_VERSION: &str = "vf-class/1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub id: String,
    pub title: String,
    /// `"vf-authored"`, or the snapshot source the link came from (`"owasp-top10-2021"`, …).
    pub from: String,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    pub cwe: Vec<Tag>,
    pub owasp_top10: Vec<Tag>,
    pub api_top10: Vec<Tag>,
    pub asvs: Vec<Tag>,
    pub wstg: Vec<Tag>,
    pub nist: Vec<Tag>,
    pub cheatsheets: Vec<Tag>,
    pub snapshot: String,
    pub mapping: String,
}

/// vf's vulnerability type → CWE. The oracle class refines it: a readable credential is CWE-522 as well.
pub fn cwes_for(vuln_type: &str, credential_obtained: bool) -> Vec<u32> {
    let mut v: Vec<u32> = match vuln_type {
        "bola" | "idor" => vec![639],
        "bfla" => vec![285],
        "broken_access_control" => vec![863],
        // The privilege is mismanaged (269) because an authorization check is missing or wrong (285).
        "privilege_escalation" => vec![269, 285],
        "mass_assignment" => vec![915],
        "sensitive_data_exposure" | "information_disclosure" => vec![200],
        "user_enumeration" => vec![204],
        "race_condition" => vec![362],
        _ => vec![],
    };
    if credential_obtained && !v.contains(&522) {
        v.push(522);
    }
    v
}

/// The CWE a weakness is a child of in MITRE's Research Concepts view (CWE-1000), transcribed for the CWEs
/// vf classifies into (the CWE XML isn't in every snapshot). Used only when a framework maps nothing to the
/// CWE itself; the tag then says which parent it came through.
pub fn parent_of(cwe: u32) -> Option<u32> {
    match cwe {
        863 | 862 => Some(285),
        639 => Some(863),
        285 | 269 => Some(284),
        915 => Some(913),
        200 => Some(668),
        204 => Some(203),
        _ => None,
    }
}

/// vf's vulnerability type → WSTG tests (the test that would have found it).
pub fn wstg_for(vuln_type: &str) -> &'static [&'static str] {
    match vuln_type {
        "bola" | "idor" => &["WSTG-ATHZ-04", "WSTG-APIT-02"],
        "bfla" => &["WSTG-ATHZ-02", "WSTG-APIT-04"],
        "broken_access_control" => &["WSTG-ATHZ-02"],
        "privilege_escalation" => &["WSTG-ATHZ-03"],
        "mass_assignment" => &["WSTG-INJT-20", "WSTG-ATHZ-03"],
        "sensitive_data_exposure" | "information_disclosure" => &["WSTG-APIT-03"],
        "user_enumeration" => &["WSTG-IDNT-04"],
        "race_condition" => &["WSTG-BUSL-04"],
        _ => &[],
    }
}

/// vf's CWE → NIST SP 800-53 Rev. 5 control ids (OSCAL ids).
fn nist_for(cwe: u32) -> &'static [&'static str] {
    match cwe {
        639 | 285 | 284 | 863 | 200 => &["ac-3"],
        269 => &["ac-6"],
        915 => &["ac-3", "si-10"],
        522 => &["ia-5"],
        204 => &["si-11"],
        _ => &[],
    }
}

/// vf's CWE → OWASP Cheat Sheet titles (as the Cheat Sheet index lists them).
fn cheatsheets_for(cwe: u32) -> &'static [&'static str] {
    match cwe {
        639 => &["Insecure Direct Object Reference Prevention Cheat Sheet", "Authorization Cheat Sheet"],
        285 | 284 | 863 | 269 => &["Authorization Cheat Sheet"],
        915 => &["Mass Assignment Cheat Sheet"],
        200 => &["REST Security Cheat Sheet"],
        522 => &["Secrets Management Cheat Sheet"],
        204 => &["Authentication Cheat Sheet"],
        _ => &[],
    }
}

/// Classify a finding of `vuln_type`. `credential_obtained`: the evidence shows the attacker obtained a
/// credential (a credential canary fired).
pub fn classify(kb: &Kb, vuln_type: &str, credential_obtained: bool) -> Result<Classification, KbError> {
    let c = kb.conn();
    let mut out = Classification { snapshot: kb.snapshot()?, mapping: MAPPING_VERSION.into(), ..Default::default() };
    let cwes = cwes_for(vuln_type, credential_obtained);
    for &id in &cwes {
        let title = kb.cwe_name(id)?.unwrap_or_default();
        out.cwe.push(Tag {
            id: format!("CWE-{id}"),
            title,
            from: "vf-authored".into(),
            url: Some(format!("https://cwe.mitre.org/data/definitions/{id}.html")),
        });
        // A framework's own mapping for this CWE; if it has none, its nearest parent's, labeled as such.
        let crosswalk = |sql: &str, source: &str| -> Result<Vec<Tag>, KbError> {
            let mut at = Some(id);
            let mut hops = Vec::new();
            while let Some(cwe) = at {
                let mut st = c.prepare(sql)?;
                let rows = st.query_map([cwe], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
                })?;
                let found: Vec<_> = rows.collect::<Result<_, _>>()?;
                if !found.is_empty() {
                    let from = if hops.is_empty() {
                        source.to_string()
                    } else {
                        format!("{source} via CWE-{cwe} (parent of {}, CWE hierarchy)", hops.join(" → "))
                    };
                    return Ok(found
                        .into_iter()
                        .map(|(id, title, url)| Tag { id, title, from: from.clone(), url })
                        .collect());
                }
                hops.push(format!("CWE-{cwe}"));
                at = parent_of(cwe);
            }
            Ok(Vec::new())
        };
        for t in crosswalk(
            "SELECT t.id, t.title, t.url FROM top10_cwe m JOIN top10 t ON t.id = m.category WHERE m.cwe = ?1 ORDER BY t.id",
            "owasp-top10-2021",
        )? {
            push(&mut out.owasp_top10, t);
        }
        for t in crosswalk(
            "SELECT t.id, t.title, t.url FROM api_top10_cwe m JOIN api_top10 t ON t.id = m.category WHERE m.cwe = ?1 ORDER BY t.id",
            "owasp-api-top10-2023",
        )? {
            push(&mut out.api_top10, t);
        }
        // ASVS requirements mapped to this CWE, access-control chapter first, then by level.
        for t in crosswalk(
            "SELECT a.id, a.text, NULL FROM asvs_cwe m JOIN asvs a ON a.id = m.requirement WHERE m.cwe = ?1
             ORDER BY (a.chapter NOT LIKE 'V4 %'), a.level, a.id",
            "owasp-asvs-4.0.3",
        )? {
            push(&mut out.asvs, t);
        }
        for n in nist_for(id) {
            if let Ok((label, title)) = c.query_row("SELECT label, title FROM nist WHERE id = ?1", [n], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }) {
                push(&mut out.nist, Tag { id: label, title, from: "vf-authored".into(), url: None });
            }
        }
        for t in cheatsheets_for(id) {
            if let Ok(url) =
                c.query_row("SELECT url FROM cheatsheet WHERE title = ?1", params![t], |r| r.get::<_, String>(0))
            {
                push(
                    &mut out.cheatsheets,
                    Tag { id: t.to_string(), title: t.to_string(), from: "vf-authored".into(), url: Some(url) },
                );
            }
        }
    }
    // A framework's direct mappings first; ones reached through a parent CWE after them.
    for tags in [&mut out.owasp_top10, &mut out.api_top10, &mut out.asvs] {
        tags.sort_by_key(|t| t.from.contains(" via "));
    }
    for w in wstg_for(vuln_type) {
        if let Ok((name, url)) = c.query_row("SELECT name, url FROM wstg WHERE id = ?1", [w], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            push(&mut out.wstg, Tag { id: w.to_string(), title: name, from: "vf-authored".into(), url: Some(url) });
        }
    }
    Ok(out)
}

fn push(v: &mut Vec<Tag>, t: Tag) {
    if !v.iter().any(|x| x.id == t.id) {
        v.push(t);
    }
}

impl Classification {
    /// One Markdown line per framework, for a report.
    pub fn markdown(&self) -> String {
        let fmt = |tags: &[Tag], max: usize| -> String {
            let shown: Vec<String> = tags
                .iter()
                .take(max)
                .map(|t| match &t.url {
                    Some(u) => format!("[{}]({u})", t.id),
                    None => t.id.clone(),
                })
                .collect();
            let more = tags.len().saturating_sub(max);
            if more > 0 { format!("{} (+{more} more)", shown.join(", ")) } else { shown.join(", ") }
        };
        let cwe: Vec<String> =
            self.cwe.iter().map(|t| format!("CWE-{} {}", t.id.trim_start_matches("CWE-"), t.title)).collect();
        let mut s = String::new();
        s.push_str(&format!("| CWE | {} (vf-authored from the oracle class) |\n", cwe.join("; ")));
        s.push_str(&format!("| OWASP Top 10 2021 | {} |\n", fmt(&self.owasp_top10, 4)));
        s.push_str(&format!("| OWASP API Top 10 2023 | {} |\n", fmt(&self.api_top10, 4)));
        s.push_str(&format!("| ASVS 4.0.3 | {} |\n", fmt(&self.asvs, 4)));
        s.push_str(&format!("| WSTG | {} (vf-authored) |\n", fmt(&self.wstg, 4)));
        s.push_str(&format!("| NIST SP 800-53 | {} (vf-authored) |\n", fmt(&self.nist, 4)));
        s.push_str(&format!("| Fix | {} (vf-authored) |\n", fmt(&self.cheatsheets, 3)));
        s
    }
}
