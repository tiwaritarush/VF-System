//! Version-based exposure: components fingerprinted from responses, matched to advisories by version.
//!
//! **Never a finding.** An exposure says "this version is listed as affected"; nothing was exercised. It has
//! its own type, no path to `Finding`, and its own report section, labeled unverified. It becomes a finding
//! only if a test with a real oracle reproduces it and passes the gates.

use regex::Regex;
use rusqlite::params;
use serde::Serialize;

use crate::{Kb, KbError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Component {
    /// A package from an ecosystem the GitHub Advisory Database covers.
    Package { ecosystem: String, name: String },
    /// A product as CVE records name it.
    Product { vendor: String, product: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Sighting {
    pub component: Component,
    pub version: String,
    /// Where it was seen, e.g. `GET /static/app.js` or `Server header`.
    pub seen: String,
    /// The text that gave the version away.
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Advisory {
    pub id: String,
    pub cves: Vec<String>,
    pub summary: String,
    pub severity: Option<String>,
    pub fixed: Option<String>,
    /// CISA KEV: known exploited, with the date it was added.
    pub kev: Option<String>,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Exposure {
    pub sighting: Sighting,
    pub advisories: Vec<Advisory>,
}

/// vf-authored fingerprints: a version string that identifies a component. Data, not code.
struct Rule {
    /// The whole pattern must match; group 1 is the version.
    pattern: &'static str,
    /// Matched against a response body, or a `header:<name>` value.
    on: &'static str,
    component: fn() -> Component,
}

const RULES: &[Rule] = &[
    Rule {
        pattern: r"(?s)@license[\s*]+Lodash\b.*?\bVERSION\s*=\s*'(\d+\.\d+\.\d+)'",
        on: "body",
        component: || Component::Package { ecosystem: "npm".into(), name: "lodash".into() },
    },
    Rule {
        pattern: r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
        on: "body",
        component: || Component::Package { ecosystem: "npm".into(), name: "jquery".into() },
    },
    Rule {
        pattern: r"^Apache/(\d+\.\d+\.\d+)",
        on: "header:server",
        component: || Component::Product {
            vendor: "Apache Software Foundation".into(),
            product: "Apache HTTP Server".into(),
        },
    },
    Rule {
        pattern: r"^nginx/(\d+\.\d+\.\d+)",
        on: "header:server",
        component: || Component::Product { vendor: "F5".into(), product: "NGINX".into() },
    },
];

/// Every component a response gives away. `seen` names the request.
pub fn fingerprint(seen: &str, headers: &[(String, String)], body: &str) -> Vec<Sighting> {
    let mut out = Vec::new();
    for r in RULES {
        let re = Regex::new(r.pattern).expect("fingerprint patterns are valid");
        let (text, where_): (Vec<&str>, String) = match r.on.strip_prefix("header:") {
            Some(h) => (
                headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(h)).map(|(_, v)| v.as_str()).collect(),
                format!("{seen}, {h} header"),
            ),
            None => (vec![body], seen.to_string()),
        };
        for t in text {
            if let Some(c) = re.captures(t) {
                let ev: String = c[0].chars().rev().take(80).collect::<Vec<_>>().into_iter().rev().collect();
                out.push(Sighting {
                    component: (r.component)(),
                    version: c[1].to_string(),
                    seen: where_.clone(),
                    evidence: ev,
                });
            }
        }
    }
    out
}

/// Compare dotted numeric versions (`4.17.15` < `4.17.19`); a pre-release suffix sorts before the release.
pub fn cmp_version(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |v: &str| -> (Vec<u64>, bool) {
        let (core, pre) = match v.split_once(['-', '+']) {
            Some((c, _)) => (c, v.contains('-')),
            None => (v, false),
        };
        (core.split('.').map(|p| p.parse().unwrap_or(0)).collect(), pre)
    };
    let ((mut x, xp), (mut y, yp)) = (parse(a), parse(b));
    let n = x.len().max(y.len());
    x.resize(n, 0);
    y.resize(n, 0);
    x.cmp(&y).then_with(|| yp.cmp(&xp))
}

/// What the snapshot lists against this sighting, with KEV status.
pub fn matches(kb: &Kb, s: &Sighting) -> Result<Exposure, KbError> {
    use std::cmp::Ordering::*;
    let c = kb.conn();
    let mut advisories = Vec::new();
    let kev = |cve: &str| -> Option<String> {
        c.query_row("SELECT date_added FROM kev WHERE cve = ?1", [cve], |r| r.get(0)).ok()
    };
    match &s.component {
        Component::Package { ecosystem, name } => {
            let mut st = c.prepare(
                "SELECT a.id, a.summary, a.severity, a.aliases, a.url, r.introduced, r.fixed, r.last_affected
                 FROM advisory_range r JOIN advisory a ON a.id = r.advisory
                 WHERE lower(r.ecosystem) = lower(?1) AND r.package = ?2 ORDER BY a.id",
            )?;
            let rows = st.query_map(params![ecosystem, name], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })?;
            for row in rows {
                let (id, summary, severity, aliases, url, intro, fixed, last) = row?;
                let v = s.version.as_str();
                let after_intro = intro == "0" || cmp_version(v, &intro) != Less;
                let before_end = match (&fixed, &last) {
                    (Some(f), _) => cmp_version(v, f) == Less,
                    (None, Some(l)) => cmp_version(v, l) != Greater,
                    (None, None) => true,
                };
                if after_intro && before_end && !advisories.iter().any(|a: &Advisory| a.id == id) {
                    let cves: Vec<String> =
                        aliases.split(',').filter(|a| a.starts_with("CVE-")).map(String::from).collect();
                    let kev = cves.iter().find_map(|c| kev(c));
                    advisories.push(Advisory { id, cves, summary, severity, fixed, kev, url });
                }
            }
        }
        Component::Product { vendor, product } => {
            let mut st = c.prepare(
                "SELECT a.cve, v.title, v.cvss, a.version, a.less_than, a.less_than_or_equal
                 FROM cve_affected a JOIN cve v ON v.id = a.cve
                 WHERE lower(a.vendor) = lower(?1) AND lower(a.product) = lower(?2) ORDER BY a.cve",
            )?;
            let rows = st.query_map(params![vendor, product], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            })?;
            for row in rows {
                let (cve, title, cvss, version, lt, le) = row?;
                let v = s.version.as_str();
                // CNAs write versions as free text ("Apache HTTP Server 2.4 2.4.49", "prior to 4.17.21"):
                // read the version number out of it, and "prior to"/"before" as an upper bound.
                let Some(stated) = last_version(&version) else { continue };
                let lower = version.to_ascii_lowercase();
                let upper_only = ["prior to", "before", "<"].iter().any(|k| lower.trim_start().starts_with(k));
                let hit = match (&lt, &le, upper_only) {
                    (_, _, true) => cmp_version(v, &stated) == Less,
                    (Some(l), _, _) => cmp_version(v, &stated) != Less && cmp_version(v, l) == Less,
                    (None, Some(l), _) => cmp_version(v, &stated) != Less && cmp_version(v, l) != Greater,
                    (None, None, _) => cmp_version(v, &stated) == Equal,
                };
                if hit && !advisories.iter().any(|a: &Advisory| a.id == cve) {
                    let kev = kev(&cve);
                    advisories.push(Advisory {
                        url: format!("https://www.cve.org/CVERecord?id={cve}"),
                        id: cve.clone(),
                        cves: vec![cve],
                        summary: title,
                        severity: cvss,
                        fixed: None,
                        kev,
                    });
                }
            }
        }
    }
    // Known exploited first.
    advisories.sort_by(|a, b| b.kev.is_some().cmp(&a.kev.is_some()).then(a.id.cmp(&b.id)));
    Ok(Exposure { sighting: s.clone(), advisories })
}

/// The last dotted version number in a free-text version field, if any.
fn last_version(text: &str) -> Option<String> {
    let re = Regex::new(r"\d+(?:\.\d+)+").expect("valid");
    re.find_iter(text).last().map(|m| m.as_str().to_string())
}

/// The report section. Always separate from findings, always labeled unverified.
pub fn markdown(exposures: &[Exposure], snapshot: &str) -> String {
    let mut s = String::from(
        "## Version-based exposure (unverified)\n\n> These come from version strings the target gave away, matched to advisories by \
         version. Nothing was exercised: **none of them is a finding**, and none is counted as one.\n\n",
    );
    if exposures.is_empty() {
        s.push_str("No component versions matched an advisory.\n");
        return s;
    }
    s.push_str("| Component | Version | Seen | Advisory | Known exploited (CISA KEV) | Fixed in |\n|---|---|---|---|---|---|\n");
    for e in exposures {
        let comp = match &e.sighting.component {
            Component::Package { ecosystem, name } => format!("{name} ({ecosystem})"),
            Component::Product { product, .. } => product.clone(),
        };
        if e.advisories.is_empty() {
            s.push_str(&format!("| {comp} | {} | {} | none listed | | |\n", e.sighting.version, e.sighting.seen));
        }
        for a in &e.advisories {
            let cve = if a.cves.is_empty() || a.cves == [a.id.clone()] {
                String::new()
            } else {
                format!(" ({})", a.cves.join(", "))
            };
            s.push_str(&format!(
                "| {comp} | {} | {} | [{}]({}){cve}: {} | {} | {} |\n",
                e.sighting.version,
                e.sighting.seen,
                a.id,
                a.url,
                a.summary,
                a.kev.as_deref().map(|d| format!("**yes**, since {d}")).unwrap_or_else(|| "no".into()),
                a.fixed.as_deref().unwrap_or("-"),
            ));
        }
    }
    s.push_str(&format!(
        "\nAdvisories from KB snapshot `{}`; fingerprints are vf-authored.\n",
        &snapshot[..snapshot.len().min(12)]
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(cmp_version("4.17.15", "4.17.19"), Less);
        assert_eq!(cmp_version("4.17.21", "4.17.21"), Equal);
        assert_eq!(cmp_version("2.4.50", "2.4.49"), Greater);
        assert_eq!(cmp_version("4.10.0", "4.9.9"), Greater, "not lexical");
        assert_eq!(cmp_version("1.0.0-rc1", "1.0.0"), Less, "a pre-release comes first");
        assert_eq!(cmp_version("1.0", "1.0.0"), Equal);
    }

    #[test]
    fn fingerprints_read_banners_and_headers() {
        let js = "/**\n * @license\n * Lodash <https://lodash.com/>\n */\n;(function() {\n  var VERSION = '4.17.15';";
        let s = fingerprint("GET /static/app.js", &[("server".into(), "Apache/2.4.49 (Unix)".into())], js);
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].version.as_str(), &s[0].component),
            ("4.17.15", &Component::Package { ecosystem: "npm".into(), name: "lodash".into() })
        );
        assert_eq!(s[1].version, "2.4.49");
        assert!(fingerprint("x", &[], "var VERSION = '4.17.15'").is_empty(), "a bare VERSION isn't lodash");
    }
}
