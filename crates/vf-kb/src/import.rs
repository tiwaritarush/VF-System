//! Importers, one per source format. Each reads the files as published and fails on anything malformed:
//! a snapshot never holds half a source.

use std::path::{Path, PathBuf};

use quick_xml::Reader;
use quick_xml::events::{BytesStart, BytesText, Event};
use regex::Regex;
use rusqlite::{Transaction, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::sources::ALL;
use crate::{KbError, SourceInfo, bad};

struct Files {
    list: Vec<(PathBuf, Vec<u8>)>,
}

impl Files {
    /// The file, or every `*.json`/`*.md` file of the directory, sorted by name.
    fn read(path: &Path) -> Result<Option<Self>, KbError> {
        if path.is_file() {
            return Ok(Some(Self { list: vec![(path.to_path_buf(), std::fs::read(path)?)] }));
        }
        if !path.is_dir() {
            return Ok(None);
        }
        let mut names: Vec<PathBuf> = std::fs::read_dir(path)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json" || x == "md" || x == "xml"))
            .collect();
        names.sort();
        let mut list = Vec::new();
        for n in names {
            let b = std::fs::read(&n)?;
            list.push((n, b));
        }
        Ok((!list.is_empty()).then_some(Self { list }))
    }

    fn sha256(&self) -> String {
        let mut h = Sha256::new();
        for (p, b) in &self.list {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            h.update(format!("{name} {}\n", hex::encode(Sha256::digest(b))).as_bytes());
        }
        hex::encode(h.finalize())
    }
}

fn text(p: &Path, b: &[u8]) -> Result<String, KbError> {
    String::from_utf8(b.to_vec()).map_err(|_| bad(p, "not UTF-8"))
}

fn json(p: &Path, b: &[u8]) -> Result<Value, KbError> {
    serde_json::from_slice(b).map_err(|e| bad(p, format!("invalid JSON: {e}")))
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_default()
}

fn index(tx: &Transaction<'_>, kind: &str, id: &str, title: &str, body: &str) -> Result<(), KbError> {
    tx.execute("INSERT OR REPLACE INTO record VALUES (?1, ?2, ?3, ?4)", params![kind, id, title, body])?;
    tx.execute("INSERT INTO search (kind, id, title, body) VALUES (?1, ?2, ?3, ?4)", params![kind, id, title, body])?;
    Ok(())
}

fn cwe_name(tx: &Transaction<'_>, id: u32, name: &str) -> Result<(), KbError> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if tx.execute("INSERT OR IGNORE INTO cwe VALUES (?1, ?2)", params![id, name])? == 1 {
        index(tx, "cwe", &id.to_string(), &format!("CWE-{id} {name}"), "")?;
    }
    Ok(())
}

pub(crate) fn all(dir: &Path, tx: &Transaction<'_>) -> Result<Vec<SourceInfo>, KbError> {
    let mut out = Vec::new();
    for src in ALL {
        let Some(files) = Files::read(&dir.join(src.path))? else { continue };
        let (records, version) = match src.name {
            "mitre-cwe" => mitre_cwe(tx, &files)?,
            "mitre-capec" => mitre_capec(tx, &files)?,
            "owasp-top10-2021" => (top10(tx, &files)?, Some("2021".to_string())),
            "owasp-api-top10-2023" => (api_top10(tx, &files)?, Some("2023".to_string())),
            "owasp-asvs-4.0.3" => asvs(tx, &files)?,
            "owasp-wstg" => (wstg(tx, &files)?, None),
            "owasp-cheatsheets" => (cheatsheets(tx, &files)?, None),
            "nist-sp800-53-rev5" => nist(tx, &files)?,
            "cisa-kev" => kev(tx, &files)?,
            "ghsa" => (osv_records(tx, &files, true)?, None),
            "cve" => (cve(tx, &files)?, None),
            "osv" => (osv_records(tx, &files, false)?, None),
            "nvd" => (nvd(tx, &files)?, None),
            "epss" => epss(tx, &files)?,
            other => return Err(KbError::Other(format!("no importer for {other}"))),
        };
        out.push(SourceInfo {
            name: src.name.into(),
            version,
            license: src.license.into(),
            url: src.url.into(),
            files: files.list.len() as u32,
            sha256: files.sha256(),
            records,
        });
    }
    Ok(out)
}

/// OWASP Top 10 2021 pages: `# A01:2021 – Title` and the "List of Mapped CWEs" section.
fn top10(tx: &Transaction<'_>, f: &Files) -> Result<u32, KbError> {
    let head = Regex::new(r"(?m)^# (A\d{2}:2021)\s+[–-]\s+([^!\n]+)").expect("valid");
    let cwe = Regex::new(r"\[CWE-(\d+)\s+([^\]]+)\]\(").expect("valid");
    let mut n = 0;
    for (p, b) in &f.list {
        let t = text(p, b)?;
        let h = head.captures(&t).ok_or_else(|| bad(p, "no \"# Axx:2021 – title\" heading"))?;
        let (id, title) = (h[1].to_string(), h[2].trim().to_string());
        let mapped = t.split("## List of Mapped CWEs").nth(1).ok_or_else(|| bad(p, "no \"List of Mapped CWEs\""))?;
        let slug = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        tx.execute(
            "INSERT INTO top10 VALUES (?1, ?2, ?3)",
            params![id, title, format!("https://owasp.org/Top10/{slug}/")],
        )?;
        let mut cwes = Vec::new();
        for c in cwe.captures_iter(mapped) {
            let num: u32 = c[1].parse().map_err(|_| bad(p, "bad CWE number"))?;
            cwe_name(tx, num, &c[2])?;
            tx.execute("INSERT OR IGNORE INTO top10_cwe VALUES (?1, ?2)", params![id, num])?;
            cwes.push(format!("CWE-{num}"));
        }
        if cwes.is_empty() {
            return Err(bad(p, "no mapped CWEs"));
        }
        index(tx, "owasp_top10", &id, &format!("{id} {title}"), &cwes.join(" "))?;
        n += 1;
    }
    Ok(n)
}

/// OWASP API Security Top 10 2023 pages: `# API1:2023 Title`, and the CWEs its references list.
fn api_top10(tx: &Transaction<'_>, f: &Files) -> Result<u32, KbError> {
    let head = Regex::new(r"(?m)^# (API\d+:2023)\s+(.+)$").expect("valid");
    let cwe = Regex::new(r"CWE-(\d+):\s*([^\]\n]+)\]").expect("valid");
    let mut n = 0;
    for (p, b) in &f.list {
        let t = text(p, b)?;
        let h = head.captures(&t).ok_or_else(|| bad(p, "no \"# APIx:2023 title\" heading"))?;
        let (id, title) = (h[1].to_string(), h[2].trim().to_string());
        let slug = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        tx.execute(
            "INSERT INTO api_top10 VALUES (?1, ?2, ?3)",
            params![id, title, format!("https://owasp.org/API-Security/editions/2023/en/{slug}/")],
        )?;
        let mut cwes = Vec::new();
        for c in cwe.captures_iter(&t) {
            let num: u32 = c[1].parse().map_err(|_| bad(p, "bad CWE number"))?;
            cwe_name(tx, num, &c[2])?;
            tx.execute("INSERT OR IGNORE INTO api_top10_cwe VALUES (?1, ?2)", params![id, num])?;
            cwes.push(format!("CWE-{num}"));
        }
        index(tx, "owasp_api_top10", &id, &format!("{id} {title}"), &cwes.join(" "))?;
        n += 1;
    }
    Ok(n)
}

/// OWASP ASVS 4.0.3 flat JSON: chapters → sections → requirements, each with its CWE numbers.
fn asvs(tx: &Transaction<'_>, f: &Files) -> Result<(u32, Option<String>), KbError> {
    let (p, b) = &f.list[0];
    let v = json(p, b)?;
    let version = v.get("Version").and_then(Value::as_str).map(String::from);
    let chapters = v.get("Requirements").and_then(Value::as_array).ok_or_else(|| bad(p, "no Requirements"))?;
    let mut n = 0;
    for ch in chapters {
        let chapter = format!("{} {}", s(ch, "Shortcode"), s(ch, "Name"));
        for sec in ch.get("Items").and_then(Value::as_array).into_iter().flatten() {
            let section = format!("{} {}", s(sec, "Shortcode"), s(sec, "Name"));
            for r in sec.get("Items").and_then(Value::as_array).into_iter().flatten() {
                let id = s(r, "Shortcode").to_string();
                let desc = s(r, "Description").to_string();
                if id.is_empty() || desc.is_empty() {
                    return Err(bad(p, format!("requirement without id or text in {section}")));
                }
                let required =
                    |l: &str| r.get(l).and_then(|x| x.get("Required")).and_then(Value::as_bool) == Some(true);
                let level = if required("L1") {
                    1
                } else if required("L2") {
                    2
                } else {
                    3
                };
                tx.execute("INSERT INTO asvs VALUES (?1, ?2, ?3, ?4, ?5)", params![id, chapter, section, desc, level])?;
                for c in r.get("CWE").and_then(Value::as_array).into_iter().flatten() {
                    let num = c.as_i64().ok_or_else(|| bad(p, format!("{id}: CWE isn't a number")))?;
                    tx.execute("INSERT OR IGNORE INTO asvs_cwe VALUES (?1, ?2)", params![id, num])?;
                }
                index(tx, "asvs", &id, &format!("{id} {section}"), &desc)?;
                n += 1;
            }
        }
    }
    Ok((n, version))
}

/// OWASP WSTG checklist: categories → tests.
fn wstg(tx: &Transaction<'_>, f: &Files) -> Result<u32, KbError> {
    let (p, b) = &f.list[0];
    let v = json(p, b)?;
    let cats = v.get("categories").and_then(Value::as_object).ok_or_else(|| bad(p, "no categories"))?;
    let mut n = 0;
    for (cat, c) in cats {
        for t in c.get("tests").and_then(Value::as_array).into_iter().flatten() {
            let id = s(t, "id");
            if !id.starts_with("WSTG-") {
                return Err(bad(p, format!("{cat}: test id \"{id}\"")));
            }
            let objectives: Vec<&str> =
                t.get("objectives").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
            tx.execute("INSERT INTO wstg VALUES (?1, ?2, ?3, ?4)", params![id, cat, s(t, "name"), s(t, "reference")])?;
            index(tx, "wstg", id, &format!("{id} {}", s(t, "name")), &objectives.join(" "))?;
            n += 1;
        }
    }
    Ok(n)
}

/// OWASP Cheat Sheet Series index: `[Title Cheat Sheet](cheatsheets/X.md)`.
fn cheatsheets(tx: &Transaction<'_>, f: &Files) -> Result<u32, KbError> {
    let (p, b) = &f.list[0];
    let line = Regex::new(r"(?m)^\[([^\]]+ Cheat Sheet)\]\(cheatsheets/([A-Za-z0-9_\-]+)\.md\)").expect("valid");
    let mut n = 0;
    for c in line.captures_iter(&text(p, b)?) {
        let url = format!("https://cheatsheetseries.owasp.org/cheatsheets/{}.html", &c[2]);
        tx.execute("INSERT OR IGNORE INTO cheatsheet VALUES (?1, ?2)", params![&c[1], url])?;
        index(tx, "cheatsheet", &c[2], &c[1], "")?;
        n += 1;
    }
    if n == 0 {
        return Err(bad(p, "no cheat sheets listed"));
    }
    Ok(n)
}

/// NIST SP 800-53 Rev. 5, OSCAL catalog JSON: families → controls → enhancements.
fn nist(tx: &Transaction<'_>, f: &Files) -> Result<(u32, Option<String>), KbError> {
    let (p, b) = &f.list[0];
    let v = json(p, b)?;
    let cat = v.get("catalog").ok_or_else(|| bad(p, "not an OSCAL catalog"))?;
    let version = cat.get("metadata").and_then(|m| m.get("version")).and_then(Value::as_str).map(String::from);
    fn label(c: &Value) -> String {
        c.get("props")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|p| s(p, "name") == "label" && p.get("class").is_none())
            .map(|p| s(p, "value").to_string())
            .unwrap_or_else(|| s(c, "id").to_uppercase())
    }
    fn walk(tx: &Transaction<'_>, family: &str, c: &Value, n: &mut u32) -> Result<(), KbError> {
        let (id, title, l) = (s(c, "id"), s(c, "title"), label(c));
        tx.execute("INSERT INTO nist VALUES (?1, ?2, ?3, ?4)", params![id, l, title, family])?;
        index(tx, "nist", &l, &format!("{l} {title}"), family)?;
        *n += 1;
        for e in c.get("controls").and_then(Value::as_array).into_iter().flatten() {
            walk(tx, family, e, n)?;
        }
        Ok(())
    }
    let mut n = 0;
    for g in cat.get("groups").and_then(Value::as_array).ok_or_else(|| bad(p, "no control families"))? {
        let family = s(g, "title").to_string();
        for c in g.get("controls").and_then(Value::as_array).into_iter().flatten() {
            walk(tx, &family, c, &mut n)?;
        }
    }
    Ok((n, version))
}

/// CISA Known Exploited Vulnerabilities catalog.
fn kev(tx: &Transaction<'_>, f: &Files) -> Result<(u32, Option<String>), KbError> {
    let (p, b) = &f.list[0];
    let v = json(p, b)?;
    let version = v.get("catalogVersion").and_then(Value::as_str).map(String::from);
    let mut n = 0;
    for k in v.get("vulnerabilities").and_then(Value::as_array).ok_or_else(|| bad(p, "no vulnerabilities"))? {
        let cve = s(k, "cveID");
        if !cve.starts_with("CVE-") {
            return Err(bad(p, format!("entry without a CVE id: {cve:?}")));
        }
        tx.execute(
            "INSERT OR REPLACE INTO kev VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                cve,
                s(k, "vendorProject"),
                s(k, "product"),
                s(k, "vulnerabilityName"),
                s(k, "dateAdded"),
                s(k, "knownRansomwareCampaignUse")
            ],
        )?;
        index(tx, "kev", cve, s(k, "vulnerabilityName"), s(k, "shortDescription"))?;
        n += 1;
    }
    Ok((n, version))
}

/// OSV-format records: the GitHub Advisory Database's (`github_only`), or any ecosystem's from OSV.dev.
fn osv_records(tx: &Transaction<'_>, f: &Files, github_only: bool) -> Result<u32, KbError> {
    let mut n = 0;
    for (p, b) in &f.list {
        let v = json(p, b)?;
        let id = s(&v, "id");
        if github_only && !id.starts_with("GHSA-") {
            return Err(bad(p, "not a GitHub advisory"));
        }
        if id.is_empty() || v.get("affected").is_none() && v.get("withdrawn").is_none() {
            return Err(bad(p, "not an OSV record"));
        }
        // A record OSV.dev and the GitHub Advisory Database both carry is one advisory, not two.
        tx.execute("DELETE FROM advisory_range WHERE advisory = ?1", [id])?;
        tx.execute("DELETE FROM search WHERE kind = 'advisory' AND id = ?1", [id])?;
        let url = if id.starts_with("GHSA-") {
            format!("https://github.com/advisories/{id}")
        } else {
            format!("https://osv.dev/vulnerability/{id}")
        };
        let ds = v.get("database_specific").cloned().unwrap_or_default();
        let cwes: Vec<&str> =
            ds.get("cwe_ids").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        let aliases: Vec<&str> =
            v.get("aliases").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        tx.execute(
            "INSERT OR REPLACE INTO advisory VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                s(&v, "summary"),
                ds.get("severity").and_then(Value::as_str),
                s(&v, "published"),
                cwes.join(","),
                aliases.join(","),
                url
            ],
        )?;
        for a in v.get("affected").and_then(Value::as_array).into_iter().flatten() {
            let pkg = a.get("package").cloned().unwrap_or_default();
            for r in a.get("ranges").and_then(Value::as_array).into_iter().flatten() {
                // OSV events, in order: introduced, then fixed or last_affected.
                let mut introduced: Option<String> = None;
                for e in r.get("events").and_then(Value::as_array).into_iter().flatten() {
                    if let Some(i) = e.get("introduced").and_then(Value::as_str) {
                        introduced = Some(i.to_string());
                    }
                    let (fixed, last) =
                        (e.get("fixed").and_then(Value::as_str), e.get("last_affected").and_then(Value::as_str));
                    if fixed.is_some() || last.is_some() {
                        let intro = introduced.take().unwrap_or_else(|| "0".into());
                        tx.execute(
                            "INSERT INTO advisory_range VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                            params![id, s(&pkg, "ecosystem"), s(&pkg, "name"), intro, fixed, last],
                        )?;
                    }
                }
                if let Some(intro) = introduced {
                    // Introduced and never fixed.
                    tx.execute(
                        "INSERT INTO advisory_range VALUES (?1, ?2, ?3, ?4, NULL, NULL)",
                        params![id, s(&pkg, "ecosystem"), s(&pkg, "name"), intro],
                    )?;
                }
            }
        }
        index(tx, "advisory", id, s(&v, "summary"), &format!("{} {}", aliases.join(" "), s(&v, "details")))?;
        n += 1;
    }
    Ok(n)
}

/// CVE JSON 5 records from the CVE List: the CNA's title, CWEs, CVSS and affected versions.
fn cve(tx: &Transaction<'_>, f: &Files) -> Result<u32, KbError> {
    let mut n = 0;
    for (p, b) in &f.list {
        let v = json(p, b)?;
        let id = v.get("cveMetadata").map(|m| s(m, "cveId")).unwrap_or_default();
        if !id.starts_with("CVE-") {
            return Err(bad(p, "not a CVE JSON 5 record"));
        }
        let cna = v.get("containers").and_then(|c| c.get("cna")).ok_or_else(|| bad(p, "no CNA container"))?;
        let desc = cna
            .get("descriptions")
            .and_then(Value::as_array)
            .and_then(|d| d.first())
            .map(|d| s(d, "value"))
            .unwrap_or_default();
        let title = match s(cna, "title") {
            "" => desc.chars().take(160).collect(),
            t => t.to_string(),
        };
        let mut cwes = Vec::new();
        for pt in cna.get("problemTypes").and_then(Value::as_array).into_iter().flatten() {
            for d in pt.get("descriptions").and_then(Value::as_array).into_iter().flatten() {
                if let Some(c) = d.get("cweId").and_then(Value::as_str) {
                    cwes.push(c.to_string());
                }
            }
        }
        let cvss = cna.get("metrics").and_then(Value::as_array).into_iter().flatten().find_map(|m| {
            ["cvssV4_0", "cvssV3_1", "cvssV3_0"]
                .iter()
                .find_map(|k| m.get(*k))
                .map(|c| s(c, "vectorString").to_string())
        });
        tx.execute("INSERT OR REPLACE INTO cve VALUES (?1, ?2, ?3, ?4)", params![id, title, cwes.join(","), cvss])?;
        for a in cna.get("affected").and_then(Value::as_array).into_iter().flatten() {
            for ver in a.get("versions").and_then(Value::as_array).into_iter().flatten() {
                if s(ver, "status") != "affected" {
                    continue;
                }
                tx.execute(
                    "INSERT INTO cve_affected VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        id,
                        s(a, "vendor"),
                        s(a, "product"),
                        s(ver, "version"),
                        ver.get("lessThan").and_then(Value::as_str),
                        ver.get("lessThanOrEqual").and_then(Value::as_str)
                    ],
                )?;
            }
        }
        index(tx, "cve", id, &title, desc)?;
        n += 1;
    }
    Ok(n)
}

/// NVD API 2.0 responses, one CVE each: the CPE match ranges NVD's analysts wrote for it.
fn nvd(tx: &Transaction<'_>, f: &Files) -> Result<u32, KbError> {
    let mut n = 0;
    for (p, b) in &f.list {
        let v = json(p, b)?;
        let vulns =
            v.get("vulnerabilities").and_then(Value::as_array).ok_or_else(|| bad(p, "not an NVD API response"))?;
        for item in vulns {
            let c = item.get("cve").ok_or_else(|| bad(p, "no cve object"))?;
            let id = s(c, "id");
            if !id.starts_with("CVE-") {
                return Err(bad(p, "no CVE id"));
            }
            for conf in c.get("configurations").and_then(Value::as_array).into_iter().flatten() {
                for node in conf.get("nodes").and_then(Value::as_array).into_iter().flatten() {
                    for m in node.get("cpeMatch").and_then(Value::as_array).into_iter().flatten() {
                        if m.get("vulnerable").and_then(Value::as_bool) != Some(true) {
                            continue;
                        }
                        // cpe:2.3:part:vendor:product:version:...
                        let parts: Vec<&str> = s(m, "criteria").split(':').collect();
                        if parts.len() < 6 || parts[2] != "a" {
                            continue;
                        }
                        let opt = |k: &str| m.get(k).and_then(Value::as_str);
                        tx.execute(
                            "INSERT INTO nvd_cpe VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![
                                id,
                                parts[3],
                                parts[4],
                                parts[5],
                                opt("versionStartIncluding"),
                                opt("versionStartExcluding"),
                                opt("versionEndIncluding"),
                                opt("versionEndExcluding")
                            ],
                        )?;
                    }
                }
            }
            n += 1;
        }
    }
    Ok(n)
}

/// FIRST's EPSS API response: the probability of exploitation activity in the next 30 days, per CVE.
fn epss(tx: &Transaction<'_>, f: &Files) -> Result<(u32, Option<String>), KbError> {
    let mut n = 0;
    let mut date = None;
    for (p, b) in &f.list {
        let v = json(p, b)?;
        let rows = v.get("data").and_then(Value::as_array).ok_or_else(|| bad(p, "not an EPSS API response"))?;
        for r in rows {
            let (cve, score, pct) = (s(r, "cve"), s(r, "epss"), s(r, "percentile"));
            let ok = |x: &str| x.parse::<f64>().is_ok_and(|f| (0.0..=1.0).contains(&f));
            if !cve.starts_with("CVE-") || !ok(score) || !ok(pct) {
                return Err(bad(p, format!("bad EPSS row for {cve}")));
            }
            tx.execute("INSERT OR REPLACE INTO epss VALUES (?1, ?2, ?3, ?4)", params![cve, score, pct, s(r, "date")])?;
            date = Some(s(r, "date").to_string());
            n += 1;
        }
    }
    Ok((n, date))
}

struct CweEntry {
    id: String,
    name: String,
    description: String,
    parent: Option<u32>,
}

impl CweEntry {
    fn new(e: &BytesStart<'_>, p: &Path) -> Result<Self, KbError> {
        let (id, name) = (attr(e, "ID", p)?, attr(e, "Name", p)?);
        if id.is_empty() || name.is_empty() {
            return Err(bad(p, "Weakness without ID or Name"));
        }
        Ok(Self { id, name, description: String::new(), parent: None })
    }

    /// `ChildOf` in the Research Concepts view (CWE-1000), the hierarchy classification follows.
    fn related(&mut self, e: &BytesStart<'_>, p: &Path) -> Result<(), KbError> {
        if attr(e, "Nature", p)? != "ChildOf" || attr(e, "View_ID", p)? != "1000" {
            return Ok(());
        }
        let raw = attr(e, "CWE_ID", p)?;
        if !raw.is_empty() {
            let cwe = raw.parse().map_err(|_| bad(p, format!("CWE id {raw:?} is not a number")))?;
            self.parent.get_or_insert(cwe);
        }
        Ok(())
    }
}

/// MITRE CWE XML: weakness names, descriptions and the CWE-1000 parent link. Replaces the transcribed
/// parent table the classifier used before the XML was importable.
fn mitre_cwe(tx: &Transaction<'_>, f: &Files) -> Result<(u32, Option<String>), KbError> {
    let mut n = 0;
    let mut version = None;
    for (p, b) in &f.list {
        let mut reader = Reader::from_reader(b.as_slice());
        reader.config_mut().trim_text(true);
        let mut buf = Vec::new();
        let mut cur: Option<(CweEntry, bool)> = None;
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) => match e.name().as_ref() {
                    b"Weakness_Catalog" => version = catalog_version(&e, p)?,
                    b"Weakness" => cur = Some((CweEntry::new(&e, p)?, false)),
                    b"Description" => {
                        if let Some((_, inside)) = cur.as_mut() {
                            *inside = true;
                        }
                    }
                    b"Related_Weakness" => {
                        if let Some((c, _)) = cur.as_mut() {
                            c.related(&e, p)?;
                        }
                    }
                    _ => {}
                },
                Ok(Event::Empty(e)) => {
                    if e.name().as_ref() == b"Related_Weakness" {
                        if let Some((c, _)) = cur.as_mut() {
                            c.related(&e, p)?;
                        }
                    }
                }
                Ok(Event::Text(t)) => {
                    if let Some((c, true)) = cur.as_mut() {
                        c.description.push_str(&xml_text(&t, p)?);
                        c.description.push(' ');
                    }
                }
                Ok(Event::End(e)) => match e.name().as_ref() {
                    b"Description" => {
                        if let Some((_, inside)) = cur.as_mut() {
                            *inside = false;
                        }
                    }
                    b"Weakness" => {
                        let Some((c, _)) = cur.take() else { continue };
                        let id: u32 = c.id.parse().map_err(|_| bad(p, format!("CWE id {:?} is not a number", c.id)))?;
                        tx.execute("INSERT OR REPLACE INTO cwe VALUES (?1, ?2)", params![id, c.name])?;
                        if let Some(parent) = c.parent {
                            tx.execute("INSERT OR REPLACE INTO cwe_parent VALUES (?1, ?2)", params![id, parent])?;
                        }
                        index(tx, "cwe", &id.to_string(), &format!("CWE-{id} {}", c.name), &squash(&c.description))?;
                        n += 1;
                    }
                    _ => {}
                },
                Ok(Event::Eof) => break,
                Err(e) => return Err(bad(p, format!("invalid XML: {e}"))),
                _ => {}
            }
            buf.clear();
        }
    }
    Ok((n, version))
}

struct CapecEntry {
    id: String,
    name: String,
    abstraction: String,
    status: String,
    description: String,
    cwes: Vec<u32>,
}

impl CapecEntry {
    fn new(e: &BytesStart<'_>, p: &Path) -> Result<Self, KbError> {
        let (id, name) = (attr(e, "ID", p)?, attr(e, "Name", p)?);
        if id.is_empty() || name.is_empty() {
            return Err(bad(p, "Attack_Pattern without ID or Name"));
        }
        Ok(Self {
            id,
            name,
            abstraction: attr(e, "Abstraction", p)?,
            status: attr(e, "Status", p)?,
            description: String::new(),
            cwes: Vec::new(),
        })
    }

    fn related(&mut self, e: &BytesStart<'_>, p: &Path) -> Result<(), KbError> {
        let raw = attr(e, "CWE_ID", p)?;
        if !raw.is_empty() {
            let cwe = raw.parse().map_err(|_| bad(p, format!("CWE id {raw:?} is not a number")))?;
            if !self.cwes.contains(&cwe) {
                self.cwes.push(cwe);
            }
        }
        Ok(())
    }
}

/// MITRE CAPEC XML: attack patterns, their descriptions and the CWEs they relate to.
fn mitre_capec(tx: &Transaction<'_>, f: &Files) -> Result<(u32, Option<String>), KbError> {
    let mut n = 0;
    let mut version = None;
    for (p, b) in &f.list {
        let mut reader = Reader::from_reader(b.as_slice());
        reader.config_mut().trim_text(true);
        let mut buf = Vec::new();
        let mut cur: Option<(CapecEntry, bool)> = None;
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) => match e.name().as_ref() {
                    b"Attack_Pattern_Catalog" => version = catalog_version(&e, p)?,
                    b"Attack_Pattern" => cur = Some((CapecEntry::new(&e, p)?, false)),
                    b"Description" => {
                        if let Some((_, inside)) = cur.as_mut() {
                            *inside = true;
                        }
                    }
                    b"Related_Weakness" => {
                        if let Some((c, _)) = cur.as_mut() {
                            c.related(&e, p)?;
                        }
                    }
                    _ => {}
                },
                Ok(Event::Empty(e)) => {
                    if e.name().as_ref() == b"Related_Weakness" {
                        if let Some((c, _)) = cur.as_mut() {
                            c.related(&e, p)?;
                        }
                    }
                }
                Ok(Event::Text(t)) => {
                    if let Some((c, true)) = cur.as_mut() {
                        c.description.push_str(&xml_text(&t, p)?);
                        c.description.push(' ');
                    }
                }
                Ok(Event::End(e)) => match e.name().as_ref() {
                    b"Description" => {
                        if let Some((_, inside)) = cur.as_mut() {
                            *inside = false;
                        }
                    }
                    b"Attack_Pattern" => {
                        let Some((c, _)) = cur.take() else { continue };
                        let id: u32 =
                            c.id.parse().map_err(|_| bad(p, format!("CAPEC id {:?} is not a number", c.id)))?;
                        let description = squash(&c.description);
                        tx.execute(
                            "INSERT OR REPLACE INTO capec VALUES (?1, ?2, ?3, ?4, ?5)",
                            params![id, c.name, c.abstraction, c.status, description],
                        )?;
                        for cwe in &c.cwes {
                            tx.execute("INSERT OR IGNORE INTO capec_cwe VALUES (?1, ?2)", params![id, cwe])?;
                        }
                        index(tx, "capec", &format!("CAPEC-{id}"), &format!("CAPEC-{id} {}", c.name), &description)?;
                        n += 1;
                    }
                    _ => {}
                },
                Ok(Event::Eof) => break,
                Err(e) => return Err(bad(p, format!("invalid XML: {e}"))),
                _ => {}
            }
            buf.clear();
        }
    }
    Ok((n, version))
}

fn attr(e: &BytesStart<'_>, key: &str, p: &Path) -> Result<String, KbError> {
    for a in e.attributes() {
        let a = a.map_err(|err| bad(p, format!("invalid XML attribute: {err}")))?;
        if a.key.as_ref() == key.as_bytes() {
            return Ok(a
                .normalized_value(quick_xml::XmlVersion::Explicit1_0)
                .map_err(|err| bad(p, format!("invalid XML attribute: {err}")))?
                .into_owned());
        }
    }
    Ok(String::new())
}

fn xml_text(t: &BytesText<'_>, p: &Path) -> Result<String, KbError> {
    let decoded = t.decode().map_err(|e| bad(p, format!("invalid XML text: {e}")))?;
    Ok(quick_xml::escape::unescape(&decoded).map_err(|e| bad(p, format!("invalid XML entity: {e}")))?.into_owned())
}

fn catalog_version(e: &BytesStart<'_>, p: &Path) -> Result<Option<String>, KbError> {
    let (v, d) = (attr(e, "Version", p)?, attr(e, "Date", p)?);
    Ok(if v.is_empty() {
        None
    } else if d.is_empty() {
        Some(v)
    } else {
        Some(format!("{v} ({d})"))
    })
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
