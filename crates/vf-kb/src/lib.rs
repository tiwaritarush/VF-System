//! `vf-kb`: the knowledge base (PLAN §4b). An offline, versioned mirror of public security knowledge,
//! linked into one graph, that belongs to the app and not to any model.
//!
//! **Knowledge never creates a finding.** It classifies findings, lists what was covered, and reports
//! version-based exposure in its own section, labeled unverified. Findings still come only from oracles and
//! gates.
//!
//! - [`build`] imports a directory of source files (as published, see [`sources`]) into SQLite and gives the
//!   result a **snapshot** hash over every input file and the parser version: the same inputs always give the
//!   same snapshot, and every PCF records the snapshot its classification came from.
//! - [`classify`] tags a finding with CWE (vf-authored, from its oracle class and type, never from text), then
//!   follows the publishers' own crosswalks in the snapshot (OWASP Top 10 2021, API Top 10 2023, ASVS 4.0.3),
//!   and adds vf-authored WSTG, NIST SP 800-53 and Cheat Sheet links, each labeled as such.
//! - [`coverage`] renders a WSTG coverage report from a set of runs.
//! - [`exposure`] matches fingerprinted components to GitHub advisories and CVE records, with CISA KEV.

pub mod classify;
pub mod coverage;
pub mod exposure;
mod import;
pub mod sources;

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

pub use classify::{Classification, Tag, classify};

/// Bumped whenever an importer's output changes, so the snapshot hash changes with it.
pub const PARSER_VERSION: &str = "vf-kb/2";

#[derive(Debug, thiserror::Error)]
pub enum KbError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("{path}: {why}")]
    Source { path: String, why: String },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

pub(crate) fn bad(path: &Path, why: impl Into<String>) -> KbError {
    KbError::Source { path: path.display().to_string(), why: why.into() }
}

const SCHEMA: &str = r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE source (name TEXT PRIMARY KEY, version TEXT, license TEXT NOT NULL, url TEXT NOT NULL,
                     files INTEGER NOT NULL, sha256 TEXT NOT NULL, records INTEGER NOT NULL);
CREATE TABLE cwe (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE cwe_parent (cwe INTEGER PRIMARY KEY, parent INTEGER NOT NULL);
CREATE TABLE capec (id INTEGER PRIMARY KEY, name TEXT NOT NULL, abstraction TEXT NOT NULL, status TEXT NOT NULL,
                    description TEXT NOT NULL);
CREATE TABLE capec_cwe (capec INTEGER NOT NULL, cwe INTEGER NOT NULL, PRIMARY KEY (capec, cwe));
CREATE TABLE top10 (id TEXT PRIMARY KEY, title TEXT NOT NULL, url TEXT NOT NULL);
CREATE TABLE top10_cwe (category TEXT NOT NULL, cwe INTEGER NOT NULL, PRIMARY KEY (category, cwe));
CREATE TABLE api_top10 (id TEXT PRIMARY KEY, title TEXT NOT NULL, url TEXT NOT NULL);
CREATE TABLE api_top10_cwe (category TEXT NOT NULL, cwe INTEGER NOT NULL, PRIMARY KEY (category, cwe));
CREATE TABLE asvs (id TEXT PRIMARY KEY, chapter TEXT NOT NULL, section TEXT NOT NULL, text TEXT NOT NULL,
                   level INTEGER NOT NULL);
CREATE TABLE asvs_cwe (requirement TEXT NOT NULL, cwe INTEGER NOT NULL, PRIMARY KEY (requirement, cwe));
CREATE TABLE wstg (id TEXT PRIMARY KEY, category TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL);
CREATE TABLE nist (id TEXT PRIMARY KEY, label TEXT NOT NULL, title TEXT NOT NULL, family TEXT NOT NULL);
CREATE TABLE cheatsheet (title TEXT PRIMARY KEY, url TEXT NOT NULL);
CREATE TABLE kev (cve TEXT PRIMARY KEY, vendor TEXT NOT NULL, product TEXT NOT NULL, name TEXT NOT NULL,
                  date_added TEXT NOT NULL, ransomware TEXT NOT NULL);
CREATE TABLE advisory (id TEXT PRIMARY KEY, summary TEXT NOT NULL, severity TEXT, published TEXT,
                       cwes TEXT NOT NULL, aliases TEXT NOT NULL, url TEXT NOT NULL);
CREATE TABLE advisory_range (advisory TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
                             introduced TEXT NOT NULL, fixed TEXT, last_affected TEXT);
CREATE TABLE cve (id TEXT PRIMARY KEY, title TEXT NOT NULL, cwes TEXT NOT NULL, cvss TEXT);
CREATE TABLE cve_affected (cve TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL,
                           less_than TEXT, less_than_or_equal TEXT);
CREATE TABLE epss (cve TEXT PRIMARY KEY, score TEXT NOT NULL, percentile TEXT NOT NULL, date TEXT NOT NULL);
CREATE TABLE nvd_cpe (cve TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL,
                      start_including TEXT, start_excluding TEXT, end_including TEXT, end_excluding TEXT);
CREATE TABLE record (kind TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
                     PRIMARY KEY (kind, id));
CREATE VIRTUAL TABLE search USING fts5 (kind, id, title, body);
"#;

/// An opened snapshot.
pub struct Kb {
    conn: Connection,
}

/// What a source contributed to a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    pub name: String,
    pub version: Option<String>,
    pub license: String,
    pub url: String,
    pub files: u32,
    pub sha256: String,
    pub records: u32,
}

/// Import every source found under `dir` into a new database at `out` (replaced if present).
/// Returns the snapshot. Malformed records fail the build: nothing is half-imported.
pub fn build(dir: &Path, out: &Path) -> Result<Kb, KbError> {
    let _ = std::fs::remove_file(out);
    let mut conn = Connection::open(out)?;
    conn.execute_batch(SCHEMA)?;
    let tx = conn.transaction()?;
    let infos = import::all(dir, &tx)?;
    if infos.is_empty() {
        return Err(KbError::Other(format!("{}: no known sources found", dir.display())));
    }
    let mut h = Sha256::new();
    h.update(PARSER_VERSION.as_bytes());
    for i in &infos {
        h.update(format!("\n{} {} {}", i.name, i.files, i.sha256).as_bytes());
        tx.execute(
            "INSERT INTO source VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![i.name, i.version, i.license, i.url, i.files, i.sha256, i.records],
        )?;
    }
    let snapshot = hex::encode(h.finalize());
    tx.execute("INSERT INTO meta VALUES ('snapshot', ?1), ('parser', ?2)", params![snapshot, PARSER_VERSION])?;
    tx.commit()?;
    Ok(Kb { conn })
}

impl Kb {
    pub fn open(path: &Path) -> Result<Self, KbError> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let kb = Self { conn };
        kb.snapshot()?;
        Ok(kb)
    }

    /// The content hash of everything this snapshot was built from.
    pub fn snapshot(&self) -> Result<String, KbError> {
        Ok(self.conn.query_row("SELECT value FROM meta WHERE key = 'snapshot'", [], |r| r.get(0))?)
    }

    pub fn sources(&self) -> Result<Vec<SourceInfo>, KbError> {
        let mut st = self
            .conn
            .prepare("SELECT name, version, license, url, files, sha256, records FROM source ORDER BY name")?;
        let rows = st.query_map([], |r| {
            Ok(SourceInfo {
                name: r.get(0)?,
                version: r.get(1)?,
                license: r.get(2)?,
                url: r.get(3)?,
                files: r.get(4)?,
                sha256: r.get(5)?,
                records: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn cwe_name(&self, id: u32) -> Result<Option<String>, KbError> {
        Ok(self.conn.query_row("SELECT name FROM cwe WHERE id = ?1", [id], |r| r.get(0)).optional()?)
    }

    /// MITRE's CWE-1000 parent for a weakness, when the snapshot's CWE XML has one.
    pub fn cwe_parent(&self, id: u32) -> Result<Option<u32>, KbError> {
        Ok(self.conn.query_row("SELECT parent FROM cwe_parent WHERE cwe = ?1", [id], |r| r.get(0)).optional()?)
    }

    /// Full-text search over everything (FTS5 query syntax). `(kind, id, title)`, best first.
    pub fn search(&self, query: &str, limit: u32) -> Result<Vec<(String, String, String)>, KbError> {
        let mut st =
            self.conn.prepare("SELECT kind, id, title FROM search WHERE search MATCH ?1 ORDER BY rank LIMIT ?2")?;
        let rows = st.query_map(params![query, limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// One record of any kind, as `(title, body)`.
    pub fn show(&self, id: &str) -> Result<Option<(String, String, String)>, KbError> {
        let key = id.strip_prefix("CWE-").map(String::from).unwrap_or_else(|| id.to_string());
        Ok(self
            .conn
            .query_row(
                "SELECT kind, title, body FROM record WHERE id IN (?1, ?2) ORDER BY kind LIMIT 1",
                params![id, key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }
}
