//! HTTP history: every exchange the bus saw, indexed by principal, door, resource and parameter.
//!
//! Credentials never enter the store: credential request headers are removed and `Set-Cookie` values are
//! redacted before insert. Who sent a request is recorded as the attributed principal instead. Response
//! bodies are kept, because they're the operator's working data; the ledger keeps only hashes.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use url::Url;
use vf_core::scope::ScopeFile;

use crate::template;

/// Where an exchange came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Engine,
    Har,
    Proxy,
    Replay,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::Har => "har",
            Self::Proxy => "proxy",
            Self::Replay => "replay",
        }
    }
}

/// Headers that carry credentials. Removed from requests before they're stored.
pub const CREDENTIAL_HEADERS: &[&str] = &["authorization", "cookie", "proxy-authorization"];

#[derive(Debug, Clone)]
pub struct NewExchange {
    pub source: Source,
    /// Attributed principal: a scope principal, `anonymous`, or `None` if unknown.
    pub principal: Option<String>,
    pub method: String,
    pub url: Url,
    pub req_headers: Vec<(String, String)>,
    pub req_body: Option<Vec<u8>>,
    pub status: u16,
    pub resp_headers: Vec<(String, String)>,
    pub resp_body: Vec<u8>,
    /// For replays and mutations: the exchange this one was derived from.
    pub parent: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    pub id: i64,
    pub source: String,
    pub principal: Option<String>,
    pub door: Option<String>,
    pub resource: Option<String>,
    pub template: String,
    pub method: String,
    pub url: String,
    pub req_headers: Vec<(String, String)>,
    pub req_body: Option<Vec<u8>>,
    pub status: u16,
    pub resp_headers: Vec<(String, String)>,
    pub resp_body: Vec<u8>,
    pub resp_sha256: String,
    pub ts: String,
    pub parent: Option<i64>,
}

#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub principal: Option<String>,
    pub door: Option<String>,
    pub resource: Option<String>,
    pub template: Option<String>,
    /// Exchanges that carried this parameter name (any location).
    pub param: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    #[error("history db: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0} is out of scope; the history only keeps in-scope traffic")]
    OutOfScope(String),
    #[error("no exchange {0}")]
    NotFound(i64),
}

pub struct History {
    conn: Connection,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS exchange (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  principal TEXT,
  door TEXT,
  resource TEXT,
  template TEXT NOT NULL,
  method TEXT NOT NULL,
  url TEXT NOT NULL,
  req_headers TEXT NOT NULL,
  req_body BLOB,
  status INTEGER NOT NULL,
  resp_headers TEXT NOT NULL,
  resp_body BLOB NOT NULL,
  resp_sha256 TEXT NOT NULL,
  ts TEXT NOT NULL,
  parent INTEGER REFERENCES exchange(id)
);
CREATE TABLE IF NOT EXISTS param (
  exchange INTEGER NOT NULL REFERENCES exchange(id),
  location TEXT NOT NULL,
  name TEXT NOT NULL,
  value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS exchange_principal ON exchange(principal);
CREATE INDEX IF NOT EXISTS exchange_door ON exchange(door);
CREATE INDEX IF NOT EXISTS exchange_resource ON exchange(resource);
CREATE INDEX IF NOT EXISTS exchange_template ON exchange(template);
CREATE INDEX IF NOT EXISTS param_name ON param(name);
PRAGMA user_version = 1;
";

fn headers_json(h: &[(String, String)]) -> String {
    serde_json::to_string(h).expect("headers serialize")
}

fn headers_from(s: &str) -> Vec<(String, String)> {
    serde_json::from_str(s).unwrap_or_default()
}

/// Remove credential headers from a request.
pub fn strip_credentials(h: &[(String, String)]) -> Vec<(String, String)> {
    h.iter().filter(|(k, _)| !CREDENTIAL_HEADERS.contains(&k.to_ascii_lowercase().as_str())).cloned().collect()
}

/// Redact `Set-Cookie` values in a response: session tokens never enter the store.
pub fn redact_set_cookie(h: &[(String, String)]) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("set-cookie") {
                let name = v.split('=').next().unwrap_or("").to_string();
                (k.clone(), format!("{name}=<redacted>"))
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

impl History {
    pub fn open(path: &Path) -> Result<Self, HistoryError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn in_memory() -> Result<Self, HistoryError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    /// Store an in-scope exchange. Credentials are stripped; door, template, resource and parameters are
    /// derived from the scope.
    pub fn insert(&mut self, scope: &ScopeFile, x: NewExchange) -> Result<i64, HistoryError> {
        if !scope.is_in_scope(&x.url) {
            return Err(HistoryError::OutOfScope(x.url.to_string()));
        }
        let door = template::door_for(scope, &x.url).map(|d| d.id.clone());
        let tpl = template::template(scope, &x.url);
        let resource = template::resource(&tpl);
        let params = template::params(&x.url, x.req_body.as_deref());
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO exchange (source, principal, door, resource, template, method, url, req_headers, req_body,
               status, resp_headers, resp_body, resp_sha256, ts, parent)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                x.source.name(),
                x.principal,
                door,
                resource,
                tpl,
                x.method,
                x.url.as_str(),
                headers_json(&strip_credentials(&x.req_headers)),
                x.req_body,
                x.status,
                headers_json(&redact_set_cookie(&x.resp_headers)),
                x.resp_body,
                hex::encode(Sha256::digest(&x.resp_body)),
                ts,
                x.parent,
            ],
        )?;
        let id = tx.last_insert_rowid();
        for p in params {
            tx.execute(
                "INSERT INTO param (exchange, location, name, value) VALUES (?1, ?2, ?3, ?4)",
                params![id, p.location, p.name, p.value],
            )?;
        }
        tx.commit()?;
        Ok(id)
    }

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Exchange> {
        Ok(Exchange {
            id: r.get(0)?,
            source: r.get(1)?,
            principal: r.get(2)?,
            door: r.get(3)?,
            resource: r.get(4)?,
            template: r.get(5)?,
            method: r.get(6)?,
            url: r.get(7)?,
            req_headers: headers_from(&r.get::<_, String>(8)?),
            req_body: r.get(9)?,
            status: r.get(10)?,
            resp_headers: headers_from(&r.get::<_, String>(11)?),
            resp_body: r.get(12)?,
            resp_sha256: r.get(13)?,
            ts: r.get(14)?,
            parent: r.get(15)?,
        })
    }

    const COLUMNS: &'static str = "id, source, principal, door, resource, template, method, url, req_headers, req_body,
        status, resp_headers, resp_body, resp_sha256, ts, parent";

    pub fn get(&self, id: i64) -> Result<Exchange, HistoryError> {
        self.conn
            .query_row(&format!("SELECT {} FROM exchange WHERE id = ?1", Self::COLUMNS), [id], Self::row)
            .optional()?
            .ok_or(HistoryError::NotFound(id))
    }

    pub fn params(&self, id: i64) -> Result<Vec<template::Param>, HistoryError> {
        let mut st = self.conn.prepare("SELECT location, name, value FROM param WHERE exchange = ?1 ORDER BY rowid")?;
        let rows = st.query_map([id], |r| {
            let loc: String = r.get(0)?;
            let location = match loc.as_str() {
                "path" => "path",
                "query" => "query",
                _ => "body",
            };
            Ok(template::Param { location, name: r.get(1)?, value: r.get(2)? })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Exchanges matching every given filter, oldest first.
    pub fn query(&self, f: &Filter) -> Result<Vec<Exchange>, HistoryError> {
        let mut sql = format!("SELECT {} FROM exchange WHERE 1=1", Self::COLUMNS);
        let mut args: Vec<String> = Vec::new();
        for (col, v) in
            [("principal", &f.principal), ("door", &f.door), ("resource", &f.resource), ("template", &f.template)]
        {
            if let Some(v) = v {
                args.push(v.clone());
                sql.push_str(&format!(" AND {col} = ?{}", args.len()));
            }
        }
        if let Some(p) = &f.param {
            args.push(p.clone());
            sql.push_str(&format!(" AND id IN (SELECT exchange FROM param WHERE name = ?{})", args.len()));
        }
        sql.push_str(" ORDER BY id");
        let mut st = self.conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params_from_iter(args.iter()), Self::row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn count(&self) -> Result<i64, HistoryError> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM exchange", [], |r| r.get(0))?)
    }
}
