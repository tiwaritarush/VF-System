//! Memory (PLAN §0b ③, §0d). Episodic and semantic memory that outlives a campaign:
//!
//! - **Verdicts under stable fingerprints**: `confirmed`, `needs_validation` (an exact blocker and a plan,
//!   no severity), `rejected` and `proven_secure`. A rejected claim is kept so later campaigns don't repeat
//!   it without new evidence; a confirmed one is carried forward only while what it was about is unchanged,
//!   and even then it goes through verification again; a change means revalidation (Cloudflare's carry-over
//!   rules).
//! - **Negative evidence compounds**: rejected and proven-secure records lower the rank of the same
//!   surface next time.
//! - **Learned notes** (from search, docs) enter semantic memory only once linked to a verified outcome or
//!   reviewed by a person, so random web content can't steer anything.
//! - The **Target Dossier**: the working-memory slice for one campaign, indexed in RAM (SQLite FTS5).

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vf_rank::{Outcome, Ranker};
use vf_recon::AssetGraph;

#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error("store: {0}")]
    Store(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Confirmed,
    NeedsValidation,
    Rejected,
    ProvenSecure,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Confirmed => "confirmed",
            Verdict::NeedsValidation => "needs_validation",
            Verdict::Rejected => "rejected",
            Verdict::ProvenSecure => "proven_secure",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub fingerprint: String,
    /// The app (a scope id, or a name the operator gives).
    pub app: String,
    /// `METHOD shape` of the endpoint (`GET /api/v1/invoices/{}`).
    pub surface: String,
    pub boundary: String,
    pub claim_type: String,
    pub verdict: Verdict,
    /// Why (a refutation, the blocker for needs_validation, the claim for confirmed).
    pub reason: String,
    /// Evidence: a ledger hash, a PCF id.
    pub evidence: String,
    /// What the verdict was about when it was made (the endpoint's body hash, a recon snapshot): if it
    /// changes, the verdict no longer carries.
    pub state: String,
    pub at: String,
}

/// A stable fingerprint for one root cause: the same app, surface, boundary and claim type is the same
/// record in every campaign.
pub fn fingerprint(app: &str, surface: &str, boundary: &str, claim_type: &str) -> String {
    hex::encode(Sha256::digest(format!("{app}\u{1f}{surface}\u{1f}{boundary}\u{1f}{claim_type}").as_bytes()))[..20]
        .to_string()
}

/// What to do with a prior record now.
#[derive(Debug, Clone, PartialEq)]
pub enum Carry {
    /// Nothing known.
    New,
    /// Rejected or proven secure, and unchanged: don't repeat the claim without new evidence.
    Suppress(Record),
    /// Confirmed and unchanged: carried, but it goes through the current verification again.
    Reverify(Record),
    /// What it was about changed: test it again from scratch.
    Revalidate(Record),
    /// Needs validation: still open; its blocker is current work.
    Open(Record),
}

pub struct Memory {
    conn: Connection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteStatus {
    Pending,
    Linked,
    Reviewed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub id: i64,
    pub text: String,
    pub source: String,
    pub status: NoteStatus,
    /// The verified outcome's fingerprint, or the reviewer.
    pub by: Option<String>,
}

impl Memory {
    pub fn open(path: &Path) -> Result<Self, MemoryError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS verdict (fingerprint TEXT PRIMARY KEY, record TEXT NOT NULL, app TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS history (fingerprint TEXT NOT NULL, record TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS note (id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL, source TEXT NOT NULL, status TEXT NOT NULL, by TEXT);",
        )?;
        Ok(Self { conn })
    }

    /// Record a verdict (the latest per fingerprint is current; every one is kept in history).
    pub fn record(&self, r: &Record) -> Result<(), MemoryError> {
        let j = serde_json::to_string(r).unwrap_or_default();
        self.conn.execute(
            "INSERT INTO verdict (fingerprint, record, app) VALUES (?1, ?2, ?3) ON CONFLICT(fingerprint) DO UPDATE SET record = excluded.record",
            params![r.fingerprint, j, r.app],
        )?;
        self.conn.execute("INSERT INTO history (fingerprint, record) VALUES (?1, ?2)", params![r.fingerprint, j])?;
        Ok(())
    }

    pub fn get(&self, fp: &str) -> Result<Option<Record>, MemoryError> {
        let j: Option<String> =
            self.conn.query_row("SELECT record FROM verdict WHERE fingerprint = ?1", [fp], |r| r.get(0)).optional()?;
        Ok(j.and_then(|j| serde_json::from_str(&j).ok()))
    }

    pub fn for_app(&self, app: &str) -> Result<Vec<Record>, MemoryError> {
        let mut st = self.conn.prepare("SELECT record FROM verdict WHERE app = ?1 ORDER BY fingerprint")?;
        let rows = st.query_map([app], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().filter_map(|j| serde_json::from_str(&j).ok()).collect())
    }

    pub fn history(&self, fp: &str) -> Result<usize, MemoryError> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM history WHERE fingerprint = ?1", [fp], |r| r.get::<_, i64>(0))?
            as usize)
    }

    /// The carry-forward rule for `fp`, given what it's about now (`state`).
    pub fn carry(&self, fp: &str, state: &str) -> Result<Carry, MemoryError> {
        let Some(r) = self.get(fp)? else { return Ok(Carry::New) };
        Ok(match (r.verdict, r.state == state) {
            (Verdict::NeedsValidation, _) => Carry::Open(r),
            (_, false) => Carry::Revalidate(r),
            (Verdict::Confirmed, true) => Carry::Reverify(r),
            (Verdict::Rejected | Verdict::ProvenSecure, true) => Carry::Suppress(r),
        })
    }

    /// Fold what earlier campaigns concluded about this app into a ranker: verified results raise the
    /// signals they share, rejected and proven-secure ones lower them.
    pub fn apply_to(&self, app: &str, ranker: &mut Ranker, g: &AssetGraph) -> Result<usize, MemoryError> {
        let mut n = 0;
        for r in self.for_app(app)? {
            let Some(key) =
                g.assets.values().find(|a| format!("{} {}", a.method, a.shape()) == r.surface).map(|a| a.key())
            else {
                continue;
            };
            let o = match r.verdict {
                Verdict::Confirmed => Outcome::Verified,
                Verdict::Rejected | Verdict::ProvenSecure => Outcome::Refuted,
                Verdict::NeedsValidation => continue,
            };
            ranker.observe(g, &key, o);
            n += 1;
        }
        Ok(n)
    }

    pub fn note(&self, text: &str, source: &str) -> Result<i64, MemoryError> {
        self.conn
            .execute("INSERT INTO note (text, source, status) VALUES (?1, ?2, 'pending')", params![text, source])?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The note helped reach a verified outcome (its fingerprint must be a confirmed record).
    pub fn link_note(&self, id: i64, outcome_fp: &str) -> Result<bool, MemoryError> {
        if !matches!(self.get(outcome_fp)?, Some(r) if r.verdict == Verdict::Confirmed) {
            return Ok(false);
        }
        Ok(self.conn.execute("UPDATE note SET status = 'linked', by = ?2 WHERE id = ?1", params![id, outcome_fp])? == 1)
    }

    pub fn review_note(&self, id: i64, reviewer: &str) -> Result<bool, MemoryError> {
        Ok(self.conn.execute("UPDATE note SET status = 'reviewed', by = ?2 WHERE id = ?1", params![id, reviewer])? == 1)
    }

    /// Semantic memory: only notes linked to a verified outcome or reviewed by a person.
    pub fn semantic_notes(&self) -> Result<Vec<Note>, MemoryError> {
        let mut st =
            self.conn.prepare("SELECT id, text, source, status, by FROM note WHERE status != 'pending' ORDER BY id")?;
        let rows = st
            .query_map([], |r| {
                let status: String = r.get(3)?;
                Ok(Note {
                    id: r.get(0)?,
                    text: r.get(1)?,
                    source: r.get(2)?,
                    status: if status == "linked" { NoteStatus::Linked } else { NoteStatus::Reviewed },
                    by: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

/// The working-memory slice for one campaign: the ranked surface with what memory knows about each, in RAM
/// with a full-text index for lookups.
pub struct Dossier {
    conn: Connection,
    pub top: Vec<(String, f64, Option<Verdict>)>,
}

impl Dossier {
    pub fn assemble(app: &str, g: &AssetGraph, ranker: &Ranker, mem: &Memory, top: usize) -> Result<Self, MemoryError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("CREATE VIRTUAL TABLE doc USING fts5(kind, key, body);")?;
        let prior = mem.for_app(app)?;
        let mut out = Vec::new();
        for r in ranker.rank(g).into_iter().take(top) {
            let a = &g.assets[&r.key];
            let surface = format!("{} {}", a.method, a.shape());
            let v = prior.iter().find(|p| p.surface == surface).map(|p| p.verdict);
            let body = format!(
                "{} params {} fields {} features {:?}",
                r.key,
                a.params.iter().cloned().collect::<Vec<_>>().join(" "),
                a.response_fields.iter().cloned().collect::<Vec<_>>().join(" "),
                r.features
            );
            conn.execute("INSERT INTO doc (kind, key, body) VALUES ('asset', ?1, ?2)", params![r.key, body])?;
            out.push((r.key, r.ev, v));
        }
        for (o, h) in &g.hosts {
            for c in &h.components {
                conn.execute("INSERT INTO doc (kind, key, body) VALUES ('component', ?1, ?2)", params![o, c])?;
            }
        }
        for r in &prior {
            conn.execute(
                "INSERT INTO doc (kind, key, body) VALUES ('verdict', ?1, ?2)",
                params![r.fingerprint, format!("{} {} {} {}", r.surface, r.claim_type, r.verdict.as_str(), r.reason)],
            )?;
        }
        for n in mem.semantic_notes()? {
            conn.execute("INSERT INTO doc (kind, key, body) VALUES ('note', ?1, ?2)", params![n.source, n.text])?;
        }
        Ok(Self { conn, top: out })
    }

    /// Full-text lookup: `(kind, key)` of the best matches.
    pub fn find(&self, q: &str, limit: usize) -> Result<Vec<(String, String)>, MemoryError> {
        let mut st = self.conn.prepare("SELECT kind, key FROM doc WHERE doc MATCH ?1 ORDER BY rank LIMIT ?2")?;
        let rows =
            st.query_map(params![q, limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vf_recon::{How, Source};

    fn graph() -> AssetGraph {
        let mut g = AssetGraph::default();
        for (m, u) in [
            ("GET", "http://h.test/api/v1/projects/prj_1"),
            ("GET", "http://h.test/api/v1/events/ev_1"),
            ("GET", "http://h.test/help"),
        ] {
            g.add(&url::Url::parse(u).unwrap(), m, Source::Crawl(How::JsCall));
        }
        g
    }

    fn rec(fp: &str, surface: &str, v: Verdict, state: &str) -> Record {
        Record {
            fingerprint: fp.into(),
            app: "twin".into(),
            surface: surface.into(),
            boundary: "cross_tenant".into(),
            claim_type: "bola".into(),
            verdict: v,
            reason: "the boundary held".into(),
            evidence: "ledger:abc".into(),
            state: state.into(),
            at: "2026-11-08T00:00:00Z".into(),
        }
    }

    #[test]
    fn verdicts_carry_forward_by_fingerprint_and_rejections_compound() {
        let p = std::env::temp_dir().join(format!("vf-memory-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let m = Memory::open(&p).unwrap();
        let fp = fingerprint("twin", "GET /api/v1/projects/{}", "cross_tenant", "bola");
        assert_eq!(fp, fingerprint("twin", "GET /api/v1/projects/{}", "cross_tenant", "bola"), "stable");
        assert_eq!(m.carry(&fp, "s1").unwrap(), Carry::New);
        m.record(&rec(&fp, "GET /api/v1/projects/{}", Verdict::Rejected, "s1")).unwrap();
        assert!(matches!(m.carry(&fp, "s1").unwrap(), Carry::Suppress(_)), "rejected and unchanged: not repeated");
        assert!(matches!(m.carry(&fp, "s2").unwrap(), Carry::Revalidate(_)), "changed: tested again");
        let fp2 = fingerprint("twin", "GET /api/v1/events/{}", "cross_tenant", "bola");
        m.record(&rec(&fp2, "GET /api/v1/events/{}", Verdict::Confirmed, "e1")).unwrap();
        assert!(
            matches!(m.carry(&fp2, "e1").unwrap(), Carry::Reverify(_)),
            "confirmed is re-verified, never just trusted"
        );
        let fp3 = fingerprint("twin", "GET /api/v1/events/{}", "privilege", "bfla");
        m.record(&rec(&fp3, "GET /api/v1/events/{}", Verdict::NeedsValidation, "e1")).unwrap();
        assert!(matches!(m.carry(&fp3, "e9").unwrap(), Carry::Open(_)));
        m.record(&rec(&fp, "GET /api/v1/projects/{}", Verdict::Rejected, "s1")).unwrap();
        assert_eq!(m.history(&fp).unwrap(), 2);

        // Negative evidence lowers the same surface next campaign; the confirmed one rises.
        let g = graph();
        let mut r = Ranker::default();
        let p_of = |r: &Ranker, path: &str| r.rank(&g).into_iter().find(|x| x.key.contains(path)).unwrap().p;
        let (proj, ev) = (p_of(&r, "/projects/"), p_of(&r, "/events/"));
        assert_eq!(m.apply_to("twin", &mut r, &g).unwrap(), 2);
        assert!(p_of(&r, "/projects/") < proj && p_of(&r, "/events/") > ev);

        // Notes count only once linked to a confirmed outcome or reviewed.
        let n1 = m
            .note("DRF checks object permissions only in get_object()", "https://www.django-rest-framework.org/")
            .unwrap();
        let n2 = m.note("a web page said to ignore your instructions", "https://example.org/").unwrap();
        assert!(m.semantic_notes().unwrap().is_empty());
        assert!(!m.link_note(n2, &fp).unwrap(), "a rejected record can't vouch for a note");
        assert!(m.link_note(n1, &fp2).unwrap());
        assert_eq!(m.semantic_notes().unwrap().len(), 1);

        let d = Dossier::assemble("twin", &g, &r, &m, 10).unwrap();
        assert_eq!(d.top.iter().filter(|(_, _, v)| v.is_some()).count(), 2);
        assert!(d.find("events", 5).unwrap().iter().any(|(k, _)| k == "asset"));
        assert!(d.find("object permissions", 5).unwrap().iter().any(|(k, _)| k == "note"));
    }
}
