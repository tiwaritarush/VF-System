//! `vf-campaign`: a durable job queue for campaigns that run for hours or days (PLAN §0c "Long runs").
//!
//! - Jobs live in SQLite. The unit of work is one test run; its result is committed the moment the
//!   gates decide it, so a restart never loses a finished job and never re-runs one.
//! - A job that was `running` when the process died is marked **interrupted** on the next open. It is not
//!   retried automatically: its cleanup never ran, so it may have left objects on the target. `resume`
//!   re-queues interrupted jobs when the operator asks, and the ledger records that the earlier run's
//!   cleanup is unverified.
//! - State lives here, not in any model's context: a campaign can switch models (or have none) between
//!   any two jobs.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use vf_core::dsl::TestFile;
use vf_exec::{Approver, ExecError, Executor, RunConfig};
use vf_ledger::{Kind, Ledger};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Done,
    Failed,
    Interrupted,
    /// Waiting for a principal's session (login failed or a second factor went unanswered). Its cleanup ran;
    /// `resume` re-queues it once the session can be had.
    Paused,
}

impl JobState {
    fn name(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
            Self::Paused => "paused",
        }
    }
    fn parse(s: &str) -> Self {
        match s {
            "running" => Self::Running,
            "done" => Self::Done,
            "failed" => Self::Failed,
            "interrupted" => Self::Interrupted,
            "paused" => Self::Paused,
            _ => Self::Queued,
        }
    }
}

/// What to run: a test file and its sub-tests, by path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSpec {
    pub test: PathBuf,
    #[serde(default)]
    pub subtests: Vec<PathBuf>,
    /// Lab ground truth intent for this job (`lab` scopes only).
    #[serde(default)]
    pub lab_intent: Option<bool>,
    /// Free label shown in status, e.g. the lab scenario id.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: i64,
    pub spec: JobSpec,
    pub state: JobState,
    pub attempts: u32,
    /// The run's summary (`vf_exec::suite::Summary` as JSON) once done.
    pub outcome: Option<serde_json::Value>,
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CampaignError {
    #[error("campaign db: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0}")]
    Exec(#[from] ExecError),
    #[error("ledger: {0}")]
    Ledger(#[from] vf_ledger::LedgerError),
    #[error("{0}")]
    Spec(String),
}

pub struct Queue {
    conn: Connection,
    /// Jobs found `running` when this queue was opened (a crash or kill), now marked interrupted.
    pub recovered: Vec<i64>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS job (
  id INTEGER PRIMARY KEY,
  spec TEXT NOT NULL,
  state TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  outcome TEXT,
  error TEXT,
  created TEXT NOT NULL,
  updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
PRAGMA journal_mode = WAL;
";

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

impl Queue {
    /// Open (or create) a campaign. Jobs left `running` by a previous process become `interrupted`.
    pub fn open(path: &Path, scope_id: &str) -> Result<Self, CampaignError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        let existing: Option<String> =
            conn.query_row("SELECT value FROM meta WHERE key = 'scope_id'", [], |r| r.get(0)).optional()?;
        match existing {
            Some(s) if s != scope_id => {
                return Err(CampaignError::Spec(format!("this campaign belongs to scope \"{s}\", not \"{scope_id}\"")));
            }
            Some(_) => {}
            None => {
                conn.execute("INSERT INTO meta (key, value) VALUES ('scope_id', ?1)", [scope_id])?;
            }
        }
        let recovered: Vec<i64> = {
            let mut st = conn.prepare("SELECT id FROM job WHERE state = 'running' ORDER BY id")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        conn.execute("UPDATE job SET state = 'interrupted', updated = ?1 WHERE state = 'running'", [now()])?;
        Ok(Self { conn, recovered })
    }

    /// Open an existing campaign read-only for status: no recovery, no scope binding.
    pub fn open_existing(path: &Path) -> Result<Self, CampaignError> {
        if !path.exists() {
            return Err(CampaignError::Spec(format!("no campaign at {}", path.display())));
        }
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self { conn, recovered: Vec::new() })
    }

    pub fn enqueue(&mut self, spec: &JobSpec) -> Result<i64, CampaignError> {
        let t = now();
        self.conn.execute(
            "INSERT INTO job (spec, state, created, updated) VALUES (?1, 'queued', ?2, ?2)",
            params![serde_json::to_string(spec).expect("spec serializes"), t],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Re-queue interrupted jobs (the operator decided it's safe). Returns their ids.
    pub fn resume(&mut self, ledger: &mut Ledger) -> Result<Vec<i64>, CampaignError> {
        let ids: Vec<i64> = {
            let mut st = self.conn.prepare("SELECT id FROM job WHERE state = 'interrupted' ORDER BY id")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        for id in &ids {
            ledger.append(
                Kind::Note,
                json!({"event": "job_resumed", "job": id, "warning": "the interrupted run's cleanup was not verified"}),
            )?;
        }
        let paused: Vec<i64> = {
            let mut st = self.conn.prepare("SELECT id FROM job WHERE state = 'paused' ORDER BY id")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        for id in &paused {
            ledger.append(Kind::Note, json!({"event": "job_resumed", "job": id, "was": "waiting for a session"}))?;
        }
        self.conn.execute(
            "UPDATE job SET state = 'queued', updated = ?1 WHERE state IN ('interrupted', 'paused')",
            [now()],
        )?;
        Ok(ids.into_iter().chain(paused).collect())
    }

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Job> {
        let spec: String = r.get(1)?;
        let state: String = r.get(2)?;
        let outcome: Option<String> = r.get(4)?;
        Ok(Job {
            id: r.get(0)?,
            spec: serde_json::from_str(&spec).unwrap_or(JobSpec {
                test: PathBuf::new(),
                subtests: vec![],
                lab_intent: None,
                label: Some("<unreadable spec>".into()),
            }),
            state: JobState::parse(&state),
            attempts: r.get(3)?,
            outcome: outcome.and_then(|o| serde_json::from_str(&o).ok()),
            error: r.get(5)?,
        })
    }

    pub fn jobs(&self) -> Result<Vec<Job>, CampaignError> {
        let mut st = self.conn.prepare("SELECT id, spec, state, attempts, outcome, error FROM job ORDER BY id")?;
        Ok(st.query_map([], Self::row)?.collect::<Result<_, _>>()?)
    }

    /// Atomically take the oldest queued job and mark it running.
    pub fn claim(&mut self) -> Result<Option<Job>, CampaignError> {
        let tx = self.conn.transaction()?;
        let job = tx
            .query_row(
                "SELECT id, spec, state, attempts, outcome, error FROM job WHERE state = 'queued' ORDER BY id LIMIT 1",
                [],
                Self::row,
            )
            .optional()?;
        if let Some(j) = &job {
            tx.execute(
                "UPDATE job SET state = 'running', attempts = attempts + 1, updated = ?1 WHERE id = ?2",
                params![now(), j.id],
            )?;
        }
        tx.commit()?;
        Ok(job.map(|mut j| {
            j.state = JobState::Running;
            j.attempts += 1;
            j
        }))
    }

    pub fn finish(
        &mut self,
        id: i64,
        state: JobState,
        outcome: Option<&serde_json::Value>,
        error: Option<&str>,
    ) -> Result<(), CampaignError> {
        self.conn.execute(
            "UPDATE job SET state = ?1, outcome = ?2, error = ?3, updated = ?4 WHERE id = ?5",
            params![state.name(), outcome.map(|o| o.to_string()), error, now(), id],
        )?;
        Ok(())
    }

    pub fn counts(&self) -> Result<std::collections::BTreeMap<String, i64>, CampaignError> {
        let mut st = self.conn.prepare("SELECT state, COUNT(*) FROM job GROUP BY state")?;
        Ok(st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?)
    }
}

fn summary_json(s: &vf_exec::suite::Summary) -> serde_json::Value {
    json!({
        "outcome": s.outcome, "claim_type": s.claim_type, "caveats": s.caveats,
        "metrics": s.metrics, "detail": s.detail,
    })
}

/// Process queued jobs until the queue is empty, `max` jobs ran, or `stop` is set (checked between
/// jobs: a job in progress always finishes, cleanup included). Returns how many jobs ran.
pub async fn work(
    queue: &mut Queue,
    exec: &mut Executor<'_>,
    approver: &mut dyn Approver,
    campaign_key: [u8; 32],
    run_prefix: &str,
    max: Option<usize>,
    stop: &AtomicBool,
) -> Result<usize, CampaignError> {
    let mut ran = 0;
    // Principals whose session is dead in this pass: their jobs wait, everyone else's go on (PLAN §0c).
    let mut dead: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    while max.is_none_or(|m| ran < m) && !stop.load(Ordering::SeqCst) {
        let Some(job) = queue.claim()? else { break };
        let load = |p: &Path| -> Result<TestFile, String> {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            TestFile::load_toml(&text).map_err(|e| format!("{}: {e}", p.display()))
        };
        let loaded = load(&job.spec.test)
            .and_then(|t| job.spec.subtests.iter().map(|p| load(p)).collect::<Result<Vec<_>, _>>().map(|s| (t, s)));
        let (test, subs) = match loaded {
            Ok(x) => x,
            Err(e) => {
                queue.finish(job.id, JobState::Failed, None, Some(&e))?;
                ran += 1;
                continue;
            }
        };
        let binds = |t: &TestFile| -> Vec<String> {
            t.params
                .values()
                .filter(|p| p.ty == vf_core::dsl::ParamType::Principal)
                .filter_map(|p| p.value.as_ref().and_then(|v| v.as_str()).map(String::from))
                .collect()
        };
        if let Some(p) = binds(&test).into_iter().find(|p| dead.contains(p)) {
            queue.finish(job.id, JobState::Paused, None, Some(&format!("waiting for a session for {p}")))?;
            continue;
        }
        // The queue picks jobs oldest first: this job and the queued ones are the options, chosen with certainty.
        let remaining: Vec<String> = queue
            .jobs()?
            .into_iter()
            .filter(|j| j.state == JobState::Queued || j.id == job.id)
            .filter_map(|j| load(&j.spec.test).ok().map(|t| t.test.id))
            .collect();
        exec.set_choice("queue_order", remaining);
        let mut cfg = RunConfig {
            campaign_key,
            run_nonce: format!("{run_prefix}-j{}-a{}", job.id, job.attempts),
            approver: &mut *approver,
            lab_intent: job.spec.lab_intent,
            ui: None,
        };
        match exec.run(&test, &subs, &mut cfg).await {
            Ok(report) => match (exec.session_failure(), &report) {
                (Some(p), vf_exec::RunReport::Stopped { reason }) => {
                    dead.insert(p.to_string());
                    queue.finish(job.id, JobState::Paused, None, Some(reason))?;
                }
                _ => {
                    let s = vf_exec::suite::summarize(&report);
                    queue.finish(job.id, JobState::Done, Some(&summary_json(&s)), None)?;
                }
            },
            Err(e) => queue.finish(job.id, JobState::Failed, None, Some(&e.to_string()))?,
        }
        ran += 1;
    }
    Ok(ran)
}
