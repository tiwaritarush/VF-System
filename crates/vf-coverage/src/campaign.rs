//! The unattended campaign loop (L1: recon + rank + Tier 1 across the whole scope), on a clock.
//!
//! Each tick: arming (a lab scope can re-arm itself with `lab_rearm`; anything else pauses until a person
//! re-arms), back-off if the Supervisor says so, a recon pass when change watch is due, Tier 1 for the
//! entries the fair scheduler picks (neglected ones first), plays planned and R2-checked from the ranking,
//! the Supervisor's checks and a status line. State is checkpointed every tick, so a crash resumes.
//!
//! The clock is virtual: time advances by what the work costs at the scope's request rate, and by the tick
//! when idle. That lets a 48-hour campaign run in minutes, against a real target, with every request still
//! going through the kernel.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use vf_core::scope::Environment;
use vf_http::Client;
use vf_ledger::Ledger;
use vf_policy::{Approver, Kernel};
use vf_rank::Ranker;
use vf_recon::{Recon, Store};
use vf_supervisor::{Event, Intervention, Limits, Supervisor};

use crate::ledger::{CoverageLedger, Tier, entry_for};
use crate::play::{Play, PlayState};

#[derive(Debug, Clone)]
pub struct Options {
    pub hours: i64,
    pub change_watch_every: Duration,
    pub tick: Duration,
    pub minimum: Tier,
    pub min_budget: u32,
    pub recon_requests: u32,
    /// Lab scopes only: re-arm when the arming window ends (the stand-in for the operator).
    pub lab_rearm: bool,
    /// Stop (as if the process died) after this many virtual hours; the next run resumes.
    pub stop_after: Option<i64>,
    /// Wall-clock time (a real campaign): sleep between ticks instead of advancing a virtual clock.
    pub realtime: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            hours: 48,
            change_watch_every: Duration::hours(6),
            tick: Duration::minutes(5),
            minimum: Tier::Basic,
            min_budget: 5,
            recon_requests: 2000,
            lab_rearm: false,
            stop_after: None,
            realtime: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub started: Option<DateTime<Utc>>,
    pub now: Option<DateTime<Utc>>,
    pub armed_until: Option<DateTime<Utc>>,
    pub next_watch: Option<DateTime<Utc>>,
    pub coverage: CoverageLedger,
    pub plays: Vec<Play>,
    pub passes: u32,
    pub rearms: u32,
    pub requests: u64,
    pub leads: Vec<String>,
    pub hygiene: Vec<String>,
    pub readiness: Vec<String>,
    pub status: Vec<(DateTime<Utc>, String)>,
    pub interventions: Vec<(DateTime<Utc>, String)>,
    /// Change-watch diffs, per pass after the first: (new assets, gone assets).
    pub diffs: Vec<(usize, usize)>,
    pub finished: bool,
    pub paused: Option<String>,
    /// The run's terminal state: `complete`, or `incomplete: <exact reason>` (never "done" by default).
    #[serde(default)]
    pub terminal: Option<String>,
    /// What the coverage critic found missing at the end.
    #[serde(default)]
    pub gaps: Vec<String>,
}

/// The coverage critic (PLAN §0d): deterministic, after every pass. What isn't covered, and why.
pub fn critic(s: &State) -> Vec<String> {
    let mut gaps = Vec::new();
    for e in s.coverage.entries.values() {
        if !e.satisfied() {
            gaps.push(format!("{} is under its minimum ({:?} reached, {:?} required)", e.label, e.reached, e.minimum));
        }
    }
    for p in s.plays.iter().filter(|p| p.state == PlayState::Blocked) {
        gaps.push(format!("play on {} is blocked: {}", p.asset, p.readiness.join("; ")));
    }
    gaps
}

fn store(path: &Path) -> rusqlite::Result<Connection> {
    let c = Connection::open(path)?;
    c.execute_batch("CREATE TABLE IF NOT EXISTS campaign (k TEXT PRIMARY KEY, v TEXT NOT NULL);")?;
    Ok(c)
}

pub fn load(path: &Path) -> State {
    store(path)
        .ok()
        .and_then(|c| c.query_row("SELECT v FROM campaign WHERE k = 'state'", [], |r| r.get::<_, String>(0)).ok())
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default()
}

fn save(path: &Path, s: &State) -> rusqlite::Result<()> {
    let c = store(path)?;
    c.execute(
        "INSERT INTO campaign (k, v) VALUES ('state', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        params![serde_json::to_string(s).unwrap_or_default()],
    )?;
    Ok(())
}

pub struct Campaign<'a, A: Approver + ?Sized> {
    pub kernel: &'a mut Kernel,
    pub client: &'a mut Client,
    pub ledger: &'a mut Ledger,
    pub approver: &'a mut A,
    pub recon_db: PathBuf,
    pub state_db: PathBuf,
    pub opts: Options,
}

impl<'a, A: Approver + ?Sized> Campaign<'a, A> {
    async fn advance(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        if self.opts.realtime {
            tokio::time::sleep(self.opts.tick.to_std().unwrap_or_default()).await;
            Utc::now()
        } else {
            now + self.opts.tick
        }
    }

    /// Run (or resume) the campaign until its hours are up, it pauses for arming, or `stop_after`.
    pub async fn run(&mut self, start: DateTime<Utc>, r1: &crate::readiness::Readiness) -> Result<State, String> {
        let mut s = load(&self.state_db);
        if s.finished {
            return Ok(s);
        }
        if !r1.ok {
            s.readiness = r1.requests.clone();
            s.paused = Some("R1 launch readiness failed".into());
            s.terminal = Some("incomplete: R1 launch readiness failed (see the readiness requests)".into());
            save(&self.state_db, &s).map_err(|e| e.to_string())?;
            return Ok(s);
        }
        let scope = self.kernel.scope().clone();
        let started = *s.started.get_or_insert(start);
        let mut now = s.now.unwrap_or(start);
        let end = started + Duration::hours(self.opts.hours);
        let stop = self.opts.stop_after.map(|h| started + Duration::hours(h));
        let arming = Duration::hours(i64::from(scope.limits.max_arming_hours));
        if s.armed_until.is_none() {
            s.armed_until = Some(now + arming);
        }
        let mut sup = Supervisor::new(Limits::default(), started);
        // Resumed: the Supervisor's counts carry over.
        sup.stats.requests = s.requests;
        let rps = scope.limits.requests_per_second.max(0.1);
        while now < end {
            if stop.is_some_and(|t| now >= t) {
                break;
            }
            // Arming.
            if s.armed_until.is_some_and(|t| now >= t) {
                if self.opts.lab_rearm && scope.scope.environment == Environment::Lab {
                    self.kernel.arm(Utc::now(), scope.limits.max_arming_hours).map_err(|e| e.to_string())?;
                    s.armed_until = Some(now + arming);
                    s.rearms += 1;
                } else {
                    s.paused = Some(format!("the arming window closed at {now}: waiting for a person to re-arm"));
                    break;
                }
            }
            if sup.backing_off(now) {
                now = self.advance(now).await;
                continue;
            }
            // Recon (first pass, then change watch).
            if s.next_watch.is_none_or(|t| now >= t) {
                let st = Store::open(&self.recon_db).map_err(|e| e.to_string())?;
                if s.passes > 0 {
                    st.rearm().map_err(|e| e.to_string())?;
                }
                let opts = vf_recon::Options { max_requests: u32::MAX, ..Default::default() };
                let mut r = Recon::new(self.kernel, self.client, self.ledger, self.approver, st, opts)
                    .map_err(|e| e.to_string())?;
                let budget_before = s.requests;
                let pass = format!("recon-pass-{}", s.passes);
                sup.observe(now, &Event::PlayStarted { play: pass.clone(), entry: "*".into() });
                r.opts.max_requests = r.store_requests().saturating_add(self.opts.recon_requests);
                let summary = r.run().await.map_err(|e| e.to_string())?;
                let observed = std::mem::take(&mut r.observed);
                if let Some(d) = &summary.diff {
                    s.diffs.push((d.new_assets.len(), d.gone_assets.len()));
                }
                let g = r.graph.clone();
                s.coverage.refresh(&scope, &g, self.opts.minimum, self.opts.min_budget);
                for o in &observed {
                    if let Ok(u) = url::Url::parse(&o.url) {
                        if let Some(e) = entry_for(&scope, &vf_recon::graph::origin_of(&u)) {
                            s.coverage.spend(&e, 1);
                        }
                    }
                    let shape = format!("GET {}", o.url);
                    for i in sup.observe(
                        now,
                        &Event::Request {
                            play: pass.clone(),
                            shape,
                            status: o.status,
                            millis: o.millis,
                            new_info: true,
                        },
                    ) {
                        s.interventions.push((now, format!("{i:?}")));
                    }
                }
                s.requests += observed.len() as u64;
                for (id, e) in s.coverage.entries.clone() {
                    if !e.hosts.is_empty()
                        && e.hosts.iter().all(|h| g.hosts.get(h).is_some_and(|x| x.alive || x.alias_of.is_some()))
                    {
                        s.coverage.reach(&id, Tier::Recon);
                    }
                }
                // Rank and plan: one play per boundary at risk, R2 applied.
                let ranked = Ranker::default().rank(&g);
                let mut plays = crate::play::plan(&scope, &g, &ranked, |o| entry_for(&scope, o));
                // Keep what earlier passes concluded.
                for p in &mut plays {
                    if let Some(old) = s.plays.iter().find(|o| o.id == p.id) {
                        if old.state == PlayState::Done {
                            p.state = PlayState::Done;
                            p.outcome = old.outcome.clone();
                        }
                    }
                }
                // Only a play not planned before is new planning.
                for p in plays.iter().filter(|p| !s.plays.iter().any(|o| o.id == p.id)) {
                    sup.observe(now, &Event::Planned { what: p.id.clone() });
                }
                s.plays = plays;
                s.readiness = s
                    .plays
                    .iter()
                    .flat_map(|p| p.readiness.clone())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                for e in s.coverage.entries.values_mut() {
                    let mine: Vec<&Play> = s.plays.iter().filter(|p| p.entry == e.id).collect();
                    e.plays_ready = mine.iter().filter(|p| p.state == PlayState::Ready).count();
                    e.plays_blocked = mine.iter().filter(|p| p.state == PlayState::Blocked).count();
                    e.plays_done = mine.iter().filter(|p| p.state == PlayState::Done).count();
                }
                // Tier 1, fair scheduler: entries below their minimum first.
                let neglected: Vec<(String, Vec<String>)> = s
                    .coverage
                    .neglected()
                    .into_iter()
                    .filter(|e| !e.hosts.is_empty())
                    .map(|e| (e.id.clone(), e.hosts.clone()))
                    .collect();
                for (id, hosts) in neglected {
                    let b = crate::basic::run(&mut r, &hosts).await;
                    s.coverage.spend(&id, b.requests);
                    s.coverage.reach(&id, Tier::Basic);
                    s.requests += u64::from(b.requests);
                    for l in b.leads {
                        if !s.leads.contains(&l) {
                            s.leads.push(l);
                        }
                    }
                    for h in b.hygiene {
                        if !s.hygiene.contains(&h) {
                            s.hygiene.push(h);
                        }
                    }
                    sup.observe(now, &Event::GateEvaluated { outcome: "tier1".into() });
                }
                for (id, e) in &s.coverage.entries {
                    sup.observe(
                        now,
                        &Event::Coverage {
                            entry: id.clone(),
                            spent: e.spent,
                            minimum: if e.satisfied() { 0 } else { e.min_budget },
                            tier: format!("{:?}", e.reached),
                        },
                    );
                }
                let cost = Duration::milliseconds(((s.requests - budget_before) as f64 / rps * 1000.0) as i64);
                now = if self.opts.realtime { Utc::now() } else { now + cost };
                sup.observe(
                    now,
                    &Event::PlayFinished {
                        play: pass,
                        entry: "*".into(),
                        outcome: "mapped".into(),
                        requests: (s.requests - budget_before) as u32,
                    },
                );
                s.passes += 1;
                s.next_watch = Some(started + self.opts.change_watch_every * s.passes as i32);
            }
            let mut forced = Vec::new();
            for i in sup.tick(now) {
                if let Intervention::ForceSchedule { entry, .. } = &i {
                    forced.push(entry.clone());
                }
                s.interventions.push((now, format!("{i:?}")));
            }
            // A neglected entry gets its Tier 1 now, not at the next change watch.
            for id in forced {
                let Some(hosts) = s.coverage.entries.get(&id).map(|e| e.hosts.clone()) else { continue };
                let st = Store::open(&self.recon_db).map_err(|e| e.to_string())?;
                let mut r =
                    Recon::new(self.kernel, self.client, self.ledger, self.approver, st, vf_recon::Options::default())
                        .map_err(|e| e.to_string())?;
                r.opts.max_requests = r.store_requests() + 100;
                let b = crate::basic::run(&mut r, &hosts).await;
                s.coverage.spend(&id, b.requests);
                s.coverage.reach(&id, Tier::Basic);
                s.requests += u64::from(b.requests);
                if let Some(e) = s.coverage.entries.get(&id) {
                    sup.observe(
                        now,
                        &Event::Coverage {
                            entry: id.clone(),
                            spent: e.spent,
                            minimum: if e.satisfied() { 0 } else { e.min_budget },
                            tier: format!("{:?}", e.reached),
                        },
                    );
                }
            }
            if let Some(line) = sup.status(now, &s.coverage.summary()) {
                s.status.push((now, line));
            }
            now = self.advance(now).await;
            s.now = Some(now);
            save(&self.state_db, &s).map_err(|e| e.to_string())?;
        }
        s.now = Some(now.min(end));
        if now >= end {
            s.finished = true;
            s.paused = None;
        }
        s.gaps = critic(&s);
        s.terminal = Some(match (&s.paused, s.finished, s.gaps.is_empty()) {
            (Some(p), _, _) => format!("incomplete: {p}"),
            (None, false, _) => "incomplete: stopped before its hours were up (resumable)".into(),
            (None, true, false) => format!("incomplete: {} coverage gap(s), listed", s.gaps.len()),
            (None, true, true) => "complete".into(),
        });
        save(&self.state_db, &s).map_err(|e| e.to_string())?;
        Ok(s)
    }
}

/// The campaign report: the coverage table first, then readiness requests, Tier 1 leads, hygiene.
/// The funnel (PLAN §0d): what came in, what survived validation, at what cost. Progress is a falling
/// rejection rate and a rising verified share, never a larger candidate count.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Funnel {
    pub assets: usize,
    pub plays_planned: usize,
    pub plays_ready: usize,
    pub plays_blocked: usize,
    pub plays_concluded: usize,
    pub leads: usize,
    pub verified: usize,
    pub refuted: usize,
    pub requests: u64,
    pub entries_at_minimum: usize,
    pub entries: usize,
}

impl Funnel {
    pub fn of(s: &State) -> Self {
        let outcome = |o: &str| s.plays.iter().filter(|p| p.outcome.as_deref() == Some(o)).count();
        Funnel {
            assets: s.coverage.entries.values().map(|e| e.assets).sum(),
            plays_planned: s.plays.len(),
            plays_ready: s.plays.iter().filter(|p| p.state == PlayState::Ready).count(),
            plays_blocked: s.plays.iter().filter(|p| p.state == PlayState::Blocked).count(),
            plays_concluded: s.plays.iter().filter(|p| p.state == PlayState::Done).count(),
            leads: s.leads.len(),
            verified: outcome("finding"),
            refuted: outcome("refuted"),
            requests: s.requests,
            entries_at_minimum: s.coverage.entries.values().filter(|e| e.satisfied()).count(),
            entries: s.coverage.entries.len(),
        }
    }

    pub fn markdown(&self) -> String {
        let per = |n: usize| if n == 0 { "—".to_string() } else { format!("{}", self.requests / n as u64) };
        let rejection = if self.verified + self.refuted == 0 {
            "—".to_string()
        } else {
            format!("{:.0}%", 100.0 * self.refuted as f64 / (self.verified + self.refuted) as f64)
        };
        format!(
            "\n## Funnel\n\n| Stage | Count |\n|---|---|\n| Assets mapped | {} |\n| Plays planned (one boundary each) | {} |\n| Ready (R2 passed) / blocked | {} / {} |\n| Concluded | {} |\n| Tier 1 leads (not findings) | {} |\n| Verified findings | {} |\n| Refuted at validation | {} (rejection rate {rejection}) |\n| Requests per verified finding | {} |\n| Scope entries at their minimum | {} / {} |\n",
            self.assets,
            self.plays_planned,
            self.plays_ready,
            self.plays_blocked,
            self.plays_concluded,
            self.leads,
            self.verified,
            self.refuted,
            per(self.verified),
            self.entries_at_minimum,
            self.entries
        )
    }
}

pub fn markdown(s: &State, ranked_top: &[(String, f64)]) -> String {
    let mut out = s.coverage.markdown();
    out.push_str(&format!("\n**Run: {}.**\n", s.terminal.as_deref().unwrap_or("incomplete: still running")));
    if !s.gaps.is_empty() {
        out.push_str("\n## Coverage gaps\n\n");
        for g in &s.gaps {
            out.push_str(&format!("- {g}\n"));
        }
    }
    out.push_str(&Funnel::of(s).markdown());
    out.push_str(&format!(
        "\n{} recon passes, {} requests, {} status lines, {} re-arms{}.\n",
        s.passes,
        s.requests,
        s.status.len(),
        s.rearms,
        s.paused.as_ref().map(|p| format!("; paused: {p}")).unwrap_or_default()
    ));
    if !s.readiness.is_empty() {
        out.push_str("\n## Readiness requests\n\n");
        for r in &s.readiness {
            out.push_str(&format!("- {r}\n"));
        }
    }
    out.push_str("\n## Where to look first (ranked)\n\n");
    for (i, (k, ev)) in ranked_top.iter().enumerate() {
        out.push_str(&format!("{}. `{k}` (EV {ev:.3})\n", i + 1));
    }
    let ready = s.plays.iter().filter(|p| p.state == PlayState::Ready).count();
    out.push_str(&format!(
        "\n{} plays planned ({ready} ready for Tier 2, {} blocked by R2).\n",
        s.plays.len(),
        s.plays.len() - ready
    ));
    if !s.leads.is_empty() {
        out.push_str("\n## Tier 1 leads (not findings)\n\n");
        for l in &s.leads {
            out.push_str(&format!("- {l}\n"));
        }
    }
    if !s.hygiene.is_empty() {
        out.push_str("\n## Hygiene (never findings)\n\n");
        for h in &s.hygiene {
            out.push_str(&format!("- {h}\n"));
        }
    }
    let _: BTreeMap<(), ()> = BTreeMap::new();
    out
}
