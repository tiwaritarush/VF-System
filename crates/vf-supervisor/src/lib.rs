//! The Supervisor (PLAN §0c): a deterministic watchdog, not a model. It reads the campaign's events and
//! decides interventions; the scheduler carries them out.
//!
//! - **Progress**: coverage growth, leads investigated, verified results per hour.
//! - **Loops**: the same request shape over and over with no new information stops the play.
//! - **Repeats**: the same test with no changed variable is a loop too: move on to the play's next control.
//! - **Stalls**: nothing new for too long: stop the play, reallocate its budget.
//! - **Neglect**: a scope item under its minimum budget for too long is force-scheduled.
//! - **Target health**: an error spike or slow responses back the campaign off.
//! - **Planning-to-evidence ratio**: plans and hypotheses piling up with no tests run pauses planning and
//!   schedules the next bounded test (or a readiness request).
//! - A **status line** every few minutes, strongest verified result first.

use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

/// What happened, as the engines report it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Event {
    PlayStarted {
        play: String,
        entry: String,
    },
    /// A request a play sent: its shape (method + template + varied parameter), and how it went.
    Request {
        play: String,
        shape: String,
        status: u16,
        millis: u64,
        new_info: bool,
    },
    /// A play reached a conclusion (finding, refuted, design question, inconclusive with a reason).
    PlayFinished {
        play: String,
        entry: String,
        outcome: String,
        requests: u32,
    },
    /// A test ran with these variables (principal pair, door, object); the same set twice is a repeat.
    TestRun {
        play: String,
        variables: String,
    },
    /// Something was planned or hypothesized (planning output, not evidence).
    Planned {
        what: String,
    },
    /// A gate evaluation produced an outcome (evidence).
    GateEvaluated {
        outcome: String,
    },
    /// Coverage moved: an entry reached a tier or spent budget.
    Coverage {
        entry: String,
        spent: u32,
        minimum: u32,
        tier: String,
    },
    Verified {
        claim: String,
        entry: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Intervention {
    /// Stop this play and give its budget back.
    StopPlay { play: String, reason: String },
    /// Run this entry next: it's under its minimum.
    ForceSchedule { entry: String, reason: String },
    /// Pause sending for this long: the target is struggling.
    BackOff { seconds: i64, reason: String },
    /// Stop producing plans; run the next bounded test or raise a readiness request.
    PausePlanning { reason: String },
    /// Move this play to its next decisive control instead of repeating a test.
    NextControl { play: String, reason: String },
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// The same shape this many times in a row with no new information is a loop.
    pub loop_repeats: u32,
    /// No new information for this long is a stall.
    pub stall: Duration,
    /// An entry under its minimum for this long is neglected.
    pub neglect: Duration,
    /// Over the last `health_window` requests: this share of 5xx, or this median latency, backs off.
    pub health_window: usize,
    pub error_rate: f64,
    pub slow_millis: u64,
    pub back_off: Duration,
    /// Plans + hypotheses per test or gate evaluation above this pauses planning.
    pub planning_ratio: f64,
    pub status_every: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            loop_repeats: 12,
            stall: Duration::minutes(30),
            neglect: Duration::hours(2),
            health_window: 50,
            error_rate: 0.2,
            slow_millis: 3000,
            back_off: Duration::minutes(10),
            planning_ratio: 5.0,
            status_every: Duration::minutes(5),
        }
    }
}

#[derive(Debug, Default)]
struct PlayState {
    last_shape: String,
    repeats: u32,
    last_new_info: Option<DateTime<Utc>>,
    started: Option<DateTime<Utc>>,
    tests: BTreeMap<String, u32>,
    stopped: bool,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Stats {
    pub requests: u64,
    pub plays_finished: u64,
    pub verified: u64,
    pub planned: u64,
    pub evidence: u64,
    pub interventions: u64,
}

pub struct Supervisor {
    pub limits: Limits,
    plays: BTreeMap<String, PlayState>,
    /// Entry → (spent, minimum, since when under it).
    entries: BTreeMap<String, (u32, u32, Option<DateTime<Utc>>)>,
    recent: VecDeque<(u16, u64)>,
    backing_off_until: Option<DateTime<Utc>>,
    planning_paused: bool,
    last_status: Option<DateTime<Utc>>,
    pub stats: Stats,
    best: Option<String>,
    started: DateTime<Utc>,
    /// Every status line written, with its time.
    pub status_lines: Vec<(DateTime<Utc>, String)>,
}

impl Supervisor {
    pub fn new(limits: Limits, now: DateTime<Utc>) -> Self {
        Self {
            limits,
            plays: BTreeMap::new(),
            entries: BTreeMap::new(),
            recent: VecDeque::new(),
            backing_off_until: None,
            planning_paused: false,
            last_status: None,
            stats: Stats::default(),
            best: None,
            started: now,
            status_lines: Vec::new(),
        }
    }

    pub fn backing_off(&self, now: DateTime<Utc>) -> bool {
        self.backing_off_until.is_some_and(|t| now < t)
    }

    pub fn planning_paused(&self) -> bool {
        self.planning_paused
    }

    /// Take one event; return what to do about it.
    pub fn observe(&mut self, now: DateTime<Utc>, e: &Event) -> Vec<Intervention> {
        let mut out = Vec::new();
        match e {
            Event::PlayStarted { play, .. } => {
                let p = self.plays.entry(play.clone()).or_default();
                p.started = Some(now);
                p.last_new_info = Some(now);
            }
            Event::Request { play, shape, status, millis, new_info } => {
                self.stats.requests += 1;
                let p = self.plays.entry(play.clone()).or_default();
                if *new_info {
                    p.last_new_info = Some(now);
                    p.repeats = 0;
                } else if *shape == p.last_shape {
                    p.repeats += 1;
                } else {
                    p.repeats = 1;
                }
                p.last_shape = shape.clone();
                if p.repeats >= self.limits.loop_repeats && !p.stopped {
                    p.stopped = true;
                    out.push(Intervention::StopPlay {
                        play: play.clone(),
                        reason: format!("{} requests of shape {shape} with nothing new", p.repeats),
                    });
                }
                self.recent.push_back((*status, *millis));
                while self.recent.len() > self.limits.health_window {
                    self.recent.pop_front();
                }
                if self.recent.len() >= self.limits.health_window.min(20) && !self.backing_off(now) {
                    let errors =
                        self.recent.iter().filter(|(s, _)| *s >= 500).count() as f64 / self.recent.len() as f64;
                    let mut ms: Vec<u64> = self.recent.iter().map(|(_, m)| *m).collect();
                    ms.sort_unstable();
                    let median = ms[ms.len() / 2];
                    if errors >= self.limits.error_rate || median >= self.limits.slow_millis {
                        self.backing_off_until = Some(now + self.limits.back_off);
                        self.recent.clear();
                        out.push(Intervention::BackOff {
                            seconds: self.limits.back_off.num_seconds(),
                            reason: format!("{:.0}% server errors, median {median} ms", errors * 100.0),
                        });
                    }
                }
            }
            Event::PlayFinished { play, .. } => {
                self.stats.plays_finished += 1;
                self.plays.remove(play);
            }
            Event::TestRun { play, variables } => {
                let p = self.plays.entry(play.clone()).or_default();
                let n = p.tests.entry(variables.clone()).or_insert(0);
                *n += 1;
                if *n == 2 {
                    out.push(Intervention::NextControl {
                        play: play.clone(),
                        reason: format!("the same test again with no changed variable ({variables})"),
                    });
                }
                self.stats.evidence += 1;
            }
            Event::Planned { .. } => self.stats.planned += 1,
            Event::GateEvaluated { .. } => self.stats.evidence += 1,
            Event::Coverage { entry, spent, minimum, .. } => {
                let since = self.entries.get(entry).and_then(|(_, _, s)| *s);
                let under = spent < minimum;
                self.entries.insert(entry.clone(), (*spent, *minimum, if under { since.or(Some(now)) } else { None }));
            }
            Event::Verified { claim, .. } => {
                self.stats.verified += 1;
                self.best.get_or_insert_with(|| claim.clone());
            }
        }
        // Planning-to-evidence ratio.
        let ratio = self.stats.planned as f64 / (self.stats.evidence.max(1)) as f64;
        if ratio > self.limits.planning_ratio && !self.planning_paused && self.stats.planned >= 10 {
            self.planning_paused = true;
            out.push(Intervention::PausePlanning {
                reason: format!("{} plans for {} tests and gate evaluations", self.stats.planned, self.stats.evidence),
            });
        } else if self.planning_paused && ratio <= self.limits.planning_ratio / 2.0 {
            self.planning_paused = false;
        }
        self.stats.interventions += out.len() as u64;
        out
    }

    /// Time-based checks: stalls and neglect. Call it regularly (every scheduler tick).
    pub fn tick(&mut self, now: DateTime<Utc>) -> Vec<Intervention> {
        let mut out = Vec::new();
        for (play, p) in &mut self.plays {
            if !p.stopped && p.last_new_info.is_some_and(|t| now - t >= self.limits.stall) {
                p.stopped = true;
                out.push(Intervention::StopPlay {
                    play: play.clone(),
                    reason: format!("nothing new for {} minutes", self.limits.stall.num_minutes()),
                });
            }
        }
        for (entry, (spent, min, since)) in &mut self.entries {
            if let Some(t) = since {
                if now - *t >= self.limits.neglect {
                    out.push(Intervention::ForceSchedule {
                        entry: entry.clone(),
                        reason: format!("{spent} of its minimum {min} after {} hours", (now - *t).num_hours()),
                    });
                    *since = Some(now);
                }
            }
        }
        self.stats.interventions += out.len() as u64;
        out
    }

    /// A status line if one is due: strongest verified result first, then what's happening.
    pub fn status(&mut self, now: DateTime<Utc>, coverage: &str) -> Option<String> {
        if self.last_status.is_some_and(|t| now - t < self.limits.status_every) {
            return None;
        }
        self.last_status = Some(now);
        let hours = ((now - self.started).num_seconds() as f64 / 3600.0).max(1.0 / 60.0);
        let line = format!(
            "[{}] {} | {} | {} requests, {} plays done, {:.2} verified/h, {} interventions{}{}",
            now.format("%Y-%m-%d %H:%M"),
            self.best.as_deref().map(|b| format!("best: {b}")).unwrap_or_else(|| "no verified result yet".into()),
            coverage,
            self.stats.requests,
            self.stats.plays_finished,
            self.stats.verified as f64 / hours,
            self.stats.interventions,
            if self.backing_off(now) { ", backing off" } else { "" },
            if self.planning_paused { ", planning paused" } else { "" },
        );
        self.status_lines.push((now, line.clone()));
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(min: i64) -> DateTime<Utc> {
        "2026-11-04T00:00:00Z".parse::<DateTime<Utc>>().unwrap() + Duration::minutes(min)
    }

    fn req(play: &str, shape: &str, status: u16, new_info: bool) -> Event {
        Event::Request { play: play.into(), shape: shape.into(), status, millis: 40, new_info }
    }

    #[test]
    fn loops_repeats_stalls_neglect_health_and_planning() {
        let mut s = Supervisor::new(Limits::default(), t(0));
        s.observe(t(0), &Event::PlayStarted { play: "p1".into(), entry: "e1".into() });
        // A loop: the same shape with nothing new.
        let mut stop = vec![];
        for i in 0..12 {
            stop.extend(s.observe(t(1), &req("p1", "GET /x/{id} id", 200, i == 0)));
        }
        assert!(stop.is_empty(), "new info resets the count");
        stop.extend(s.observe(t(1), &req("p1", "GET /x/{id} id", 200, false)));
        assert!(matches!(stop.as_slice(), [Intervention::StopPlay { .. }]), "{stop:?}");
        // A repeat: the same test variables twice.
        let r = s.observe(t(2), &Event::TestRun { play: "p2".into(), variables: "B_member→A:inv_1 via v1".into() });
        assert!(r.is_empty());
        let r = s.observe(t(3), &Event::TestRun { play: "p2".into(), variables: "B_member→A:inv_1 via v1".into() });
        assert!(matches!(r.as_slice(), [Intervention::NextControl { .. }]));
        // A stall: nothing new for 30 minutes.
        s.observe(t(10), &Event::PlayStarted { play: "p3".into(), entry: "e1".into() });
        assert!(s.tick(t(30)).is_empty());
        assert!(s.tick(t(41)).iter().any(|i| matches!(i, Intervention::StopPlay { play, .. } if play == "p3")));
        // Neglect: under the minimum for two hours.
        s.observe(t(0), &Event::Coverage { entry: "status-host".into(), spent: 0, minimum: 10, tier: "recon".into() });
        assert!(s.tick(t(119)).iter().all(|i| !matches!(i, Intervention::ForceSchedule { .. })));
        assert!(
            s.tick(t(121))
                .iter()
                .any(|i| matches!(i, Intervention::ForceSchedule { entry, .. } if entry == "status-host"))
        );
        s.observe(
            t(122),
            &Event::Coverage { entry: "status-host".into(), spent: 10, minimum: 10, tier: "tier1".into() },
        );
        assert!(s.tick(t(400)).iter().all(|i| !matches!(i, Intervention::ForceSchedule { .. })));
        // Target health: a burst of 5xx backs off.
        let mut b = vec![];
        for _ in 0..30 {
            b.extend(s.observe(t(200), &req("p4", "GET /y", 503, true)));
        }
        assert!(b.iter().any(|i| matches!(i, Intervention::BackOff { .. })));
        assert!(s.backing_off(t(205)) && !s.backing_off(t(211)));
        // Planning with no evidence pauses planning.
        let mut p = vec![];
        for i in 0..40 {
            p.extend(s.observe(t(300), &Event::Planned { what: format!("hypothesis {i}") }));
        }
        assert!(p.iter().any(|i| matches!(i, Intervention::PausePlanning { .. })) && s.planning_paused());
        // Status lines every five minutes, best verified result first.
        s.observe(
            t(301),
            &Event::Verified { claim: "B_member reads tenant A's invoices (H1)".into(), entry: "main".into() },
        );
        assert!(s.status(t(302), "3/5 entries at minimum").unwrap().contains("best: B_member reads"));
        assert!(s.status(t(304), "").is_none());
        assert!(s.status(t(307), "").is_some());
    }
}
