//! `vf-exec`: run one `vf.test/1` test end to end and let the gates decide.
//!
//! ```text
//! test ─► preflight (G2 on the candidate alone: an absurd claim sends zero requests)
//!      ─► for each clean session: steps ─► kernel.authorize ─► vf-http ─► oracles ─► ledger
//!            (session 0 runs the sub-tests after setup and baseline, before anything acts)
//!      ─► EvidenceSet ─► vf_verify::run ─► ledger
//! ```
//!
//! Everything the gates see is assembled here from what actually happened on the wire. Nothing comes from
//! a model, and the test author's declarations (impact) are checked against the oracles (DSL spec §9).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use vf_brain::{Cost, Episode, EpisodeLog, EpisodeOutcome};
use vf_core::dsl::{Expect, FiredCondition, Step, StepRole, TestFile};
use vf_core::evidence::{
    Asset, Attacker, AttackerKind, Candidate, Capability, Cia, Cleanup, CredentialUse, Effect, EvidenceSet, Impact,
    ImpactLevel, IntentSignal, LibraryVersion, Limitation, OracleKind, OracleResult, Oracles, Origin, ReplayEvidence,
    ScopeCheck, SubTestKind, SubTestRecord, SubTestResult, SubTestStatus,
};
use vf_core::scope::{CapabilityClass, FeatureState, Infrastructure, ScopeFile};
use vf_http::{Client, Exchange};
use vf_ledger::{Kind, Ledger, LedgerError};
use vf_oracle::{Bindings, Response, canary, evaluate};
use vf_policy::{Approval, ArmedRequest, Denied, Kernel, RequestIntent};
pub use vf_policy::{Approver, DenyWrites, LabAutoApprove};
use vf_verify::{GateContext, Outcome};

pub mod suite;

/// How long an `oob_callback` oracle waits for the callback to arrive.
pub const OOB_WAIT: Duration = Duration::from_secs(3);

pub struct RunConfig<'a> {
    /// Keys the canaries. Random per campaign; never logged.
    pub campaign_key: [u8; 32],
    /// Distinguishes this run's canaries and IDs from earlier runs.
    pub run_nonce: String,
    pub approver: &'a mut dyn Approver,
    /// Lab ground truth for this scenario (`intended`), used only under a `lab` scope (ADR 0001).
    pub lab_intent: Option<bool>,
    /// The app's UI-implied policy (Intent Mining): what its UI offers each principal.
    pub ui: Option<&'a vf_intent::UiPolicy>,
}

#[derive(Debug)]
pub enum RunReport {
    /// The gates ran on evidence assembled from the run.
    Gated { outcome: Outcome, evidence: Box<EvidenceSet> },
    /// Void before any traffic: the candidate's own preconditions decide it.
    Preflight { outcome: Outcome },
    /// The run couldn't complete its evidence (a precondition failed, a write wasn't approved, the kernel
    /// denied a request, the client halted). The candidate stays a lead.
    Stopped { reason: String },
}

#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
    #[error("{0}")]
    Config(String),
}

/// Why a step couldn't produce evidence. Becomes `RunReport::Stopped` (or `not_run` for a sub-test).
enum Halt {
    Stop(String),
    Fatal(ExecError),
}

impl From<LedgerError> for Halt {
    fn from(e: LedgerError) -> Self {
        Halt::Fatal(ExecError::Ledger(e))
    }
}

fn stop<T>(msg: impl Into<String>) -> Result<T, Halt> {
    Err(Halt::Stop(msg.into()))
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn value_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn oracle_kind(e: &Expect) -> OracleKind {
    match e {
        Expect::CanaryPresent { .. } => OracleKind::CanaryPresent,
        Expect::CanaryAbsent { .. } => OracleKind::CanaryAbsent,
        Expect::ValuePresent { .. } => OracleKind::ValuePresent,
        Expect::ExactValue { .. } => OracleKind::ExactValue,
        Expect::RecordPresent { .. } => OracleKind::RecordPresent,
        Expect::OobCallback { .. } => OracleKind::OobCallback,
        Expect::BrowserBeacon { .. } => OracleKind::BrowserBeacon,
    }
}

/// One oracle role's results across sessions and attempts.
#[derive(Default)]
struct Tally {
    kind: Option<OracleKind>,
    evaluations: u32,
    fired: u32,
    sessions_fired: u32,
    first_fired_ref: Option<String>,
    last_ref: Option<String>,
}

impl Tally {
    fn add(&mut self, kind: OracleKind, fired: bool, ledger_ref: String) {
        self.kind = Some(kind);
        self.evaluations += 1;
        if fired {
            self.fired += 1;
            self.first_fired_ref.get_or_insert_with(|| ledger_ref.clone());
        }
        self.last_ref = Some(ledger_ref);
    }

    fn result(&self, fired: bool) -> Option<OracleResult> {
        let ledger_ref = if fired { self.first_fired_ref.clone() } else { self.last_ref.clone() }?;
        Some(OracleResult { kind: self.kind?, fired, ledger_ref })
    }
}

#[derive(Default)]
struct Observed {
    baseline: Tally,
    crossing: Tally,
    negative: Tally,
    /// door id → fired in any session
    intent_doors: BTreeMap<String, bool>,
    breadth_fired: bool,
    /// The baseline didn't fire in at least one session.
    baseline_failed: bool,
    /// capture name → principal whose response it came from (session 0)
    captured_by: BTreeMap<String, String>,
    wrote: bool,
    cleanup_ok: bool,
    ledger_refs: Vec<String>,
    subtests: Vec<SubTestRecord>,
    impact: Tally,
    /// Sessions where impact steps ran (the crossing fired), and where all of them fired.
    impact_sessions: u32,
    impact_sessions_fired: u32,
    /// An impact_baseline step didn't fire in some session: the impact channel isn't shown to work.
    impact_baseline_failed: bool,
    /// Requests the attack and crossing steps sent in session 0: (principal, method, path, body fields).
    acted: Vec<(String, String, String, BTreeSet<String>)>,
    /// The UI read again as the attacker and the victim after setup, when the test's objects exist.
    ui_live: Option<vf_intent::UiPolicy>,
    /// Credential canaries the attacker saw (a crossing or impact oracle fired on them).
    obtained: BTreeSet<String>,
    /// Credential canary → rotated by a cleanup step in every session so far.
    rotated: BTreeMap<String, bool>,
    /// The owner's view of the asset (session 0's first baseline response) and the token its oracle looked
    /// for: what the library v1 sub-tests read (public flag, who it's shared with).
    owner_view: Option<(String, Option<String>)>,
}

pub struct Executor<'a> {
    kernel: &'a mut Kernel,
    client: &'a mut Client,
    ledger: &'a mut Ledger,
    scope: ScopeFile,
    episodes: Option<&'a mut EpisodeLog>,
    /// Who chose the next test and among what; consumed by the next `run`.
    choice: Option<(String, Vec<String>)>,
    requests: u32,
    writes: u32,
    /// Ledger hash of the entry where the last run was decided.
    decision_ref: Option<String>,
    /// Ledger `seq` range of the last run, first to last entry.
    last_range: Option<(u64, u64)>,
    /// vf's own listener (the Infrastructure Kit), when the scope declares one and it's running.
    infra: Option<(Arc<vf_infra::Store>, Infrastructure)>,
    /// The principal whose session couldn't be established in the last run, if that's why it stopped.
    dead_session: Option<String>,
}

impl<'a> Executor<'a> {
    /// Requests this executor has sent so far.
    pub fn requests(&self) -> u32 {
        self.requests
    }

    /// The kernel must already be armed for this scope.
    pub fn new(kernel: &'a mut Kernel, client: &'a mut Client, ledger: &'a mut Ledger) -> Self {
        let scope = kernel.scope().clone();
        Self {
            kernel,
            client,
            ledger,
            scope,
            episodes: None,
            choice: None,
            requests: 0,
            writes: 0,
            decision_ref: None,
            last_range: None,
            infra: None,
            dead_session: None,
        }
    }

    /// If the last run stopped because a principal couldn't get a session (login failed, or a second
    /// factor went unanswered), that principal: its other work should wait, the rest can go on.
    pub fn session_failure(&self) -> Option<&str> {
        self.dead_session.as_deref()
    }

    /// Use a running Infrastructure Kit for `{oob.*}`, receivers and the `oob_callback` oracle.
    pub fn with_infra(mut self, infra: &vf_infra::Infra) -> Self {
        self.infra = Some((infra.store(), infra.config().clone()));
        self
    }

    /// Record one episode per run in `log` (PLAN §4.5).
    pub fn with_episodes(mut self, log: &'a mut EpisodeLog) -> Self {
        self.episodes = Some(log);
        self
    }

    /// The ledger entries the last run wrote, as `(first_seq, last_seq)`: what its PCF quotes.
    pub fn last_ledger_range(&self) -> Option<(u64, u64)> {
        self.last_range
    }

    pub fn ledger_path(&self) -> &std::path::Path {
        self.ledger.path()
    }

    pub fn scope(&self) -> &ScopeFile {
        &self.scope
    }

    /// Say who chose the next test and which options it chose among (default: the operator, one option).
    pub fn set_choice(&mut self, policy: &str, options: Vec<String>) {
        self.choice = Some((policy.to_string(), options));
    }

    /// Run `test` (with its library sub-tests) and return what the gates decided.
    pub async fn run(
        &mut self,
        test: &TestFile,
        subtests: &[TestFile],
        cfg: &mut RunConfig<'_>,
    ) -> Result<RunReport, ExecError> {
        let started = std::time::Instant::now();
        self.requests = 0;
        self.writes = 0;
        self.decision_ref = None;
        self.dead_session = None;
        let (policy, options) = self.choice.take().unwrap_or_else(|| ("operator".into(), vec![test.test.id.clone()]));
        let first_seq = self.ledger.next_seq();
        let report = self.run_inner(test, subtests, cfg).await?;
        self.last_range = (self.ledger.next_seq() > first_seq).then(|| (first_seq, self.ledger.next_seq() - 1));
        if self.episodes.is_some() {
            let s = suite::summarize(&report);
            let episode = Episode {
                format: String::new(),
                seq: 0,
                ts: String::new(),
                scope_id: self.scope.scope.id.clone(),
                decision: "run_test".into(),
                policy,
                context: context_features(&self.scope, test),
                options,
                chosen: test.test.id.clone(),
                propensity_ppm: vf_brain::PPM,
                outcome: EpisodeOutcome {
                    verified: s.outcome == "finding",
                    kind: s.outcome,
                    claim_type: s.claim_type,
                    cvss4_vector: (!s.metrics.is_empty()).then(|| s.detail.clone()),
                    caveats: s.caveats.into_iter().collect(),
                    ledger_ref: self.decision_ref.clone(),
                },
                cost: Cost {
                    requests: self.requests,
                    writes: self.writes,
                    duration_ms: started.elapsed().as_millis() as u64,
                },
            };
            if let Some(log) = self.episodes.as_deref_mut() {
                log.append(episode).map_err(|e| ExecError::Config(format!("episode log: {e}")))?;
            }
        }
        Ok(report)
    }

    async fn run_inner(
        &mut self,
        test: &TestFile,
        subtests: &[TestFile],
        cfg: &mut RunConfig<'_>,
    ) -> Result<RunReport, ExecError> {
        test.check().map_err(|e| ExecError::Config(format!("test {} is invalid:\n{e}", test.test.id)))?;
        test.validate_against(&self.scope).map_err(|e| ExecError::Config(format!("{e}")))?;
        for s in subtests {
            s.check().map_err(|e| ExecError::Config(format!("sub-test {} is invalid:\n{e}", s.test.id)))?;
            if s.subtest.is_none() {
                return Err(ExecError::Config(format!("{} is not a sub-test", s.test.id)));
            }
        }
        if cfg.approver.lab_only() && self.scope.scope.environment != vf_core::scope::Environment::Lab {
            return Err(ExecError::Config("lab auto-approve is refused under an authorized scope".into()));
        }

        let base = base_values(test, &self.scope);
        let candidate = self.candidate(test, &base, &cfg.run_nonce)?;
        self.ledger.append(
            Kind::Note,
            json!({"event": "test_start", "test": test.test.id, "candidate": candidate.id, "scope": self.scope.scope.id}),
        )?;

        if let Some(outcome) = vf_verify::preflight(&candidate) {
            let e = self.ledger.append(Kind::Gate, json!({"stage": "preflight", "outcome": outcome}))?;
            self.decision_ref = Some(e.hash);
            return Ok(RunReport::Preflight { outcome });
        }

        let mut obs = Observed { cleanup_ok: true, ..Default::default() };
        // Session Keeper: every principal the test binds that logs in, logged in before anything acts (a test
        // may change a principal's password, and its cleanup still has to run as that principal).
        let mut logins: Vec<String> = test
            .params
            .iter()
            .filter(|(_, p)| p.ty == vf_core::dsl::ParamType::Principal)
            .filter_map(|(k, _)| base.get(k))
            .filter(|v| vf_session::recipe(&self.scope, v).is_some())
            .cloned()
            .collect();
        logins.sort();
        logins.dedup();
        for session in 0..test.replay.clean_sessions {
            let run_id = format!("{}-{session}", cfg.run_nonce);
            let mut b = Bindings { canaries: self.canaries(test, &base, &run_id, cfg), values: base.clone() };
            // A clean session is clean for logins too: every Session Keeper principal logs in afresh.
            self.client.drop_sessions();
            for p in &logins {
                if let Err(h) = self.keep_session(p, cfg).await {
                    match h {
                        Halt::Fatal(e) => return Err(e),
                        Halt::Stop(reason) => {
                            let e = self.ledger.append(Kind::Note, json!({"event": "stopped", "reason": reason}))?;
                            self.decision_ref = Some(e.hash);
                            return Ok(RunReport::Stopped { reason });
                        }
                    }
                }
            }
            if test.uses_infrastructure() {
                self.prepare_infra(test, &mut b, &run_id, cfg)?;
            }
            let main = self.session(test, subtests, &candidate, &mut b, session, &mut obs, cfg).await;
            let cleanup = self.cleanup(test, &b, session, &mut obs, cfg).await;
            for r in [main, cleanup] {
                match r {
                    Ok(()) => {}
                    Err(Halt::Fatal(e)) => return Err(e),
                    Err(Halt::Stop(reason)) => {
                        let e = self.ledger.append(Kind::Note, json!({"event": "stopped", "reason": reason}))?;
                        self.decision_ref = Some(e.hash);
                        return Ok(RunReport::Stopped { reason });
                    }
                }
            }
        }
        let library = self.standard_subtests(&candidate, &obs)?;
        obs.subtests.extend(library);
        if let Some(rec) = self.id_source_from_capture(test, &candidate, &obs)? {
            obs.subtests.push(rec);
        }

        let evidence = self.evidence(test, candidate, obs, cfg)?;
        evidence.validate().map_err(|e| ExecError::Config(format!("assembled evidence is invalid:\n{e}")))?;
        let outcome = vf_verify::run(&evidence, &GateContext::from_scope(&self.scope));
        let e = self.ledger.append(Kind::Gate, json!({"stage": "gates", "outcome": outcome}))?;
        self.decision_ref = Some(e.hash);
        Ok(RunReport::Gated { outcome, evidence: Box::new(evidence) })
    }

    /// Give the session its run token and `{oob.*}` values, and set up its receivers (DSL spec §7a).
    fn prepare_infra(
        &mut self,
        test: &TestFile,
        b: &mut Bindings,
        run_id: &str,
        cfg: &RunConfig<'_>,
    ) -> Result<(), ExecError> {
        let Some((store, config)) = &self.infra else {
            return Err(ExecError::Config(format!(
                "{} needs vf's listener: the scope declares [infrastructure], but the Infrastructure Kit isn't running",
                test.test.id
            )));
        };
        let token = vf_infra::token(&cfg.campaign_key, run_id);
        let ids: Vec<String> = test.receiver.iter().map(|r| r.id.clone()).collect();
        b.values.extend(vf_infra::run_values(config, &token, &ids));
        let mut registered = Vec::new();
        for r in &test.receiver {
            let verify = match &r.verify {
                None => None,
                Some(v) => Some(vf_infra::Verify {
                    header: v.header.clone(),
                    prefix: v.prefix.clone(),
                    key: b
                        .resolve(&v.key)
                        .map_err(|e| ExecError::Config(format!("receiver {}: {e}", r.id)))?
                        .into_bytes(),
                }),
            };
            registered.push(json!({"id": r.id, "verifies": verify.as_ref().map(|v| v.header.clone())}));
            store.register_receiver(&token, &r.id, verify);
        }
        self.ledger.append(Kind::Note, json!({"event": "infrastructure", "token": token, "receivers": registered}))?;
        Ok(())
    }

    fn candidate(&self, test: &TestFile, base: &BTreeMap<String, String>, nonce: &str) -> Result<Candidate, ExecError> {
        let b = Bindings { canaries: BTreeMap::new(), values: base.clone() };
        let r = |s: &str| b.resolve(s).map_err(|e| ExecError::Config(format!("{}: {e}", test.test.id)));
        let h = &test.test;
        let attacker = r(&h.attacker.principal)?;
        let preconditions = h.preconditions.clone().unwrap_or_else(|| {
            if h.attacker.kind == AttackerKind::Anonymous {
                vec![Capability::Internet]
            } else {
                vec![Capability::Internet, Capability::OwnAccount]
            }
        });
        Ok(Candidate {
            id: format!("{}#{nonce}", h.id),
            claim: r(&h.claim)?,
            oracle_class: h.oracle_class.clone(),
            vuln_type: h.vuln_type.clone(),
            attacker: Attacker { kind: h.attacker.kind, principal: attacker },
            victim: h.victim.as_deref().map(r).transpose()?,
            asset: Asset { resource: h.asset.resource.clone(), owner: r(&h.asset.owner)? },
            control: h.control.clone(),
            preconditions,
            claimed: r(&h.claimed)?.parse().map_err(ExecError::Config)?,
        })
    }

    fn canaries(
        &self,
        test: &TestFile,
        base: &BTreeMap<String, String>,
        run_id: &str,
        cfg: &RunConfig<'_>,
    ) -> BTreeMap<String, String> {
        let b = Bindings { canaries: BTreeMap::new(), values: base.clone() };
        test.canaries
            .iter()
            .map(|(label, d)| {
                let owner = b.resolve(&d.owner).unwrap_or_else(|_| d.owner.clone());
                (label.clone(), canary(&cfg.campaign_key, &owner, &d.field, run_id, label))
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    async fn session(
        &mut self,
        test: &TestFile,
        subtests: &[TestFile],
        candidate: &Candidate,
        b: &mut Bindings,
        session: u32,
        obs: &mut Observed,
        cfg: &mut RunConfig<'_>,
    ) -> Result<(), Halt> {
        let mut crossing_fired = false;
        let mut baseline_all = true;
        let (mut impact_ran, mut impact_all, mut impact_baseline_all) = (false, true, true);
        let mut subtests_done = session != 0;
        for step in test.step.iter().filter(|s| !matches!(s.role, StepRole::Cleanup | StepRole::CleanupCheck)) {
            // An impact step exercises what the crossing obtained: without a crossing there's nothing to use.
            if step.role == StepRole::Impact && !crossing_fired {
                self.ledger.append(
                    Kind::Note,
                    json!({"event": "impact_skipped", "step": step.id, "session": session, "reason": "the crossing didn't fire"}),
                )?;
                continue;
            }
            // Sub-tests ask what the attacker can learn *before* acting, so in session 0 they run after
            // setup and baseline, before the first attack, crossing or negative step changes anything.
            if !subtests_done && !matches!(step.role, StepRole::Setup | StepRole::Baseline) {
                self.subtests(subtests, candidate, b, obs, cfg).await?;
                subtests_done = true;
                // Intent Mining: the UI now, as the attacker and the victim, with the test's objects in it.
                if session == 0
                    && obs.ui_live.is_none()
                    && let Some(ui) = cfg.ui
                    && !ui.pages.is_empty()
                {
                    let pages: Vec<url::Url> = ui.pages.iter().filter_map(|p| url::Url::parse(p).ok()).collect();
                    let who: Vec<String> =
                        std::iter::once(candidate.attacker.principal.clone()).chain(candidate.victim.clone()).collect();
                    if let Ok(live) = vf_intent::mine_principals(
                        self.kernel,
                        self.client,
                        self.ledger,
                        &mut *cfg.approver,
                        &pages,
                        Some(&who),
                    )
                    .await
                    {
                        // Added to what the UI offered before, never replacing it: a single-page app's offers
                        // come from rendering, not from these pages, and more "offered" can only weaken a "not
                        // offered" judgment, never invent one.
                        let mut merged = ui.clone();
                        for (p, o) in live.by_principal {
                            merged.by_principal.entry(p).or_default().merge(o);
                        }
                        obs.ui_live = Some(merged);
                    }
                }
            }
            let repeats = if step.role == StepRole::Crossing { test.replay.attempts } else { 1 };
            for attempt in 0..repeats {
                if session == 0 && attempt == 0 && matches!(step.role, StepRole::Attack | StepRole::Crossing) {
                    if let Ok(i) = self.build_intent(step, b) {
                        let fields = i
                            .body
                            .as_deref()
                            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
                            .and_then(|v| v.as_object().map(|o| o.keys().cloned().collect()))
                            .unwrap_or_default();
                        obs.acted.push((
                            i.principal.clone(),
                            format!("{:?}", i.method).to_ascii_uppercase(),
                            i.url.path().to_string(),
                            fields,
                        ));
                    }
                }
                let x = self.exchange(step, b, session, attempt, cfg).await?;
                obs.wrote |= step.method.changes_state();
                if let Some(req) = &step.require
                    && !req.status.contains(&x.status)
                {
                    return stop(format!(
                        "precondition failed: step \"{}\" expected status {:?}, got {}",
                        step.id, req.status, x.status
                    ));
                }
                if attempt == 0 {
                    for name in capture(step, &x, b) {
                        if session == 0 {
                            let who = b.resolve(&step.as_principal).unwrap_or_default();
                            obs.captured_by.insert(name, who);
                        }
                    }
                }
                let Some(expect) = &step.expect else { continue };
                let (fired, r) = self.judge(step, expect, &x, b, session, attempt).await?;
                obs.ledger_refs.push(r.clone());
                let kind = oracle_kind(expect);
                if fired
                    && matches!(step.role, StepRole::Crossing | StepRole::Impact)
                    && let Expect::CanaryPresent { canary } = expect
                    && test.canaries.get(canary).is_some_and(|c| c.credential)
                {
                    obs.obtained.insert(canary.clone());
                }
                match step.role {
                    StepRole::Baseline => {
                        obs.baseline.add(kind, fired, r);
                        baseline_all &= fired;
                        if session == 0 && obs.owner_view.is_none() {
                            obs.owner_view = Some((x.body.clone(), oracle_token(expect, b)));
                        }
                    }
                    StepRole::Crossing => {
                        obs.crossing.add(kind, fired, r);
                        crossing_fired |= fired;
                    }
                    StepRole::NegativeControl => {
                        obs.negative.add(kind, fired, r);
                    }
                    StepRole::IntentDoor => {
                        let checks = step.via.as_deref().unwrap_or(&step.door);
                        let door = b.values.get(checks.trim_matches(['{', '}'])).cloned().unwrap_or_default();
                        *obs.intent_doors.entry(door).or_default() |= fired;
                    }
                    StepRole::Breadth => obs.breadth_fired |= fired,
                    StepRole::ImpactBaseline => impact_baseline_all &= fired,
                    StepRole::Impact => {
                        obs.impact.add(kind, fired, r);
                        impact_ran = true;
                        impact_all &= fired;
                    }
                    _ => {}
                }
            }
        }
        if crossing_fired {
            obs.crossing.sessions_fired += 1;
        }
        if impact_ran {
            obs.impact_sessions += 1;
            obs.impact_sessions_fired += u32::from(impact_all);
        }
        obs.impact_baseline_failed |= !impact_baseline_all;
        obs.baseline_failed |= !baseline_all;
        if !subtests_done {
            self.subtests(subtests, candidate, b, obs, cfg).await?;
        }
        Ok(())
    }

    async fn subtests(
        &mut self,
        subtests: &[TestFile],
        candidate: &Candidate,
        b: &Bindings,
        obs: &mut Observed,
        cfg: &mut RunConfig<'_>,
    ) -> Result<(), Halt> {
        for sub in subtests {
            let rec = self.run_subtest(sub, candidate, b, cfg).await?;
            if let SubTestStatus::Executed { ledger_ref, .. } = &rec.status {
                obs.ledger_refs.push(ledger_ref.clone());
            }
            obs.subtests.push(rec);
        }
        Ok(())
    }

    /// Cleanup steps always run, even after a stop. A step whose placeholders can't resolve (its capture
    /// never happened, so nothing was created) is skipped and logged.
    async fn cleanup(
        &mut self,
        test: &TestFile,
        b: &Bindings,
        session: u32,
        obs: &mut Observed,
        cfg: &mut RunConfig<'_>,
    ) -> Result<(), Halt> {
        for step in test.step.iter().filter(|s| matches!(s.role, StepRole::Cleanup | StepRole::CleanupCheck)) {
            if b.resolve(&step.path).is_err() {
                self.ledger
                    .append(Kind::Cleanup, json!({"step": step.id, "skipped": "nothing to clean: capture absent"}))?;
                if let Some(c) = &step.rotates {
                    obs.rotated.insert(c.clone(), false);
                }
                continue;
            }
            let mut ok = false;
            for attempt in 0..=step.retry {
                ok = match self.exchange(step, b, session, 0, cfg).await {
                    Ok(x) => {
                        let mut ok = match &step.require {
                            Some(req) => req.status.contains(&x.status),
                            None => (200..300).contains(&x.status),
                        };
                        let mut entry = json!({"step": step.id, "status": x.status});
                        // A cleanup check: its oracle has to come out the way `ok_if` says.
                        if let (Some(expect), Some(ok_if)) = (&step.expect, step.ok_if) {
                            let (fired, r) = self.judge(step, expect, &x, b, session, 0).await?;
                            obs.ledger_refs.push(r);
                            ok &= fired == (ok_if == FiredCondition::Fired);
                            entry["check"] = json!({"fired": fired, "ok_if": ok_if});
                        }
                        entry["ok"] = json!(ok);
                        entry["attempt"] = json!(attempt + 1);
                        self.ledger.append(Kind::Cleanup, entry)?;
                        ok
                    }
                    Err(Halt::Stop(reason)) => {
                        self.ledger.append(
                            Kind::Cleanup,
                            json!({"step": step.id, "ok": false, "reason": reason, "attempt": attempt + 1}),
                        )?;
                        false
                    }
                    Err(fatal) => return Err(fatal),
                };
                if ok {
                    break;
                }
            }
            obs.cleanup_ok &= ok;
            if let Some(c) = &step.rotates {
                *obs.rotated.entry(c.clone()).or_insert(true) &= ok;
            }
        }
        Ok(())
    }

    fn build_intent(&self, step: &Step, b: &Bindings) -> Result<RequestIntent, Halt> {
        let unbound =
            |e: vf_oracle::OracleError| Halt::Stop(format!("step \"{}\": {e} (a capture didn't happen)", step.id));
        let principal = b.resolve(&step.as_principal).map_err(unbound)?;
        let door_id = b.resolve(&step.door).map_err(unbound)?;
        let Some(door) = self.scope.door(&door_id) else { return stop(format!("door \"{door_id}\" not in scope")) };
        let path = b.resolve(&step.path).map_err(unbound)?;
        let mut url = Url::parse(&format!("{}{path}", door.base.trim_end_matches('/')))
            .map_err(|e| Halt::Stop(format!("step \"{}\": bad URL: {e}", step.id)))?;
        if !step.query.is_empty() {
            let mut q = url.query_pairs_mut();
            for (k, v) in &step.query {
                q.append_pair(k, &b.resolve(v).map_err(unbound)?);
            }
        }
        let mut intent = RequestIntent::new(step.method, url, principal, CapabilityClass::C2);
        intent.write = step.write;
        for (k, v) in &step.headers {
            intent.headers.push((k.clone(), b.resolve(v).map_err(unbound)?));
        }
        if let Some(j) = &step.json {
            let body = resolve_json(j, b).map_err(unbound)?;
            intent.headers.push(("content-type".into(), "application/json".into()));
            intent.body = Some(body.to_string().into_bytes());
        }
        // A declared signature over the exact body bytes sent (only to vf's own listener; checked statically).
        if let Some(sig) = &step.sign {
            if door.kind != vf_core::scope::DoorKind::Infrastructure {
                return stop(format!("step \"{}\": only requests to vf's own listener are signed", step.id));
            }
            let key = b.resolve(&sig.key).map_err(unbound)?;
            let mac = vf_infra::hmac_sha256_hex(key.as_bytes(), intent.body.as_deref().unwrap_or_default());
            intent.headers.push((sig.header.clone(), format!("{}{mac}", sig.prefix)));
        }
        Ok(intent)
    }

    async fn authorize(&mut self, intent: RequestIntent, cfg: &mut RunConfig<'_>) -> Result<ArmedRequest, Halt> {
        match self.kernel.authorize(intent.clone(), Utc::now(), None) {
            Ok(a) => Ok(a),
            Err(Denied::NeedsApproval(digest)) => {
                let Some(by) = cfg.approver.approve(&intent, &digest) else {
                    return stop(format!("write not approved: {:?} {}", intent.method, intent.url));
                };
                self.ledger.append(
                    Kind::Approval,
                    json!({"digest": digest, "approved_by": by, "method": format!("{:?}", intent.method), "url": intent.url.as_str()}),
                )?;
                self.kernel
                    .authorize(intent, Utc::now(), Some(&Approval::for_digest(digest, by)))
                    .map_err(|e| Halt::Stop(format!("kernel: {e}")))
            }
            Err(e) => stop(format!("kernel denied the request: {e}")),
        }
    }

    async fn exchange(
        &mut self,
        step: &Step,
        b: &Bindings,
        session: u32,
        attempt: u32,
        cfg: &mut RunConfig<'_>,
    ) -> Result<Exchange, Halt> {
        let intent = self.build_intent(step, b)?;
        let keeps_session =
            !self.scope.is_infrastructure(&intent.url) && vf_session::recipe(&self.scope, &intent.principal).is_some();
        if keeps_session {
            self.keep_session(&intent.principal, cfg).await?;
        }
        let x = self.send_step(step, intent.clone(), session, attempt, cfg).await?;
        // The app rejected the session (it expired, or was revoked): log in again once and resend. If it's
        // still 401, that's the app's answer.
        if keeps_session && x.status == 401 {
            self.ledger.append(
                Kind::Note,
                json!({"event": "session", "principal": intent.principal, "action": "rejected_by_app", "step": step.id}),
            )?;
            self.client.drop_session(&intent.principal);
            self.keep_session(&intent.principal, cfg).await?;
            return self.send_step(step, intent, session, attempt, cfg).await;
        }
        Ok(x)
    }

    /// Session Keeper: a live session for `principal`, or the run stops with `session: …` and the principal
    /// is reported through [`Executor::session_failure`].
    async fn keep_session(&mut self, principal: &str, cfg: &mut RunConfig<'_>) -> Result<(), Halt> {
        match vf_session::ensure(self.kernel, self.client, self.ledger, &mut *cfg.approver, principal).await {
            Ok(n) => {
                self.requests += n;
                Ok(())
            }
            Err(vf_session::Failure::Ledger(e)) => Err(Halt::Fatal(ExecError::Ledger(e))),
            Err(f) => {
                self.dead_session = Some(principal.to_string());
                stop(f.to_string())
            }
        }
    }

    /// Authorize, ledger, send and ledger one step's request.
    async fn send_step(
        &mut self,
        step: &Step,
        intent: RequestIntent,
        session: u32,
        attempt: u32,
        cfg: &mut RunConfig<'_>,
    ) -> Result<Exchange, Halt> {
        let armed = self.authorize(intent, cfg).await?;
        let i = armed.intent();
        let body = i.body.as_deref().unwrap_or_default();
        self.ledger.append(
            Kind::Request,
            json!({
                "step": step.id, "role": step.role, "session": session, "attempt": attempt,
                "method": format!("{:?}", i.method), "url": i.url.as_str(), "principal": i.principal,
                "kernel_seq": armed.seq(), "approved_by": armed.approved_by(),
                "body_sha256": sha256_hex(body), "body_len": body.len(),
                "infrastructure": armed.infrastructure(), "signed": step.sign.is_some(),
            }),
        )?;
        self.requests += 1;
        if i.method.changes_state() {
            self.writes += 1;
        }
        let x = self.client.send(&armed).await.map_err(|e| Halt::Stop(format!("http: {e}")))?;
        let content_type = x.headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.clone());
        self.ledger.append(
            Kind::Response,
            json!({
                "step": step.id, "status": x.status, "content_type": content_type,
                "length": x.body.len(), "sha256": sha256_hex(x.body.as_bytes()), "truncated": x.truncated,
            }),
        )?;
        Ok(x)
    }

    /// Evaluate a step's oracle: on the response, or (`oob_callback`) on what reached vf's listener.
    async fn judge(
        &mut self,
        step: &Step,
        expect: &Expect,
        x: &Exchange,
        b: &Bindings,
        session: u32,
        attempt: u32,
    ) -> Result<(bool, String), Halt> {
        match expect {
            Expect::OobCallback { canary } => self.oob_oracle(step, canary, b, session, attempt).await,
            _ => self.oracle(step, expect, x, b, session, attempt),
        }
    }

    /// `oob_callback`: a record of this run's token carrying the canary reached the listener. A delivery to a
    /// verifying receiver counts only if its signature checked out; one that didn't settles as not fired.
    async fn oob_oracle(
        &mut self,
        step: &Step,
        label: &str,
        b: &Bindings,
        session: u32,
        attempt: u32,
    ) -> Result<(bool, String), Halt> {
        let Some((store, _)) = self.infra.clone() else {
            return stop(format!("step \"{}\": oob_callback needs the Infrastructure Kit running", step.id));
        };
        let token = b.values.get("oob.token").cloned().ok_or_else(|| Halt::Stop("no run token".into()))?;
        let Some(canary) = b.canaries.get(label).cloned() else {
            return stop(format!("step \"{}\": canary \"{label}\" is not bound", step.id));
        };
        let (fired, rec) = store
            .wait(&token, OOB_WAIT, |r| {
                r.contains(&canary).then_some(match (&r.receiver, r.verified) {
                    (Some(_), Some(v)) => v,
                    _ => true,
                })
            })
            .await;
        let e = self.ledger.append(
            Kind::Oracle,
            json!({
                "step": step.id, "role": step.role, "session": session, "attempt": attempt,
                "oracle": OracleKind::OobCallback, "fired": fired, "token": canary,
                "record": rec.as_ref().map(vf_infra::Record::summary),
            }),
        )?;
        Ok((fired, e.hash))
    }

    fn oracle(
        &mut self,
        step: &Step,
        expect: &Expect,
        x: &Exchange,
        b: &Bindings,
        session: u32,
        attempt: u32,
    ) -> Result<(bool, String), Halt> {
        let resp = Response { status: x.status, headers: x.headers.clone(), body: x.body.clone() };
        let o = evaluate(expect, &resp, b).map_err(|e| Halt::Stop(format!("step \"{}\": {e}", step.id)))?;
        // Only vf-created tokens are stored in clear (PCF spec §3).
        let token = match expect {
            Expect::CanaryPresent { canary }
            | Expect::CanaryAbsent { canary }
            | Expect::OobCallback { canary }
            | Expect::BrowserBeacon { canary } => b.canaries.get(canary).cloned(),
            Expect::ValuePresent { value } => b.resolve(value).ok(),
            Expect::ExactValue { json_path, .. } => Some(json_path.clone()),
            Expect::RecordPresent { fields } => Some(fields.keys().cloned().collect::<Vec<_>>().join(",")),
        };
        let e = self.ledger.append(
            Kind::Oracle,
            json!({
                "step": step.id, "role": step.role, "session": session, "attempt": attempt,
                "oracle": oracle_kind(expect), "fired": o.fired, "token": token,
                "hits": o.body_offsets.iter().take(16).collect::<Vec<_>>(),
            }),
        )?;
        Ok((o.fired, e.hash))
    }

    fn principal_tenant(&self, name: &str) -> Option<String> {
        self.scope.principal(name).map(|p| p.tenant.clone()).filter(|t| t != "none")
    }

    async fn run_subtest(
        &mut self,
        sub: &TestFile,
        candidate: &Candidate,
        parent: &Bindings,
        cfg: &mut RunConfig<'_>,
    ) -> Result<SubTestRecord, Halt> {
        let st = sub.subtest.as_ref().expect("checked in run()");
        let mut rec = SubTestRecord {
            id: sub.test.id.clone(),
            origin: Origin::Library { name: sub.test.id.clone(), version: "v0".into() },
            kind: st.kind,
            limitation: st.limitation,
            status: SubTestStatus::NotRun { reason: String::new() },
        };
        let not_run = |mut rec: SubTestRecord, reason: String| {
            rec.status = SubTestStatus::NotRun { reason };
            rec
        };
        if st.kind == SubTestKind::IntentLookup {
            return Ok(not_run(rec, "intent lookups arrive with Intent Mining (Phase 4)".into()));
        }
        // Bind from the sub-test's own values, then the parent's values and captures, then built-ins.
        let mut values = BTreeMap::new();
        for (name, p) in &sub.params {
            let v = match &p.value {
                Some(v) => match parent.resolve(&value_string(v)) {
                    Ok(resolved) => Some(resolved),
                    Err(e) => return Ok(not_run(rec, format!("parameter \"{name}\": {e}"))),
                },
                None => parent.values.get(name).cloned().or_else(|| match name.as_str() {
                    "owner_tenant" => self.principal_tenant(&candidate.asset.owner),
                    "attacker_tenant" => self.principal_tenant(&candidate.attacker.principal),
                    _ => None,
                }),
            };
            match v {
                Some(v) => {
                    values.insert(name.clone(), v);
                }
                None => return Ok(not_run(rec, format!("parameter \"{name}\" couldn't be bound from the parent"))),
            }
        }
        add_attributes(sub, &self.scope, &mut values);
        let b = Bindings { canaries: self.canaries(sub, &values, &format!("{}-sub", cfg.run_nonce), cfg), values };
        let want_fired = st.confirmed_if == Some(FiredCondition::Fired);
        let mut all_match = true;
        for step in &sub.step {
            let x = match self.exchange(step, &b, 0, 0, cfg).await {
                Ok(x) => x,
                Err(Halt::Stop(reason)) => return Ok(not_run(rec, reason)),
                Err(fatal) => return Err(fatal),
            };
            if let Some(req) = &step.require
                && !req.status.contains(&x.status)
            {
                return Ok(not_run(rec, format!("precondition failed in \"{}\": got {}", step.id, x.status)));
            }
            if let Some(expect) = &step.expect {
                match self.oracle(step, expect, &x, &b, 0, 0) {
                    Ok((fired, _)) => all_match &= fired == want_fired,
                    Err(Halt::Stop(reason)) => return Ok(not_run(rec, reason)),
                    Err(fatal) => return Err(fatal),
                }
            }
        }
        let result = if all_match { SubTestResult::Confirmed } else { SubTestResult::RuledOut };
        let e = self.ledger.append(
            Kind::Subtest,
            json!({"id": rec.id, "limitation": rec.limitation, "result": result, "origin": "library"}),
        )?;
        rec.status = SubTestStatus::Executed { result, ledger_ref: e.hash };
        Ok(rec)
    }

    /// Library v0 sub-tests that read the signed scope: same organization, feature state.
    fn standard_subtests(&mut self, c: &Candidate, obs: &Observed) -> Result<Vec<SubTestRecord>, ExecError> {
        let mut out = Vec::new();
        let lib = || Origin::Library { name: "std".into(), version: "v0".into() };
        if c.attacker.kind == AttackerKind::OtherTenant {
            let (a, o) = (self.principal_tenant(&c.attacker.principal), self.principal_tenant(&c.asset.owner));
            out.push(match (a, o) {
                (Some(a), Some(o)) => {
                    let result = if a == o { SubTestResult::Confirmed } else { SubTestResult::RuledOut };
                    let e = self.ledger.append(
                        Kind::Subtest,
                        json!({"id": "std.same-organization", "attacker_tenant": a, "owner_tenant": o, "result": result}),
                    )?;
                    SubTestRecord {
                        id: "std.same-organization".into(),
                        origin: lib(),
                        kind: SubTestKind::PreconditionProbe,
                        limitation: Limitation::SameOrganization,
                        status: SubTestStatus::Executed { result, ledger_ref: e.hash },
                    }
                }
                _ => SubTestRecord {
                    id: "std.same-organization".into(),
                    origin: lib(),
                    kind: SubTestKind::PreconditionProbe,
                    limitation: Limitation::SameOrganization,
                    status: SubTestStatus::NotRun { reason: "attacker or owner tenant unknown".into() },
                },
            });
        }
        if let Some(feature) = &c.control {
            let state = self
                .principal_tenant(&c.asset.owner)
                .and_then(|t| self.scope.account(&t).and_then(|a| a.features.get(feature).copied()));
            let status = match state {
                Some(FeatureState::Enabled) | Some(FeatureState::Disabled) => {
                    let result = if state == Some(FeatureState::Enabled) {
                        SubTestResult::RuledOut
                    } else {
                        SubTestResult::Confirmed
                    };
                    let e = self.ledger.append(
                        Kind::Subtest,
                        json!({"id": "std.feature-state", "feature": feature, "result": result}),
                    )?;
                    SubTestStatus::Executed { result, ledger_ref: e.hash }
                }
                _ => SubTestStatus::NotRun { reason: format!("feature \"{feature}\" state is unknown in the scope") },
            };
            out.push(SubTestRecord {
                id: "std.feature-state".into(),
                origin: lib(),
                kind: SubTestKind::PreconditionProbe,
                limitation: Limitation::FeatureNotEnabled,
                status,
            });
        }
        out.extend(self.library_v1(c, obs)?);
        Ok(out)
    }

    /// Library v1 (Phase 2): the G8 sub-tests every candidate needs, all deterministic.
    /// - `std.public-by-design`: does the owner's own view of the object flag it public?
    /// - `std.shared-with-attacker`: does the object, as the owner sees it, name the attacker (read claims)?
    /// - `std.documented-behavior`: does the scope's reviewed documentation allow this?
    /// - `std.active-interaction`: for victim-assisted candidates; needs a browser (Phase 3), so not run.
    fn library_v1(&mut self, c: &Candidate, obs: &Observed) -> Result<Vec<SubTestRecord>, ExecError> {
        let lib = || Origin::Library { name: "std".into(), version: "v1".into() };
        let mut out = Vec::new();
        let mut record = |me: &mut Self,
                          id: &str,
                          kind: SubTestKind,
                          lim: Limitation,
                          r: Result<(SubTestResult, Value), String>|
         -> Result<(), ExecError> {
            let status = match r {
                Ok((result, detail)) => {
                    let e = me.ledger.append(
                        Kind::Subtest,
                        json!({"id": id, "limitation": lim, "result": result, "detail": detail}),
                    )?;
                    SubTestStatus::Executed { result, ledger_ref: e.hash }
                }
                Err(reason) => {
                    me.ledger.append(Kind::Subtest, json!({"id": id, "limitation": lim, "not_run": reason}))?;
                    SubTestStatus::NotRun { reason }
                }
            };
            out.push(SubTestRecord { id: id.into(), origin: lib(), kind, limitation: lim, status });
            Ok(())
        };
        if c.is_object_level() {
            let object = owner_object(obs.owner_view.as_ref());
            let public = object.as_ref().map_err(Clone::clone).map(|o| match public_flag(o) {
                Some(field) => (SubTestResult::Confirmed, json!({"flag": field})),
                None => (SubTestResult::RuledOut, json!({"flag": null})),
            });
            record(self, "std.public-by-design", SubTestKind::PreconditionProbe, Limitation::PublicByDesign, public)?;

            let shared = if c.attacker.kind == AttackerKind::Anonymous {
                // Sharing names someone; an anonymous visitor is no one. Data that anyone may read is public,
                // and that's std.public-by-design's question, not this one.
                Ok((SubTestResult::RuledOut, json!({"reason": "an anonymous visitor has no identity to share with"})))
            } else if matches!(c.claimed, vf_core::evidence::Authority::Read { .. }) {
                let ids: Vec<String> = self
                    .scope
                    .principal(&c.attacker.principal)
                    .map(|p| p.attributes.values().filter(|v| !v.trim().is_empty()).cloned().collect())
                    .unwrap_or_default();
                if ids.is_empty() {
                    Err("the attacker principal has no app identity (attributes) to look for".to_string())
                } else {
                    // Shared, but if the app's own stricter door hides this data from the attacker, the
                    // sharing evidently doesn't cover it (e.g. a member of a project, reading notes the
                    // project page hides from members).
                    let hidden_by_app = obs.intent_doors.values().any(|fired| !fired);
                    object.as_ref().map_err(Clone::clone).map(|o| match names_any(o, &ids) {
                        Some(found) if hidden_by_app => (
                            SubTestResult::RuledOut,
                            json!({"names_attacker": found, "but": "a stricter door hides this data from them"}),
                        ),
                        Some(found) => (SubTestResult::Confirmed, json!({"names_attacker": found})),
                        None => (SubTestResult::RuledOut, json!({"looked_for": ids.len()})),
                    })
                }
            } else {
                // Sharing an object grants access to it, not this change: for a write or account claim it
                // doesn't make the behavior intended.
                Ok((SubTestResult::RuledOut, json!({"reason": "not a read claim"})))
            };
            record(
                self,
                "std.shared-with-attacker",
                SubTestKind::PreconditionProbe,
                Limitation::SharedWithAttacker,
                shared,
            )?;
        }
        let documented = match &self.scope.documentation {
            None => Err("no reviewed documentation in the scope ([documentation])".to_string()),
            Some(d) => {
                let role = match c.attacker.kind {
                    AttackerKind::Anonymous => "anonymous".to_string(),
                    _ => self.scope.principal(&c.attacker.principal).map(|p| p.role.clone()).unwrap_or_default(),
                };
                let claimed = c.claimed.to_string();
                let hit = d.statement.iter().find(|s| {
                    s.allows.covers(&role, &claimed) && !(s.allows.attacker_role == "*" && role == "anonymous")
                });
                Ok(match hit {
                    Some(s) => {
                        (SubTestResult::Confirmed, json!({"statement": s.id, "source": s.source, "quote": s.quote}))
                    }
                    None => (SubTestResult::RuledOut, json!({"checked": d.statement.len(), "reviewed": d.reviewed})),
                })
            }
        };
        record(self, "std.documented-behavior", SubTestKind::IntentLookup, Limitation::DocumentedBehavior, documented)?;
        if c.attacker.kind == AttackerKind::VictimAssisted {
            record(
                self,
                "std.active-interaction",
                SubTestKind::DslExperiment,
                Limitation::ActiveInteractionRequired,
                Err("measuring the victim's interaction needs a browser (Phase 3)".into()),
            )?;
        }
        Ok(out)
    }

    /// Library v0 ID-source check from the run itself, for object-level candidates:
    /// - the crossing request names no object ID (a collection read): no ID is needed → ruled out;
    /// - an ID it names was captured from a response served to the attacker → ruled out.
    ///
    /// Otherwise it says nothing, and a DSL probe (or its absence) decides. Object IDs in object-level
    /// tests must be written as placeholders, never literals, or this check can't see them.
    fn id_source_from_capture(
        &mut self,
        test: &TestFile,
        c: &Candidate,
        obs: &Observed,
    ) -> Result<Option<SubTestRecord>, ExecError> {
        if !c.is_object_level() {
            return Ok(None);
        }
        let Some(crossing) = test.step.iter().find(|s| s.role == StepRole::Crossing) else { return Ok(None) };
        let mut names = vf_core::dsl::placeholders(&crossing.path).unwrap_or_default();
        for v in crossing.query.values() {
            names.extend(vf_core::dsl::placeholders(v).unwrap_or_default());
        }
        let reason = if names.is_empty() {
            "the crossing request names no object ID (collection read)".to_string()
        } else if let Some(n) = names.iter().find(|n| obs.captured_by.get(*n) == Some(&c.attacker.principal)) {
            format!("object ID \"{n}\" was in a response served to the attacker")
        } else {
            return Ok(None);
        };
        let e = self.ledger.append(
            Kind::Subtest,
            json!({"id": "std.id-source.capture", "limitation": Limitation::IdSourceUnknown, "result": SubTestResult::RuledOut, "reason": reason}),
        )?;
        Ok(Some(SubTestRecord {
            id: "std.id-source.capture".into(),
            origin: Origin::Library { name: "std".into(), version: "v0".into() },
            kind: SubTestKind::PreconditionProbe,
            limitation: Limitation::IdSourceUnknown,
            status: SubTestStatus::Executed { result: SubTestResult::RuledOut, ledger_ref: e.hash },
        }))
    }

    fn evidence(
        &mut self,
        test: &TestFile,
        candidate: Candidate,
        obs: Observed,
        cfg: &RunConfig<'_>,
    ) -> Result<EvidenceSet, ExecError> {
        let missing = |role: &str| ExecError::Config(format!("{}: no {role} oracle was evaluated", test.test.id));
        let baseline_all = !obs.baseline_failed && obs.baseline.fired > 0;
        let oracles = Oracles {
            baseline: obs.baseline.result(baseline_all).ok_or_else(|| missing("baseline"))?,
            crossing: obs.crossing.result(obs.crossing.fired > 0).ok_or_else(|| missing("crossing"))?,
            negative_control: obs.negative.result(obs.negative.fired > 0).ok_or_else(|| missing("negative_control"))?,
        };
        let declared = test.impact.as_ref().ok_or_else(|| missing("impact"))?;
        // `high` needs a breadth step that fired (DSL spec §9).
        let cap = |e: Effect| if e == Effect::High && !obs.breadth_fired { Effect::Low } else { e };
        // With impact steps, "observed" has to be earned: they fired in every session they ran in, and the
        // impact channel was shown to work for the legitimate party (impact_baseline).
        let has_impact_steps = test.step.iter().any(|s| s.role == StepRole::Impact);
        let exercised_all =
            obs.impact_sessions > 0 && obs.impact_sessions_fired == obs.impact_sessions && !obs.impact_baseline_failed;
        let observed = match declared.level {
            vf_core::dsl::DeclaredLevel::Observed => !has_impact_steps || exercised_all,
            vf_core::dsl::DeclaredLevel::Inferred => false,
        };
        let impact = Impact {
            level: if observed { ImpactLevel::Observed } else { ImpactLevel::Inferred },
            confidentiality: cap(declared.confidentiality),
            integrity: cap(declared.integrity),
            availability: cap(declared.availability),
            subsequent: Cia {
                confidentiality: cap(declared.subsequent.confidentiality),
                integrity: cap(declared.subsequent.integrity),
                availability: cap(declared.subsequent.availability),
            },
            exercised: if has_impact_steps { obs.impact.result(exercised_all) } else { None },
        };
        let lineage = self
            .scope
            .principal(&candidate.attacker.principal)
            .map(|p| CredentialUse {
                principal: p.name.clone(),
                principal_role: p.role.clone(),
                created_by: p.lineage.created_by.clone(),
                creator_role: p.lineage.authority.clone(),
            })
            .into_iter()
            .collect();
        let mut intent: Vec<IntentSignal> = obs
            .intent_doors
            .into_iter()
            .map(|(door, fired)| IntentSignal::StrictestDoor { door, denied: !fired })
            .collect();
        // The app's own UI (Intent Mining): what the attacker's requests are, as its UI offers them. "Not
        // offered" (an action, field or object the UI gives someone else) counts for any claim; "offered"
        // only for a read, since offering an action says nothing about what it should produce.
        if let Some(ui) = obs.ui_live.as_ref().or(cfg.ui) {
            let attacker = candidate.attacker.principal.clone();
            let judged: Vec<vf_intent::Judgment> = obs
                .acted
                .iter()
                .filter(|(p, ..)| *p == attacker)
                .filter_map(|(p, m, path, f)| ui.judge(p, candidate.victim.as_deref(), m, path, f))
                .collect();
            let read = matches!(candidate.claimed, vf_core::evidence::Authority::Read { .. });
            if let Some(j) = judged.iter().find(|j| !j.offered) {
                intent.push(IntentSignal::UiPolicy { offered: false });
                let _ = self
                    .ledger
                    .append(Kind::Note, json!({"event": "intent", "ui_policy": "not_offered", "why": j.why}));
            } else if let Some(j) = judged.iter().find(|j| j.offered).filter(|_| read) {
                intent.push(IntentSignal::UiPolicy { offered: true });
                let _ =
                    self.ledger.append(Kind::Note, json!({"event": "intent", "ui_policy": "offered", "why": j.why}));
            }
        }
        if self.scope.scope.environment == vf_core::scope::Environment::Lab
            && let Some(intended) = cfg.lab_intent
        {
            intent.push(IntentSignal::LabGroundTruth { intended });
        }
        let has_cleanup_steps = test.step.iter().any(|s| s.role == StepRole::Cleanup);
        Ok(EvidenceSet {
            format: vf_core::evidence::FORMAT.into(),
            scope_id: self.scope.scope.id.clone(),
            environment: self.scope.scope.environment,
            subtest_library: LibraryVersion::V1,
            candidate,
            scope_check: ScopeCheck { all_requests_in_scope: true, classes_allowed: true },
            lineage,
            oracles,
            impact,
            replay: ReplayEvidence {
                clean_session_runs: obs.crossing.sessions_fired,
                attempts: obs.crossing.evaluations,
                successes: obs.crossing.fired,
                timing_window_required: test.replay.timing_window_required,
            },
            intent,
            subtests: obs.subtests,
            open_questions: Vec::new(),
            cleanup: Cleanup {
                verified: obs.cleanup_ok && (!obs.wrote || has_cleanup_steps),
                credentials_obtained: !obs.obtained.is_empty(),
                credentials_rotated: obs.obtained.iter().all(|c| obs.rotated.get(c) == Some(&true)),
            },
            ledger_refs: obs.ledger_refs,
        })
    }
}

/// The token a baseline oracle looked for: where in the owner's view the asset is.
fn oracle_token(e: &Expect, b: &Bindings) -> Option<String> {
    match e {
        Expect::CanaryPresent { canary } | Expect::CanaryAbsent { canary } => b.canaries.get(canary).cloned(),
        Expect::ValuePresent { value } => b.resolve(value).ok(),
        Expect::ExactValue { equals, .. } => Some(value_string(equals)),
        Expect::RecordPresent { fields } => fields.values().find_map(|v| v.as_str()).and_then(|s| b.resolve(s).ok()),
        Expect::OobCallback { .. } | Expect::BrowserBeacon { .. } => None,
    }
}

/// The object the owner's view is about: the deepest JSON object holding the oracle's token (or the whole
/// document if there's no token to look for).
fn owner_object(view: Option<&(String, Option<String>)>) -> Result<serde_json::Map<String, Value>, String> {
    let (body, token) = view.ok_or_else(|| "no owner's view of the object (the baseline didn't run)".to_string())?;
    // JSON, or a stream of JSON records: Server-Sent Events `data:` lines, or one record per line.
    let doc: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            let records: Vec<Value> = body
                .lines()
                .map(|l| l.strip_prefix("data:").unwrap_or(l).trim())
                .filter_map(|l| serde_json::from_str::<Value>(l).ok().filter(Value::is_object))
                .collect();
            if records.is_empty() {
                return Err("the owner's view of the object isn't JSON".to_string());
            }
            Value::Array(records)
        }
    };
    fn holds(v: &Value, t: &str) -> bool {
        match v {
            Value::String(s) => s.to_ascii_lowercase().contains(t),
            Value::Number(n) => n.to_string() == t,
            Value::Array(a) => a.iter().any(|x| holds(x, t)),
            Value::Object(o) => o.values().any(|x| holds(x, t)),
            _ => false,
        }
    }
    fn deepest<'a>(v: &'a Value, t: &str) -> Option<&'a serde_json::Map<String, Value>> {
        let children: Box<dyn Iterator<Item = &Value>> = match v {
            Value::Object(o) => Box::new(o.values()),
            Value::Array(a) => Box::new(a.iter()),
            _ => return None,
        };
        for c in children {
            if holds(c, t)
                && let Some(found) = deepest(c, t)
            {
                return Some(found);
            }
        }
        v.as_object().filter(|_| holds(v, t))
    }
    let found = match token {
        Some(t) => deepest(&doc, &t.to_ascii_lowercase()).cloned(),
        None => doc.as_object().cloned(),
    };
    found.ok_or_else(|| "couldn't find the object in the owner's view".to_string())
}

/// A field on the object that says it's public, by the app's own data.
fn public_flag(o: &serde_json::Map<String, Value>) -> Option<String> {
    const BOOL_KEYS: &[&str] =
        &["public", "ispublic", "publiclyvisible", "publicaccess", "publiclyaccessible", "anyonecanview"];
    const ENUM_KEYS: &[&str] = &["visibility", "access", "accesslevel", "privacy", "sharing", "audience"];
    const PUBLIC_VALUES: &[&str] = &["public", "anyone", "everyone", "anyonewithlink", "open", "internet", "unlisted"];
    let norm = |s: &str| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
    o.iter().find_map(|(k, v)| {
        let key = norm(k);
        let flagged = (BOOL_KEYS.contains(&key.as_str()) && *v == Value::Bool(true))
            || (ENUM_KEYS.contains(&key.as_str())
                && v.as_str().is_some_and(|s| PUBLIC_VALUES.contains(&norm(s).as_str())));
        flagged.then(|| k.clone())
    })
}

/// The first of `ids` the object names anywhere (exact value, case-insensitive), if any.
fn names_any(o: &serde_json::Map<String, Value>, ids: &[String]) -> Option<String> {
    fn walk(v: &Value, ids: &[String]) -> Option<String> {
        match v {
            Value::String(s) => ids.iter().find(|i| i.eq_ignore_ascii_case(s.trim())).cloned(),
            Value::Number(n) => ids.iter().find(|i| **i == n.to_string()).cloned(),
            Value::Array(a) => a.iter().find_map(|x| walk(x, ids)),
            Value::Object(m) => m.values().find_map(|x| walk(x, ids)),
            _ => None,
        }
    }
    o.values().find_map(|v| walk(v, ids))
}

/// Deterministic context features for the episode log (PLAN §4.2): computed from the signed scope and the
/// test, never from a model.
fn context_features(scope: &ScopeFile, test: &TestFile) -> serde_json::Map<String, Value> {
    let door_kinds: std::collections::BTreeSet<String> = scope
        .door
        .iter()
        .map(|d| serde_json::to_value(d.kind).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default())
        .collect();
    let h = &test.test;
    let object_level = vf_core::evidence::OBJECT_LEVEL_CLASSES.contains(&h.oracle_class.as_str());
    let pairs: Vec<(&str, Value)> = vec![
        ("environment", json!(scope.scope.environment)),
        ("doors", json!(scope.door.len())),
        ("door_kinds", json!(door_kinds)),
        ("roles", json!(scope.roles.order.len())),
        ("tenants", json!(scope.account.len())),
        ("principals", json!(scope.principal.len())),
        ("oracle_class", json!(h.oracle_class)),
        ("vuln_type", json!(h.vuln_type)),
        ("attacker_kind", json!(h.attacker.kind)),
        ("object_level", json!(object_level)),
        ("has_control", json!(h.control.is_some())),
        ("steps", json!(test.step.len())),
        ("write_steps", json!(test.step.iter().filter(|s| s.method.changes_state()).count())),
    ];
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn base_values(test: &TestFile, scope: &ScopeFile) -> BTreeMap<String, String> {
    let mut v: BTreeMap<String, String> =
        test.params.iter().filter_map(|(k, p)| p.value.as_ref().map(|v| (k.clone(), value_string(v)))).collect();
    add_attributes(test, scope, &mut v);
    v
}

/// `{param.attribute}` values: each principal parameter's app identity from the scope.
fn add_attributes(test: &TestFile, scope: &ScopeFile, values: &mut BTreeMap<String, String>) {
    for (k, p) in &test.params {
        if p.ty != vf_core::dsl::ParamType::Principal {
            continue;
        }
        let Some(principal) = values.get(k).and_then(|n| scope.principal(n)) else { continue };
        let attrs: Vec<(String, String)> =
            principal.attributes.iter().map(|(a, v)| (format!("{k}.{a}"), v.clone())).collect();
        values.extend(attrs);
    }
}

fn resolve_json(v: &Value, b: &Bindings) -> Result<Value, vf_oracle::OracleError> {
    Ok(match v {
        Value::String(s) => Value::String(b.resolve(s)?),
        Value::Array(a) => Value::Array(a.iter().map(|x| resolve_json(x, b)).collect::<Result<_, _>>()?),
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, x)| Ok((k.clone(), resolve_json(x, b)?))).collect::<Result<_, _>>()?)
        }
        other => other.clone(),
    })
}

/// Captures from a JSON response; returns the names captured. A missing path just isn't captured; using it
/// later stops the run.
fn capture(step: &Step, x: &Exchange, b: &mut Bindings) -> Vec<String> {
    if step.capture.is_empty() {
        return Vec::new();
    }
    let Ok(doc) = serde_json::from_str::<Value>(&x.body) else { return Vec::new() };
    let mut got = Vec::new();
    for (name, path) in &step.capture {
        if let Some(v) = vf_core::jsonpath::parse(path).and_then(|p| vf_core::jsonpath::get(&doc, &p).cloned()) {
            b.values.insert(name.clone(), value_string(&v));
            got.push(name.clone());
        }
    }
    got
}
