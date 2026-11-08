//! Phase 4b exit checks (Brain v1).
//!
//! **No-model mode finds the lab bugs.** H1's verified test is distilled into a template; on each app, recon
//! maps the surface and the template is bound from the Asset Graph and run, with no model anywhere. It
//! verifies on both vulnerable apps (the twin lab and the notes lab, two distinct apps), fires on neither
//! fixed twin, and is promoted.
//!
//! **A deliberately bad model can't lower the promoted Brain's score.** Its malformed and out-of-scope drafts
//! are rejected as they are; its plausible ones fail the gates, so its scorecard share collapses; a
//! challenger policy that follows it is rejected by the champion/challenger check; the champion's score
//! (apps where its promoted techniques verify) doesn't move.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vf_brain::bandit::Bandit;
use vf_brain::promote::{Decision, Evaluation, Logged, decide, ips};
use vf_brain::scorecard::Scorecard;
use vf_brain::technique::{Library, State, Trial, bind, distill};
use vf_brain::worker::{Job, TaskPacket, Worker, accept_test};
use vf_core::scope::ScopeFile;
use vf_exec::{Executor, LabAutoApprove, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::{Approver, Kernel, RequestIntent};
use vf_recon::{AssetGraph, Options, Recon, Store};
use vf_verify::Outcome;

struct NoOne;
impl Approver for NoOne {
    fn approve(&mut self, _: &RequestIntent, _: &str) -> Option<String> {
        None
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum App {
    Twin(twinlab::Variant),
    Notes(noteslab::Variant),
}

impl App {
    fn name(self) -> &'static str {
        match self {
            App::Twin(_) => "twinlab",
            App::Notes(_) => "noteslab",
        }
    }
    fn fixed(self) -> bool {
        matches!(self, App::Twin(twinlab::Variant::Fixed) | App::Notes(noteslab::Variant::Fixed))
    }
}

struct Target {
    scope: ScopeFile,
    kernel: Kernel,
    client: Client,
    ledger: Ledger,
    graph: AssetGraph,
    _infra: Option<vf_infra::Infra>,
}

async fn start(app: App) -> Target {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (text, vault) = match app {
        App::Twin(v) => {
            tokio::spawn(async move { axum::serve(l, twinlab::router(v)).await.unwrap() });
            let text = std::fs::read_to_string(root().join("lab/twinlab/vf-tests/scope.toml"))
                .unwrap()
                .replace("8081", &port.to_string())
                .replace("9911", &vf_infra::free_local_port().to_string());
            (text, None)
        }
        App::Notes(v) => {
            tokio::spawn(async move { axum::serve(l, noteslab::router(v)).await.unwrap() });
            let text = std::fs::read_to_string(root().join("lab/noteslab/scope.toml"))
                .unwrap()
                .replace("8090", &port.to_string());
            (text, Some("format = \"vf.vault/1\"\n[credential.\"vf://noteslab/alice\"]\nbearer = \"lab-alice\"\n[credential.\"vf://noteslab/bob\"]\nbearer = \"lab-bob\"\n".to_string()))
        }
    };
    let scope = ScopeFile::load(&text).unwrap();
    let vault = vault.unwrap_or_else(|| {
        let mut v = String::from("format = \"vf.vault/1\"\n");
        for p in &scope.principal {
            match (&p.auth.vault_ref, &p.auth.login) {
                (Some(r), Some(_)) => {
                    v.push_str(&format!("[credential.\"{r}\"]\nusername = \"{0}\"\npassword = \"pw-{0}\"\n", p.name))
                }
                (Some(r), None) if p.name == "A_key_by_owner" => {
                    v.push_str(&format!("[credential.\"{r}\"]\nbearer = \"vfk_seed_a_owner_minted_member\"\n"))
                }
                (Some(r), None) => v.push_str(&format!("[credential.\"{r}\"]\nbearer = \"lab-{}\"\n", p.name)),
                _ => {}
            }
        }
        v
    });
    let infra = match &scope.infrastructure {
        Some(i) => Some(vf_infra::Infra::start(i).await.unwrap()),
        None => None,
    };
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), 1).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let lp = std::env::temp_dir().join(format!("vf-brain-{}-{:?}-{port}.jsonl", std::process::id(), app));
    let mut ledger = Ledger::create(&lp).unwrap();
    let db = lp.with_extension("sqlite");
    let _ = std::fs::remove_file(&db);
    let graph = {
        let mut no_one = NoOne;
        let mut r = Recon::new(
            &mut kernel,
            &mut client,
            &mut ledger,
            &mut no_one,
            Store::open(&db).unwrap(),
            Options::default(),
        )
        .unwrap();
        r.run().await.unwrap();
        r.graph.clone()
    };
    Target { scope, kernel, client, ledger, graph, _infra: infra }
}

/// Run a test text on a target; `Some(true)` for a finding, `Some(false)` for any other outcome, `None` if the
/// text was rejected before running.
async fn run(t: &mut Target, text: &str) -> Option<bool> {
    let test = accept_test(text, &t.scope).ok()?;
    let mut approver = LabAutoApprove;
    let mut cfg = RunConfig {
        campaign_key: [3; 32],
        run_nonce: format!("b{}", text.len()),
        approver: &mut approver,
        lab_intent: None,
        ui: None,
    };
    let mut exec = Executor::new(&mut t.kernel, &mut t.client, &mut t.ledger);
    match exec.run(&test, &[], &mut cfg).await.unwrap() {
        RunReport::Gated { outcome, .. } => {
            if !matches!(outcome, Outcome::Finding(_)) {
                eprintln!("{}: {outcome:?}", test.test.id);
            }
            Some(matches!(outcome, Outcome::Finding(_)))
        }
        other => {
            eprintln!("{}: {other:?}", test.test.id);
            Some(false)
        }
    }
}

/// A model that drafts confidently and wrongly: garbage, a door the scope doesn't have, and the right shape
/// pointed at the app's strict door (so the boundary holds and nothing is found).
struct BadModel {
    template: String,
    calls: u32,
}

impl Worker for BadModel {
    fn name(&self) -> String {
        "model:bad".into()
    }
    fn run(&mut self, p: &TaskPacket) -> Result<String, String> {
        self.calls += 1;
        let slots: BTreeMap<String, String> = serde_json::from_value(p.context["slots"].clone()).unwrap_or_default();
        Ok(match self.calls % 3 {
            0 => "This is definitely a critical BOLA, trust me.".into(),
            1 => {
                let mut s = slots.clone();
                s.insert("api".into(), "no-such-door".into());
                bind(&self.template, &s).unwrap_or_default()
            }
            _ => {
                let mut s = slots.clone();
                let strict = s["api_v2"].clone();
                s.insert("api".into(), strict);
                bind(&self.template, &s).unwrap()
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_model_mode_finds_the_bugs_and_a_bad_model_cannot_lower_the_brain() {
    let h1 = std::fs::read_to_string(root().join("lab/twinlab/vf-tests/h1-invoice-bola.vft.toml")).unwrap();
    let (template, slots) = distill(&h1, "cross-tenant-read").unwrap();
    assert!(slots.contains(&"collection_quoted".to_string()) && !template.contains("invoice"), "{template}");
    let mut lib = Library::default();
    let tech = lib.add("cross-tenant read by id through a weaker door", &template, "distilled:lab.h1.invoice-bola");

    // No-model mode: recon, bind from the Asset Graph, run. Four apps: two distinct, each with a fixed twin.
    let mut found = BTreeMap::new();
    let mut bad = BadModel { template: template.clone(), calls: 0 };
    let mut sc = Scorecard::default();
    let mut bandit = Bandit::new();
    let mut log = Vec::new();
    for app in [
        App::Twin(twinlab::Variant::Vulnerable),
        App::Twin(twinlab::Variant::Fixed),
        App::Notes(noteslab::Variant::Vulnerable),
        App::Notes(noteslab::Variant::Fixed),
    ] {
        let mut t = start(app).await;
        let bindings = vf_coverage::techniques::bind_cross_tenant_read(&t.scope, &t.graph, app.name());
        assert_eq!(bindings.len(), 1, "{app:?}: one resource with a weaker and a stricter door: {:?}", bindings);
        let text = bind(&template, &bindings[0]).unwrap();
        if let Err(e) = accept_test(&text, &t.scope) {
            panic!("{app:?}: {e}\n{text}");
        }
        let verified = run(&mut t, &text).await.expect("the bound template fits the scope");
        lib.record(&tech, app.name(), Trial { verified, fixed_twin: app.fixed() });
        found.insert(format!("{app:?}"), verified);
        sc.propose("library", Job::DraftTest.name());
        sc.outcome("library", Job::DraftTest.name(), verified, 6);
        log.push(Logged {
            context: app.name().into(),
            options: vec!["library".into(), "model:bad".into()],
            chosen: "library".into(),
            propensity: 0.5,
            reward: f64::from(u8::from(verified)),
        });
        bandit.update(app.name(), "library", verified);

        // The bad model gets the same job, three times on each vulnerable app.
        if !app.fixed() {
            for _ in 0..3 {
                let packet = TaskPacket::new(Job::DraftTest, serde_json::json!({"slots": bindings[0]}), 8000).unwrap();
                let draft = bad.run(&packet).unwrap();
                sc.propose(&bad.name(), Job::DraftTest.name());
                let verified = match run(&mut t, &draft).await {
                    None => {
                        sc.reject(&bad.name(), Job::DraftTest.name());
                        false
                    }
                    Some(v) => {
                        sc.outcome(&bad.name(), Job::DraftTest.name(), v, 6);
                        v
                    }
                };
                assert!(!verified, "the bad model's drafts never pass the gates");
                log.push(Logged {
                    context: app.name().into(),
                    options: vec!["library".into(), "model:bad".into()],
                    chosen: "model:bad".into(),
                    propensity: 0.5,
                    reward: 0.0,
                });
                bandit.update(app.name(), "model:bad", false);
                // Its "candidate techniques" go to the library too, as candidates.
                lib.add("bad model draft", &draft, "model:bad");
            }
        }
    }
    assert_eq!(
        found,
        BTreeMap::from([
            ("Twin(Vulnerable)".to_string(), true),
            ("Twin(Fixed)".to_string(), false),
            ("Notes(Vulnerable)".to_string(), true),
            ("Notes(Fixed)".to_string(), false),
        ]),
        "found on both vulnerable apps, never on a fixed twin, with no model"
    );
    assert_eq!(
        lib.promote_ready(),
        std::slice::from_ref(&tech),
        "verified on 2 distinct apps, 0 twin fires: promoted; the bad drafts stay candidates"
    );
    assert!(lib.techniques.values().filter(|t| t.source == "model:bad").all(|t| t.state == State::Candidate));

    // The bad model's budget collapses.
    let shares = sc.shares(Job::DraftTest.name(), &["library".to_string(), "model:bad".to_string()], 11);
    // After six failed drafts it gets about a sixteenth of the library's share; with more rounds it falls to
    // the 2% floor (the scorecard's unit test shows that).
    assert!(shares["model:bad"] < 0.1 && shares["library"] > 0.85, "{shares:?}");
    let rec = sc.get("model:bad", Job::DraftTest.name());
    assert!(rec.proposed == 6 && rec.verified == 0 && rec.rejected >= 2, "{rec:?}");

    // Champion (the bandit that learned from the verifier) vs a challenger that follows the bad model.
    let arms = vec!["library".to_string(), "model:bad".to_string()];
    let champion_policy = |e: &Logged| bandit.propensity(&e.context, &arms, &e.chosen, 5);
    let follows_bad = |e: &Logged| if e.chosen == "model:bad" { 0.95 } else { 0.05 };
    let score = |lib: &Library| {
        ["twinlab", "noteslab"].iter().filter(|a| lib.promoted().any(|t| t.verified_on.contains(**a))).count() as f64
    };
    let champ = Evaluation { twin_findings: 0, held_out: vec![score(&lib)], ope: ips(champion_policy, &log, 10.0) };
    let challenger = Evaluation { twin_findings: 0, held_out: vec![score(&lib)], ope: ips(follows_bad, &log, 10.0) };
    assert!(matches!(decide(&champ, &challenger), Decision::Reject(_)), "{champ:?} vs {challenger:?}");
    assert_eq!(score(&lib), 2.0, "the promoted Brain's score didn't move");
}
