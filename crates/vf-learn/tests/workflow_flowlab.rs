//! Phase 6 exit check: Workflow Model Learning on the flow lab (`lab/flowlab`).
//!
//! vf captures a few walkthroughs of checkout and team invites (every request through the kernel), builds
//! the alphabet from them (plus each state-changing step tried as another user), drops the reads that never
//! change, and learns each flow with L#. An independent random-walk check confirms each model. The
//! declared invariants are checked on the models; every violation is replayed on the live app and becomes
//! an ordinary vf test that goes through the executor and gates.
//!
//! On the vulnerable twin the four planted violations, and only those, are findings. Nothing is flagged on
//! the fixed twin, though cancelling after confirmation (by design) stays possible there.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};
use vf_core::dsl::Method;
use vf_core::scope::{CapabilityClass, ScopeFile};
use vf_exec::{Executor, RunConfig, RunReport};
use vf_http::{Client, FileVault};
use vf_learn::workflow::{self, Alphabet, Captured, HttpSul, Lsharp, Mealy, Sul};
use vf_ledger::Ledger;
use vf_policy::{Approval, Kernel, LabAutoApprove, RequestIntent};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Lab {
    kernel: Kernel,
    client: Client,
    ledger: Ledger,
    ledger_path: PathBuf,
    scope: ScopeFile,
    base: String,
    port: u16,
}

async fn start(variant: flowlab::Variant) -> Lab {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, flowlab::router(variant)).await.unwrap() });
    let id = if variant == flowlab::Variant::Fixed { "flowlab-fixed" } else { "flowlab-vuln" };
    let text = std::fs::read_to_string(root().join("lab/flowlab/scope.toml"))
        .unwrap()
        .replace("8095", &port.to_string())
        .replace("flowlab-vuln", id);
    let scope = ScopeFile::load(&text).unwrap();
    let mut vault = String::from("format = \"vf.vault/1\"\n");
    for p in &scope.principal {
        if let Some(r) = &p.auth.vault_ref {
            vault.push_str(&format!("[credential.\"{r}\"]\nbearer = \"lab-{}\"\n", p.name));
        }
    }
    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), 1).unwrap();
    let client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault).unwrap())).unwrap();
    let ledger_path = std::env::temp_dir().join(format!("vf-workflow-{}-{id}-{port}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&ledger_path);
    let ledger = Ledger::create(&ledger_path).unwrap();
    Lab { kernel, client, ledger, ledger_path, scope, base: format!("http://127.0.0.1:{port}/api"), port }
}

impl Lab {
    /// One walkthrough step, through the kernel, recorded as the Traffic Bus would.
    async fn rec(&mut self, walk: &mut Vec<Captured>, who: &str, m: Method, path: &str, body: Option<Value>) -> Value {
        let mut i =
            RequestIntent::new(m, url::Url::parse(&format!("{}{path}", self.base)).unwrap(), who, CapabilityClass::C2);
        if let Some(b) = &body {
            i.body = Some(serde_json::to_vec(b).unwrap());
            i.headers.push(("content-type".into(), "application/json".into()));
        }
        let ap = Approval::for_digest(i.digest(), "lab");
        let armed = self.kernel.authorize(i, chrono::Utc::now(), Some(&ap)).unwrap();
        let x = self.client.send(&armed).await.unwrap();
        walk.push(Captured {
            principal: who.into(),
            method: m,
            path: path.into(),
            json: body,
            status: x.status,
            body: x.body.clone(),
        });
        serde_json::from_str(&x.body).unwrap_or(Value::Null)
    }
}

async fn checkout_walks(lab: &mut Lab) -> Vec<Vec<Captured>> {
    use Method::*;
    let mut a = Vec::new();
    let o = lab.rec(&mut a, "alice", Post, "/orders", None).await["id"].as_str().unwrap().to_string();
    lab.rec(&mut a, "alice", Post, &format!("/orders/{o}/items"), Some(json!({"sku": "book"}))).await;
    lab.rec(&mut a, "alice", Get, &format!("/orders/{o}"), None).await;
    lab.rec(&mut a, "alice", Get, &format!("/orders/{o}/receipt"), None).await;
    lab.rec(&mut a, "alice", Post, &format!("/orders/{o}/pay"), None).await;
    lab.rec(&mut a, "alice", Get, &format!("/orders/{o}/receipt"), None).await;
    lab.rec(&mut a, "merchant", Get, &format!("/shop/orders/{o}"), None).await;
    lab.rec(&mut a, "alice", Post, &format!("/orders/{o}/confirm"), None).await;
    lab.rec(&mut a, "merchant", Get, &format!("/shop/orders/{o}"), None).await;
    lab.rec(&mut a, "alice", Get, "/me", None).await;
    lab.rec(&mut a, "alice", Delete, &format!("/orders/{o}"), None).await;
    let mut b = Vec::new();
    let o = lab.rec(&mut b, "alice", Post, "/orders", None).await["id"].as_str().unwrap().to_string();
    lab.rec(&mut b, "alice", Post, &format!("/orders/{o}/items"), Some(json!({"sku": "book"}))).await;
    lab.rec(&mut b, "alice", Post, &format!("/orders/{o}/cancel"), None).await;
    lab.rec(&mut b, "merchant", Get, &format!("/shop/orders/{o}"), None).await;
    lab.rec(&mut b, "alice", Delete, &format!("/orders/{o}"), None).await;
    vec![a, b]
}

async fn invite_walks(lab: &mut Lab) -> Vec<Vec<Captured>> {
    use Method::*;
    let mut a = Vec::new();
    let t = lab.rec(&mut a, "olivia", Post, "/teams", None).await["id"].as_str().unwrap().to_string();
    let i =
        lab.rec(&mut a, "olivia", Post, &format!("/teams/{t}/invites"), Some(json!({"username": "carol"}))).await["id"]
            .as_str()
            .unwrap()
            .to_string();
    lab.rec(&mut a, "olivia", Get, &format!("/invites/{i}"), None).await;
    lab.rec(&mut a, "carol", Get, &format!("/invites/{i}"), None).await;
    lab.rec(&mut a, "carol", Post, &format!("/invites/{i}/accept"), None).await;
    lab.rec(&mut a, "olivia", Get, &format!("/invites/{i}"), None).await;
    lab.rec(&mut a, "olivia", Delete, &format!("/teams/{t}"), None).await;
    let mut b = Vec::new();
    let t = lab.rec(&mut b, "olivia", Post, "/teams", None).await["id"].as_str().unwrap().to_string();
    let i =
        lab.rec(&mut b, "olivia", Post, &format!("/teams/{t}/invites"), Some(json!({"username": "carol"}))).await["id"]
            .as_str()
            .unwrap()
            .to_string();
    lab.rec(&mut b, "olivia", Post, &format!("/invites/{i}/revoke"), None).await;
    lab.rec(&mut b, "olivia", Get, &format!("/invites/{i}"), None).await;
    lab.rec(&mut b, "olivia", Delete, &format!("/teams/{t}"), None).await;
    vec![a, b]
}

struct Learned {
    alphabet: Alphabet,
    model: Mealy,
    dropped: Vec<String>,
    queries: u64,
    requests: u64,
}

/// Prune constant reads, learn with L#, then check the model on random words it never asked.
async fn learn(lab: &mut Lab, walks: &[Vec<Captured>]) -> Learned {
    let full = workflow::alphabet(walks, &["bob"]);
    let mut approver = LabAutoApprove;
    let mut sul = HttpSul {
        kernel: &mut lab.kernel,
        client: &mut lab.client,
        ledger: &mut lab.ledger,
        approver: &mut approver,
        base: lab.base.clone(),
        alphabet: full.clone(),
        requests: 0,
        runs: 0,
    };
    let drop = workflow::constant_reads(&mut sul, &full).await.unwrap();
    let keep: Vec<usize> = (0..full.inputs.len()).filter(|i| !drop.contains(i)).collect();
    let alphabet = full.keep(&keep);
    sul.alphabet = alphabet.clone();
    let (model, queries) = {
        let mut l = Lsharp::new(&mut sul, alphabet.names());
        let m = l.learn().await.unwrap();
        (m, l.queries)
    };
    // Independent validation: random words (a fixed LCG), never seen by the learner's own oracle.
    let mut x: u64 = 0x5eed;
    for _ in 0..150 {
        let len = 1 + (x >> 33) as usize % 8;
        let w: Vec<usize> = (0..len)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (x >> 33) as usize % alphabet.inputs.len()
            })
            .collect();
        assert_eq!(sul.run(&w).await.unwrap(), model.run(0, &w).1, "the model predicts {w:?}");
    }
    Learned {
        dropped: drop.iter().map(|i| full.inputs[*i].name()).collect(),
        alphabet,
        model,
        queries,
        requests: sul.requests,
    }
}

/// Check every invariant; replay and gate each violation. Returns invariant id → gate outcome.
async fn violations(lab: &mut Lab, l: &Learned) -> BTreeMap<String, String> {
    let invariants =
        workflow::load_invariants(&std::fs::read_to_string(root().join("lab/flowlab/invariants.toml")).unwrap())
            .unwrap();
    let keys: BTreeSet<String> = l.alphabet.inputs.iter().map(|a| a.key()).collect();
    let mut out = BTreeMap::new();
    for inv in invariants.iter().filter(|i| keys.contains(&i.action)) {
        let Some(v) = workflow::check(&l.model, &l.alphabet, inv) else { continue };
        eprintln!("violation {}: {}", inv.id, v.render(&l.alphabet));
        let mut approver = LabAutoApprove;
        let replayed = {
            let mut sul = HttpSul {
                kernel: &mut lab.kernel,
                client: &mut lab.client,
                ledger: &mut lab.ledger,
                approver: &mut approver,
                base: lab.base.clone(),
                alphabet: l.alphabet.clone(),
                requests: 0,
                runs: 0,
            };
            workflow::replay(&mut sul, &v, 2).await.unwrap()
        };
        assert!(replayed, "{}: the live app answers the path exactly as the model says, twice", inv.id);
        let text =
            workflow::to_test(&v, &l.model, &l.alphabet, inv, &lab.scope, "flow-api").expect("a read shows the effect");
        let test = vf_brain::worker::accept_test(&text, &lab.scope).unwrap_or_else(|e| panic!("{e}\n{text}"));
        let pages = [url::Url::parse(&format!("http://127.0.0.1:{}/app", lab.port)).unwrap()];
        let ui =
            vf_intent::mine(&mut lab.kernel, &mut lab.client, &mut lab.ledger, &mut approver, &pages).await.unwrap();
        let mut exec = Executor::new(&mut lab.kernel, &mut lab.client, &mut lab.ledger);
        let mut cfg = RunConfig {
            campaign_key: [6; 32],
            run_nonce: inv.id.clone(),
            approver: &mut approver,
            lab_intent: None,
            ui: Some(&ui),
        };
        let outcome = match exec.run(&test, &[], &mut cfg).await.unwrap() {
            RunReport::Gated { outcome, .. } | RunReport::Preflight { outcome } => outcome,
            RunReport::Stopped { reason } => panic!("{}: stopped: {reason}\n{text}", inv.id),
        };
        let kind = match &outcome {
            vf_verify::Outcome::Finding(_) => "finding".to_string(),
            other => format!("{other:?}"),
        };
        out.insert(inv.id.clone(), kind);
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn workflow_learning_finds_the_planted_violations_and_only_those() {
    let mut lab = start(flowlab::Variant::Vulnerable).await;
    let checkout = checkout_walks(&mut lab).await;
    let invites = invite_walks(&mut lab).await;
    let mut found = BTreeMap::new();
    for (name, walks) in [("checkout", &checkout), ("invites", &invites)] {
        let l = learn(&mut lab, walks).await;
        eprintln!(
            "{name}: {} inputs, {} states, {} queries, {} requests; dropped {:?}\n{}",
            l.alphabet.inputs.len(),
            l.model.states(),
            l.queries,
            l.requests,
            l.dropped,
            l.model.describe()
        );
        assert_eq!(
            l.dropped,
            ["GET /me as alice"].iter().filter(|_| name == "checkout").map(|s| s.to_string()).collect::<Vec<_>>()
        );
        found.extend(violations(&mut lab, &l).await);
    }
    let planted =
        ["confirm-requires-payment", "no-items-after-payment", "no-accept-after-revoke", "only-the-invitee-accepts"];
    assert_eq!(found.keys().map(String::as_str).collect::<Vec<_>>(), {
        let mut p = planted.to_vec();
        p.sort();
        p
    });
    for (id, o) in &found {
        assert_eq!(o, "finding", "{id} goes through the gates as a finding");
    }
    eprintln!("vulnerable twin: {found:?}");
    let v = vf_ledger::verify_file(&lab.ledger_path).unwrap();
    assert!(v.entries > 1000, "every learning request is in one verified ledger ({} entries)", v.entries);
    std::fs::remove_file(&lab.ledger_path).unwrap();

    // The fixed twin: the same flows learned, nothing flagged, and the by-design refund path still open.
    let mut fixed = start(flowlab::Variant::Fixed).await;
    let checkout = checkout_walks(&mut fixed).await;
    let invites = invite_walks(&mut fixed).await;
    let c = learn(&mut fixed, &checkout).await;
    assert!(violations(&mut fixed, &c).await.is_empty());
    // By design, a confirmed order can still be cancelled (refunded): learned, and not flagged.
    let confirmed = c
        .model
        .access
        .iter()
        .position(|w| c.model.run(0, w).1.last().is_some_and(|o| o.contains("status=confirmed")))
        .unwrap();
    let cancel = c
        .alphabet
        .inputs
        .iter()
        .position(|a| a.key() == "POST /orders/{order}/cancel" && a.principal == "alice")
        .unwrap();
    assert!(c.model.out[confirmed][cancel].contains("200"), "{}", c.model.describe());
    eprintln!("fixed twin: checkout {} states, invites learned next", c.model.states());
    let i = learn(&mut fixed, &invites).await;
    assert!(violations(&mut fixed, &i).await.is_empty());
    eprintln!("fixed twin: invites {} states; 0 violations", i.model.states());
    std::fs::remove_file(&fixed.ledger_path).unwrap();
}
