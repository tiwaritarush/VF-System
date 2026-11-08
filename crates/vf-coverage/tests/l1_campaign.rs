//! Phase 3c exit check (L1): a 48-hour lab campaign runs unattended without stalling, and every scope entry
//! reaches its minimum tier. The clock is virtual (time advances by what the work costs at the scope's
//! request rate), the target and every request are real. The process "dies" at hour 20 and resumes from its
//! checkpoint. R1 gates the start: a scope whose principal can't authenticate gets a readiness request, not
//! a campaign.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{Duration, Utc};
use vf_core::scope::ScopeFile;
use vf_coverage::campaign::{Campaign, Options, markdown};
use vf_coverage::readiness::r1;
use vf_http::{Client, FileVault};
use vf_ledger::Ledger;
use vf_policy::{Approver, Kernel, RequestIntent};

struct NoOne;
impl Approver for NoOne {
    fn approve(&mut self, _: &RequestIntent, _: &str) -> Option<String> {
        None
    }
}

fn lab() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/twinlab")
}

fn tmp(n: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vf-l1-{}-{n}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn vault(scope: &ScopeFile, skip: &str) -> String {
    let mut v = String::from("format = \"vf.vault/1\"\n");
    for p in scope.principal.iter().filter(|p| p.name != skip) {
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
}

#[tokio::test(flavor = "multi_thread")]
async fn a_48_hour_campaign_runs_unattended_and_covers_every_scope_entry() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap() });
    let text = std::fs::read_to_string(lab().join("vf-tests/scope.toml"))
        .unwrap()
        .replace("8081", &port.to_string())
        .replace("9911", &vf_infra::free_local_port().to_string());
    let scope = ScopeFile::load(&text).unwrap();
    let _infra = vf_infra::Infra::start(scope.infrastructure.as_ref().unwrap()).await.unwrap();

    // R1 refuses a launch where a principal can't authenticate.
    {
        let mut k = Kernel::new(scope.clone());
        k.arm(Utc::now(), 1).unwrap();
        let mut c =
            Client::new(scope.clone(), Arc::new(FileVault::parse(&vault(&scope, "B_member")).unwrap())).unwrap();
        let mut lg = Ledger::create(&tmp("r1.jsonl")).unwrap();
        let r = r1(&mut k, &mut c, &mut lg, &mut NoOne, true, Some(true)).await;
        assert!(!r.ok && r.requests.iter().any(|q| q.contains("B_member can't authenticate")), "{:?}", r.requests);
        let db = tmp("r1-state.sqlite");
        let mut camp = Campaign {
            kernel: &mut k,
            client: &mut c,
            ledger: &mut lg,
            approver: &mut NoOne,
            recon_db: tmp("r1-recon.sqlite"),
            state_db: db,
            opts: Options::default(),
        };
        let s = camp.run(Utc::now(), &r).await.unwrap();
        assert!(s.passes == 0 && s.requests == 0 && s.paused.is_some(), "nothing runs without R1");
        assert!(s.readiness.iter().any(|q| q.contains("B_member")), "a readiness request, not more plans");
    }

    let mut kernel = Kernel::new(scope.clone());
    kernel.arm(Utc::now(), scope.limits.max_arming_hours).unwrap();
    let mut client = Client::new(scope.clone(), Arc::new(FileVault::parse(&vault(&scope, "")).unwrap())).unwrap();
    let lp = tmp("ledger.jsonl");
    let mut ledger = Ledger::create(&lp).unwrap();
    let ready = r1(&mut kernel, &mut client, &mut ledger, &mut NoOne, true, Some(true)).await;
    assert!(ready.ok, "{:?}", ready.requests);
    let (recon_db, state_db) = (tmp("recon.sqlite"), tmp("state.sqlite"));
    let start = "2026-11-02T00:00:00Z".parse().unwrap();
    let opts = Options { lab_rearm: true, stop_after: Some(20), ..Options::default() };

    // Hours 0–20, then the process dies.
    let mut camp = Campaign {
        kernel: &mut kernel,
        client: &mut client,
        ledger: &mut ledger,
        approver: &mut NoOne,
        recon_db: recon_db.clone(),
        state_db: state_db.clone(),
        opts: opts.clone(),
    };
    let s = camp.run(start, &ready).await.unwrap();
    assert!(!s.finished && s.passes == 4, "passes at 0, 6, 12 and 18 h: {}", s.passes);
    assert!(
        s.terminal.as_deref().is_some_and(|t| t.starts_with("incomplete")),
        "a stopped run never claims completeness"
    );
    // Resumed: it picks up at hour 20 and finishes.
    let mut camp = Campaign { opts: Options { stop_after: None, ..opts }, ..camp };
    let s = camp.run(start, &ready).await.unwrap();

    assert!(s.finished && s.paused.is_none(), "{:?}", s.paused);
    assert_eq!(s.terminal.as_deref(), Some("complete"), "{:?}", s.gaps);
    assert_eq!(s.passes, 8, "recon at 0, 6, …, 42 h");
    assert_eq!(s.diffs.len(), 7);
    assert!(s.diffs.iter().all(|d| *d == (0, 0)), "an unchanged app diffs empty: {:?}", s.diffs);
    assert_eq!(s.rearms, 5, "an 8-hour arming window, renewed at 8, 16, 24, 32 and 40 h");
    // Every entry reached its minimum: the twin's own rule, its wildcard (and each host found under it).
    assert!(s.coverage.done(), "{}", s.coverage.markdown());
    let hosts: Vec<&String> = s.coverage.entries.keys().filter(|k| k.starts_with("host:")).collect();
    assert_eq!(hosts.len(), 4, "{hosts:?}");
    // The api. host mirrors the main site: deprioritized with its reason, not silently skipped.
    let api = s.coverage.entries.values().find(|e| e.label.contains("//api.")).unwrap();
    assert!(api.deprioritized.as_deref().is_some_and(|r| r.starts_with("alias of")), "{api:?}");
    // Unattended, without stalling: a status line at least every six virtual minutes from start to end,
    // no stalls, no back-off, and nothing waited on a person.
    let times: Vec<_> = s.status.iter().map(|(t, _)| *t).collect();
    assert!(
        times[0] - start <= Duration::minutes(6)
            && start + Duration::hours(48) - *times.last().unwrap() <= Duration::minutes(6)
    );
    let max_gap = times.windows(2).map(|w| w[1] - w[0]).max().unwrap();
    assert!(max_gap <= Duration::minutes(6), "{max_gap}");
    assert!(times.len() >= 48 * 12 - 12, "{} status lines", times.len());
    assert!(s.interventions.is_empty(), "no stall, loop, neglect, back-off or planning pause: {:?}", s.interventions);
    // Plays planned from the ranking, every one ready (R2 passes in the lab).
    assert!(
        s.plays.len() >= 8 && s.plays.iter().all(|p| p.state == vf_coverage::PlayState::Ready),
        "{:?}",
        s.readiness
    );
    assert!(s.plays.iter().all(|p| p.attacker.is_some() && p.victim.is_some()), "one principal pair per play");
    assert!(!s.hygiene.is_empty(), "the twin sends no X-Content-Type-Options: a hygiene note, never a finding");
    let top: Vec<(String, f64)> = vec![];
    let report = markdown(&s, &top);
    assert!(report.starts_with("## Coverage"), "the coverage table comes first");
    assert!(
        report.contains("## Funnel") && report.contains("| Verified findings | 0 |"),
        "and the funnel: at L1 nothing is verified yet"
    );
    vf_ledger::verify_file(&lp).unwrap();
    eprintln!("{report}");
    eprintln!("{} requests over {} passes; last status: {}", s.requests, s.passes, s.status.last().unwrap().1);
}
