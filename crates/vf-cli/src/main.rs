//! `vf`: validate spec files, run the gates on an EvidenceSet, sign and verify scopes, verify ledgers.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use vf_core::dsl::TestFile;
use vf_core::evidence::EvidenceSet;
use vf_core::pcf::Manifest;
use vf_core::scope::ScopeFile;
use vf_core::validate::LoadError;
use vf_policy::signing;

#[derive(Parser)]
#[command(name = "vf", version, about = "vf: a model-building verifier for authorized testing")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate a spec file. Reports every problem with its field path.
    #[command(subcommand)]
    Validate(Validate),
    /// Run gates G1–G11 on an EvidenceSet and print the outcome as JSON.
    Gates {
        evidence: PathBuf,
        #[arg(long)]
        scope: PathBuf,
    },
    /// Scope signing.
    #[command(subcommand)]
    Scope(ScopeCmd),
    /// Ledger tools.
    #[command(subcommand)]
    Ledger(LedgerCmd),
    /// Proof-Carrying Findings: verify or inspect a bundle.
    #[command(subcommand)]
    Pcf(PcfCmd),
    /// Re-run a PCF with your own accounts (from your own signed scope) and say whether it reproduces.
    Replay {
        pcf: PathBuf,
        #[command(flatten)]
        target: Target,
        /// Choose the principal for a test parameter yourself: param=principal (repeatable).
        #[arg(long = "bind")]
        binds: Vec<String>,
        /// Run a bundle whose signer isn't in your trust file (it's still checked for integrity).
        #[arg(long)]
        allow_untrusted_signer: bool,
    },
    /// A caveat-first Markdown report from PCF bundles (files, or directories of `.pcf` files).
    Report {
        #[arg(required = true)]
        pcfs: Vec<PathBuf>,
        /// Signers you trust; bundles from anyone else are still reported, flagged as unverified.
        #[arg(long)]
        trusted: Option<PathBuf>,
        #[arg(long, default_value = "vf findings")]
        title: String,
        /// Write the report here instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Markdown sections to append (e.g. a WSTG coverage or exposure section).
        #[arg(long)]
        include: Vec<PathBuf>,
    },
    /// Credentials in the OS keychain (`--vault keychain` elsewhere).
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Durable campaigns: a job queue that survives restarts.
    #[command(subcommand)]
    Campaign(CampaignCmd),
    /// The Traffic Bus: HTTP history, HAR import, replay through the kernel.
    #[command(subcommand)]
    Bus(BusCmd),
    /// Validate an episode log and summarize it.
    Episodes { file: PathBuf },
    /// Run one vf test against a live target under a signed scope, and print what the gates decided.
    Run {
        test: PathBuf,
        #[command(flatten)]
        target: Target,
        /// A library sub-test to run with it (repeatable).
        #[arg(long = "subtest")]
        subtests: Vec<PathBuf>,
        /// Lab ground truth, for the lab_ground_truth intent signal (lab scopes only).
        #[arg(long, requires = "scenario")]
        ground_truth: Option<PathBuf>,
        #[arg(long)]
        scenario: Option<String>,
    },
    /// Run a lab suite (vf.lab-suite/1) and compare every case with lab ground truth.
    Suite {
        /// Directory holding suite.toml and the tests.
        dir: PathBuf,
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        ground_truth: PathBuf,
        /// Which twin the scope points at: compares with that twin's expectations.
        #[arg(long, value_parser = ["vulnerable", "fixed"])]
        twin: String,
        /// Write a WSTG coverage report for the suite here (needs --kb).
        #[arg(long)]
        coverage: Option<PathBuf>,
    },
    /// Access Lattice + Flow Graph: replay benign usage with canaries, test every principal against every door
    /// to every object, and write (and run) a test for every place the app contradicts itself.
    Discover {
        /// A `vf.usage/1` file.
        usage: PathBuf,
        #[command(flatten)]
        target: Target,
        /// Where the lattice, the generated tests and the summary go.
        #[arg(long)]
        out: PathBuf,
        /// Write the tests without running them.
        #[arg(long)]
        no_run: bool,
        /// Also render the usage's pages in headless Chromium (VF_CHROME, or Playwright's), through vf's
        /// own proxy, as every principal: the browser channel.
        #[arg(long)]
        browser: bool,
    },
    /// Recon: map everything in scope into the Asset Graph (crawl, JS bundles, robots, sitemaps, OpenAPI,
    /// CSP, subdomains under wildcards, a read-only pass per principal), resumable, through the kernel.
    Recon {
        #[command(flatten)]
        target: Target,
        /// The recon checkpoint and snapshots.
        #[arg(long, default_value = ".vf/recon.sqlite")]
        db: PathBuf,
        #[arg(long, default_value_t = 2000)]
        max_requests: u32,
        /// Run the whole frontier again (change watch); prints what changed since the last snapshot.
        #[arg(long)]
        rearm: bool,
        /// Also merge a Traffic Bus history.
        #[arg(long)]
        bus: Option<PathBuf>,
        /// Also merge Tool Fabric leads (`vf fabric run --json` output files).
        #[arg(long = "leads")]
        leads: Vec<PathBuf>,
        /// Write the Asset Graph as JSON here.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Intent Mining: what the app's UI offers each principal, or what its docs declare.
    Intent {
        /// `ui` (read UI pages as each principal) or `docs` (mine statements from documentation pages).
        #[arg(value_parser = ["ui", "docs"])]
        what: String,
        /// Paths (on the scope's first url rule) or full URLs to read.
        #[arg(required = true)]
        pages: Vec<String>,
        #[command(flatten)]
        target: Target,
    },
    /// Ranking: every asset in the recon graph by expected value (P(verified) × impact ÷ cost).
    Rank {
        #[arg(long, default_value = ".vf/recon.sqlite")]
        db: PathBuf,
        #[arg(long, default_value_t = 25)]
        top: usize,
        /// Thompson-sampling draw with this seed instead of the expected-value order.
        #[arg(long)]
        explore: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Knowledge base: sync sources, build a snapshot, look things up.
    #[command(subcommand)]
    Kb(KbCmd),
    /// Tool Fabric: run a reviewed tool in a sandbox with no network but vf's scoped egress proxy. Its output
    /// becomes leads, never findings.
    #[command(subcommand)]
    Fabric(FabricCmd),
    /// Version-based exposure: fetch pages through the kernel, fingerprint components, list advisories.
    /// Never findings: they're reported in their own section, labeled unverified.
    Exposure {
        /// `door:path` to fetch, e.g. `static:/app.js` (repeatable).
        #[arg(required = true)]
        targets: Vec<String>,
        #[command(flatten)]
        target: Target,
        /// The principal to fetch as.
        #[arg(long = "as", default_value = "anonymous")]
        as_principal: String,
        /// Write the section here instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum FabricCmd {
    /// Check a tool manifest (vf.tool/1).
    Validate { manifest: PathBuf },
    /// Run a tool under a signed scope and print its leads.
    Run {
        manifest: PathBuf,
        #[arg(long)]
        scope: PathBuf,
        #[arg(long)]
        trusted: PathBuf,
        /// A typed argument, `name=value` (repeatable; give a repeatable argument more than once).
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Ledger file to create (default: .vf/ledgers/fabric-<tool>-<time>.jsonl).
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Add the leads to this scorecard database.
        #[arg(long)]
        scores: Option<PathBuf>,
        #[arg(long, default_value = ".vf/fabric")]
        work: PathBuf,
        #[arg(long, default_value = vf_fabric::sandbox::RELAY_IMAGE)]
        relay_image: String,
        /// Print the run as JSON.
        #[arg(long)]
        json: bool,
        /// Who approved this run: required for C3 (intrusive) and C4 (high-risk) tools, and ledgered.
        #[arg(long)]
        approved_by: Option<String>,
    },
    /// Build a tool's image from its pinned source with the manifest's recipe. Prints the command; builds
    /// only with --yes (building third-party code is the operator's decision).
    Build {
        manifest: PathBuf,
        #[arg(long)]
        yes: bool,
        /// A CA bundle to trust while fetching sources (a TLS-inspecting proxy). Mounted as a build secret,
        /// never part of the image; verification stays on.
        #[arg(long)]
        ca_bundle: Option<PathBuf>,
        /// An HTTP(S) proxy the fetching steps use (http://host:port). A loopback proxy builds with the
        /// host's network.
        #[arg(long)]
        proxy: Option<String>,
    },
    /// The kill switch: stop a run's containers now (or every fabric container with --all).
    Kill {
        run: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Per-tool, per-template scorecards, best first.
    Scores {
        #[arg(long, default_value = ".vf/fabric/scores.sqlite")]
        db: PathBuf,
    },
    /// Record what a test with an oracle concluded about a lead.
    Verdict {
        lead: String,
        #[arg(value_parser = ["confirmed", "refuted"])]
        verdict: String,
        #[arg(long, default_value = ".vf/fabric/scores.sqlite")]
        db: PathBuf,
    },
}

fn fabric(cmd: FabricCmd) -> Result<String, Fail> {
    use vf_fabric::score::{Scorecard, Verdict};
    let open_scores = |db: &Path| {
        if let Some(dir) = db.parent().filter(|d| !d.as_os_str().is_empty()) {
            io(std::fs::create_dir_all(dir), dir)?;
        }
        Scorecard::open(db).map_err(|e| Fail(format!("{}: {e}", db.display()), 2))
    };
    match cmd {
        FabricCmd::Validate { manifest } => {
            let m = vf_fabric::Manifest::load(&read(&manifest)?)
                .map_err(|e| Fail(format!("{}: {e}", manifest.display()), 1))?;
            let t = &m.tool;
            let args: Vec<String> =
                m.arg.iter().map(|a| format!("{}:{:?}{}", a.name, a.ty, if a.required { "!" } else { "" })).collect();
            Ok(format!(
                "ok: {} {} ({:?}) from {}{}\n  image {}, parser {}, args [{}]\n  limits: {} req/s, {} requests, {}s, {} memory, {} cpus",
                t.name,
                t.version,
                t.class,
                t.repo,
                t.commit.as_deref().map(|c| format!(" @ {c}")).unwrap_or_default(),
                t.image,
                m.parser.format,
                args.join(", "),
                m.limits.rate,
                m.limits.max_requests,
                m.limits.timeout_s,
                m.limits.memory,
                m.limits.cpus
            ))
        }
        FabricCmd::Run { manifest, scope, trusted, args, ledger, scores, work, relay_image, json, approved_by } => {
            let m = vf_fabric::Manifest::load(&read(&manifest)?)
                .map_err(|e| Fail(format!("{}: {e}", manifest.display()), 1))?;
            let scope = signed_scope(&scope, &trusted)?;
            let mut typed: std::collections::BTreeMap<String, Vec<serde_json::Value>> = Default::default();
            for a in &args {
                let (k, v) = a.split_once('=').ok_or_else(|| Fail(format!("--arg {a}: expected name=value"), 2))?;
                let v = match v {
                    "true" => serde_json::Value::Bool(true),
                    "false" => serde_json::Value::Bool(false),
                    _ => v.parse::<i64>().map(serde_json::Value::from).unwrap_or_else(|_| serde_json::Value::from(v)),
                };
                typed.entry(k.to_string()).or_default().push(v);
            }
            let argv = m.argv(&typed, &scope).map_err(|e| Fail(e, 1))?;
            let now = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
            let lp = ledger.unwrap_or_else(|| PathBuf::from(format!(".vf/ledgers/fabric-{}-{now}.jsonl", m.tool.name)));
            if let Some(dir) = lp.parent().filter(|d| !d.as_os_str().is_empty()) {
                io(std::fs::create_dir_all(dir), dir)?;
            }
            io(std::fs::create_dir_all(&work), &work)?;
            let work = io(std::fs::canonicalize(&work), &work)?;
            let l = vf_ledger::Ledger::create(&lp).map_err(|e| Fail(format!("{}: {e}", lp.display()), 2))?;
            let mut opts = vf_fabric::Options::new(work, relay_image);
            opts.input = m.input(&typed).map_err(|e| Fail(e, 1))?;
            opts.approved_by = approved_by;
            let r =
                runtime()?.block_on(vf_fabric::run(&m, argv, scope, l, &opts)).map_err(|e| Fail(e.to_string(), 1))?;
            let added = match &scores {
                Some(db) => open_scores(db)?.add(&r.leads).map_err(|e| Fail(e.to_string(), 2))?,
                None => 0,
            };
            if json {
                return Ok(serde_json::to_string_pretty(&r).unwrap_or_default());
            }
            let mut out = format!(
                "{} run {}: exit {:?}, {} requests through the kernel, {} refused; {} leads ({} dropped, {} unparsed)\n",
                r.tool,
                r.run,
                r.exit,
                r.allowed,
                r.blocked,
                r.leads.len(),
                r.dropped,
                r.skipped
            );
            for l in &r.leads {
                out.push_str(&format!("  lead {}  {:?}  {}  {}\n", l.id, l.kind, l.target, l.summary));
            }
            for x in &r.refused {
                out.push_str(&format!("  refused  {x}\n"));
            }
            if scores.is_some() {
                out.push_str(&format!("  {added} new leads in the scorecard\n"));
            }
            out.push_str(&format!(
                "  ledger: {}\n  leads are not findings: each needs a test with an oracle",
                lp.display()
            ));
            Ok(out)
        }
        FabricCmd::Build { manifest, yes, ca_bundle, proxy } => {
            let m = vf_fabric::Manifest::load(&read(&manifest)?)
                .map_err(|e| Fail(format!("{}: {e}", manifest.display()), 1))?;
            let net = vf_fabric::BuildNetwork { ca: ca_bundle.as_deref(), proxy: proxy.as_deref() };
            let argv = vf_fabric::build_command_with(&m, &net).map_err(|e| Fail(e, 1))?;
            let shown = argv
                .iter()
                .map(|a| if a.contains(' ') { format!("'{a}'") } else { a.clone() })
                .collect::<Vec<_>>()
                .join(" ");
            if !yes {
                return Ok(format!("{shown}\n(not run: pass --yes to build {} from {})", m.tool.image, m.tool.repo));
            }
            let st =
                std::process::Command::new(&argv[0]).args(&argv[1..]).status().map_err(|e| Fail(e.to_string(), 2))?;
            if !st.success() {
                return Err(Fail(format!("docker build failed ({st})"), 1));
            }
            let id =
                runtime()?.block_on(vf_fabric::sandbox::image_id(&m.tool.image)).map_err(|e| Fail(e.to_string(), 1))?;
            Ok(format!("built {} = {id}", m.tool.image))
        }
        FabricCmd::Kill { run, all } => {
            let target = match (run, all) {
                (_, true) => "*".to_string(),
                (Some(r), false) => r,
                (None, false) => return Err(Fail("give a run id, or --all".into(), 2)),
            };
            let n = runtime()?.block_on(vf_fabric::sandbox::kill(&target));
            Ok(format!("killed {n} container(s)"))
        }
        FabricCmd::Scores { db } => {
            let rows = open_scores(&db)?.ranked().map_err(|e| Fail(e.to_string(), 2))?;
            let mut out = format!(
                "{:<16} {:<32} {:>6} {:>9} {:>7} {:>9}\n",
                "tool", "template", "leads", "confirmed", "refuted", "precision"
            );
            for s in rows {
                out.push_str(&format!(
                    "{:<16} {:<32} {:>6} {:>9} {:>7} {:>9.2}\n",
                    s.tool,
                    s.template,
                    s.leads,
                    s.confirmed,
                    s.refuted,
                    s.precision()
                ));
            }
            Ok(out.trim_end().to_string())
        }
        FabricCmd::Verdict { lead, verdict, db } => {
            let v = if verdict == "confirmed" { Verdict::Confirmed } else { Verdict::Refuted };
            if open_scores(&db)?.verdict(&lead, v).map_err(|e| Fail(e.to_string(), 2))? {
                Ok(format!("lead {lead}: {verdict}"))
            } else {
                Err(Fail(format!("no lead {lead} in {}", db.display()), 1))
            }
        }
    }
}

#[derive(Subcommand)]
enum KbCmd {
    /// Fetch every source from its publisher into a directory (plus the given advisories and CVE records).
    Sync {
        #[arg(long)]
        to: PathBuf,
        /// A GitHub advisory, as its path under advisories/github-reviewed/ (e.g. 2020/07/GHSA-p6mc-m468-83gw).
        #[arg(long)]
        ghsa: Vec<String>,
        /// A CVE record from the CVE List (e.g. CVE-2021-41773), with its NVD record and EPSS score.
        #[arg(long)]
        cve: Vec<String>,
        /// An OSV.dev record by id (e.g. GHSA-gxr4-xjj5-5px2, PYSEC-2021-19, GO-2022-0969).
        #[arg(long)]
        osv: Vec<String>,
    },
    /// Build a snapshot from a source directory.
    Build {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// The snapshot's hash and sources.
    Info { kb: PathBuf },
    /// One record: CWE-639, A01:2021, API1:2023, V4.2.1, WSTG-ATHZ-04, AC-3, a GHSA or CVE id.
    Show {
        id: String,
        #[arg(long)]
        kb: PathBuf,
    },
    /// Full-text search (SQLite FTS5 syntax).
    Search {
        query: String,
        #[arg(long)]
        kb: PathBuf,
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// How vf would classify a finding of this vulnerability type.
    Classify {
        vuln_type: String,
        #[arg(long)]
        kb: PathBuf,
        /// The evidence shows a credential was obtained.
        #[arg(long)]
        credential: bool,
    },
}

/// What every live run needs: a signed scope, its trust file, a vault, and where to write the ledger.
#[derive(clap::Args)]
struct Target {
    #[arg(long)]
    scope: PathBuf,
    /// Trust file with the public keys allowed to sign scopes.
    #[arg(long)]
    trusted: PathBuf,
    /// A vault file, or `keychain` for the OS keychain.
    #[arg(long)]
    vault: PathBuf,
    /// Ledger file to create (default: .vf/ledgers/<scope>-<time>.jsonl).
    #[arg(long)]
    ledger: Option<PathBuf>,
    /// Episode log to append to (one record per test run; what the Brain learns from later).
    #[arg(long, default_value = ".vf/episodes.jsonl")]
    episodes: PathBuf,
    #[arg(long, default_value_t = 1)]
    arm_hours: u32,
    /// Write a signed Proof-Carrying Finding for every finding into this directory.
    #[arg(long, requires = "sign_key")]
    pcf_dir: Option<PathBuf>,
    /// Signing key for PCFs (a `vf scope keygen` key).
    #[arg(long)]
    sign_key: Option<PathBuf>,
    /// How writes are approved: ask for each one, auto-approve (lab scopes only), or refuse all.
    #[arg(long, value_parser = ["prompt", "lab", "deny"], default_value = "prompt")]
    approve: String,
    /// A knowledge-base snapshot (`vf kb build`): findings are classified with it, and PCFs record it.
    #[arg(long)]
    kb: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Validate {
    Scope {
        file: PathBuf,
    },
    /// A `.vft.toml` or `.json` test; with --scope, also checks principals and doors exist there.
    Test {
        file: PathBuf,
        #[arg(long)]
        scope: Option<PathBuf>,
    },
    Evidence {
        file: PathBuf,
    },
    PcfManifest {
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum ScopeCmd {
    /// Create a signing key file (0600) and print its public key. Phase 1 moves keys into the OS keychain.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Write `<file>.sig`: an Ed25519 signature over the file's exact bytes.
    Sign {
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
    /// Check `<file>.sig` against a trust file, then validate the scope.
    Verify {
        file: PathBuf,
        #[arg(long)]
        trusted: PathBuf,
        /// Also check authorization.sha256 against the local authorization document.
        #[arg(long)]
        check_authorization: bool,
    },
}

#[derive(Subcommand)]
enum LedgerCmd {
    Verify { file: PathBuf },
}

/// A failure: message plus exit code (1 = invalid input, 2 = usage or I/O).
struct Fail(String, u8);

fn io<T>(r: std::io::Result<T>, path: &Path) -> Result<T, Fail> {
    r.map_err(|e| Fail(format!("{}: {e}", path.display()), 2))
}

fn read(path: &Path) -> Result<String, Fail> {
    io(std::fs::read_to_string(path), path)
}

fn invalid(path: &Path, e: LoadError) -> Fail {
    Fail(format!("{} is invalid:\n{e}", path.display()), 1)
}

fn load_scope(path: &Path) -> Result<ScopeFile, Fail> {
    ScopeFile::load(&read(path)?).map_err(|e| invalid(path, e))
}

fn sig_path(file: &Path) -> PathBuf {
    let mut p = file.as_os_str().to_owned();
    p.push(".sig");
    PathBuf::from(p)
}

/// Asks the operator on the terminal for each write.
struct PromptApprove;

impl vf_exec::Approver for PromptApprove {
    fn approve(&mut self, intent: &vf_policy::RequestIntent, digest: &str) -> Option<String> {
        use std::io::{BufRead, Write};
        let body = intent.body.as_deref().unwrap_or_default();
        eprint!(
            "\nvf wants to send a write:\n  {:?} {}\n  as {}\n  body: {} bytes, sha256 {}\n  approval digest {digest}\nApprove? [y/N] ",
            intent.method,
            intent.url,
            intent.principal,
            body.len(),
            hex::encode(Sha256::digest(body)),
        );
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).ok()?;
        matches!(line.trim(), "y" | "Y" | "yes").then(|| "operator (terminal)".to_string())
    }

    /// A second factor for a Session Keeper login: the operator types it; vf never answers one itself.
    fn ask_human(&mut self, principal: &str, question: &str) -> Option<String> {
        use std::io::{BufRead, Write};
        eprint!("\nvf needs a person for {principal}: {question} ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).ok()?;
        let answer = line.trim().to_string();
        (!answer.is_empty()).then_some(answer)
    }
}

struct Live {
    kernel: vf_policy::Kernel,
    client: vf_http::Client,
    ledger: vf_ledger::Ledger,
    ledger_path: PathBuf,
    episodes: vf_brain::EpisodeLog,
    approver: Box<dyn vf_exec::Approver>,
    scope_sha256: String,
    pcf: Option<(PathBuf, String)>,
    key: [u8; 32],
    nonce: String,
    kb: Option<vf_kb::Kb>,
}

#[derive(Subcommand)]
enum BusCmd {
    /// Import a HAR: attribute each in-scope request to a principal via the vault, drop credentials.
    ImportHar {
        har: PathBuf,
        #[arg(long)]
        scope: PathBuf,
        #[arg(long)]
        trusted: PathBuf,
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, default_value = ".vf/history.sqlite")]
        db: PathBuf,
    },
    /// List history, optionally filtered.
    List {
        #[arg(long, default_value = ".vf/history.sqlite")]
        db: PathBuf,
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        door: Option<String>,
        #[arg(long)]
        resource: Option<String>,
        #[arg(long)]
        template: Option<String>,
        /// Only exchanges that carried this parameter.
        #[arg(long)]
        param: Option<String>,
    },
    /// Show one exchange.
    Show {
        id: i64,
        #[arg(long, default_value = ".vf/history.sqlite")]
        db: PathBuf,
    },
    /// Run the recording proxy for a browser you drive by hand (HTTP). In-scope requests from test
    /// accounts go through the kernel and into history; everything else is blocked.
    Proxy {
        #[arg(long, default_value = "127.0.0.1:8899")]
        listen: String,
        #[arg(long, default_value = ".vf/history.sqlite")]
        db: PathBuf,
        /// Where vf's local interception CA lives (created on first use). Import `ca.cert.pem` into the
        /// browser profile you use with the proxy, and nowhere else.
        #[arg(long, default_value = ".vf/ca")]
        ca_dir: PathBuf,
        /// Plain HTTP only: refuse CONNECT instead of intercepting HTTPS.
        #[arg(long)]
        no_https: bool,
        /// Extra PEM root certificate the target uses (lab scopes only), e.g. a lab app's own CA.
        #[arg(long)]
        target_root: Vec<PathBuf>,
        #[command(flatten)]
        target: Target,
    },
    /// Replay an exchange as another principal (or `anonymous`), optionally mutated. Prints a lead,
    /// never a finding.
    Replay {
        id: i64,
        #[arg(long = "as")]
        as_principal: String,
        /// Set a query parameter: name=value (repeatable).
        #[arg(long = "query")]
        queries: Vec<String>,
        /// Set a JSON body field: name=<json> (repeatable), e.g. amount=-1 or role="admin".
        #[arg(long = "body")]
        bodies: Vec<String>,
        #[arg(long, default_value = ".vf/history.sqlite")]
        db: PathBuf,
        #[command(flatten)]
        target: Target,
    },
}

#[derive(Subcommand)]
enum CampaignCmd {
    /// Queue one test (and its sub-tests).
    Add {
        test: PathBuf,
        #[arg(long = "subtest")]
        subtests: Vec<PathBuf>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long, default_value = ".vf/campaign.sqlite")]
        db: PathBuf,
        #[arg(long)]
        scope: PathBuf,
        #[arg(long)]
        trusted: PathBuf,
    },
    /// Queue every case of a lab suite (with lab ground truth intent if given).
    AddSuite {
        dir: PathBuf,
        #[arg(long)]
        ground_truth: Option<PathBuf>,
        #[arg(long, default_value = ".vf/campaign.sqlite")]
        db: PathBuf,
        #[arg(long)]
        scope: PathBuf,
        #[arg(long)]
        trusted: PathBuf,
    },
    /// Work through queued jobs. Ctrl-C stops after the job in progress (its cleanup included).
    Run {
        #[arg(long, default_value = ".vf/campaign.sqlite")]
        db: PathBuf,
        /// Stop after this many jobs.
        #[arg(long)]
        max: Option<usize>,
        /// First re-queue jobs interrupted by a crash (their cleanup wasn't verified; check the target).
        #[arg(long)]
        resume: bool,
        #[command(flatten)]
        target: Target,
    },
    /// Show every job and its outcome.
    Status {
        #[arg(long, default_value = ".vf/campaign.sqlite")]
        db: PathBuf,
    },
}

fn open_queue(db: &Path, scope_id: &str) -> Result<vf_campaign::Queue, Fail> {
    if let Some(dir) = db.parent().filter(|d| !d.as_os_str().is_empty()) {
        io(std::fs::create_dir_all(dir), dir)?;
    }
    vf_campaign::Queue::open(db, scope_id).map_err(|e| Fail(e.to_string(), 1))
}

fn campaign(cmd: CampaignCmd) -> Result<String, Fail> {
    match cmd {
        CampaignCmd::Add { test, subtests, label, db, scope, trusted } => {
            let scope = signed_scope(&scope, &trusted)?;
            load_test(&test)?;
            let mut q = open_queue(&db, &scope.scope.id)?;
            let id = q
                .enqueue(&vf_campaign::JobSpec { test, subtests, lab_intent: None, label })
                .map_err(|e| Fail(e.to_string(), 2))?;
            Ok(format!("queued job {id}"))
        }
        CampaignCmd::AddSuite { dir, ground_truth: gt, db, scope, trusted } => {
            let scope = signed_scope(&scope, &trusted)?;
            let suite: vf_exec::suite::Suite =
                toml::from_str(&read(&dir.join("suite.toml"))?).map_err(|e| Fail(e.to_string(), 1))?;
            let gt = gt.as_deref().map(ground_truth).transpose()?;
            let mut q = open_queue(&db, &scope.scope.id)?;
            for c in &suite.case {
                q.enqueue(&vf_campaign::JobSpec {
                    test: dir.join(&c.test),
                    subtests: c.subtests.iter().map(|s| dir.join(s)).collect(),
                    lab_intent: gt.as_ref().and_then(|g| g.intended(&c.scenario)),
                    label: Some(c.scenario.clone()),
                })
                .map_err(|e| Fail(e.to_string(), 2))?;
            }
            Ok(format!("queued {} jobs", suite.case.len()))
        }
        CampaignCmd::Run { db, max, resume, target } => {
            let mut l = live(&target)?;
            let mut q = open_queue(&db, &l.kernel.scope().scope.id.clone())?;
            let mut out = String::new();
            if !q.recovered.is_empty() {
                out.push_str(&format!(
                    "jobs {:?} were interrupted by a crash: their cleanup wasn't verified. Check the target, then use --resume.\n",
                    q.recovered
                ));
            }
            if resume {
                let ids = q.resume(&mut l.ledger).map_err(|e| Fail(e.to_string(), 2))?;
                out.push_str(&format!("re-queued {ids:?}\n"));
            }
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let rt = runtime()?;
            let infra = rt.block_on(start_infra(l.kernel.scope()))?;
            let ran = rt
                .block_on(async {
                    let flag = stop.clone();
                    tokio::spawn(async move {
                        if tokio::signal::ctrl_c().await.is_ok() {
                            eprintln!("stopping after the job in progress…");
                            flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    });
                    let mut exec = vf_exec::Executor::new(&mut l.kernel, &mut l.client, &mut l.ledger)
                        .with_episodes(&mut l.episodes);
                    if let Some(i) = &infra {
                        exec = exec.with_infra(i);
                    }
                    vf_campaign::work(&mut q, &mut exec, l.approver.as_mut(), l.key, &l.nonce, max, &stop).await
                })
                .map_err(|e| Fail(e.to_string(), 1))?;
            out.push_str(&format!(
                "ran {ran} jobs; {:?}\nledger: {}",
                q.counts().unwrap_or_default(),
                l.ledger_path.display()
            ));
            Ok(out)
        }
        CampaignCmd::Status { db } => {
            let q = vf_campaign::Queue::open_existing(&db).map_err(|e| Fail(e.to_string(), 1))?;
            let mut out = format!("{:>4}  {:<12} {:<6} {:<3} {:<16} detail", "job", "state", "label", "try", "outcome");
            for j in q.jobs().map_err(|e| Fail(e.to_string(), 2))? {
                let (o, d) = match &j.outcome {
                    Some(v) => (
                        v["outcome"].as_str().unwrap_or("").to_string(),
                        v["detail"].as_str().unwrap_or("").to_string(),
                    ),
                    None => (String::new(), j.error.clone().unwrap_or_default()),
                };
                out.push_str(&format!(
                    "\n{:>4}  {:<12} {:<6} {:<3} {:<16} {}",
                    j.id,
                    format!("{:?}", j.state).to_lowercase(),
                    j.spec.label.as_deref().unwrap_or("-"),
                    j.attempts,
                    o,
                    d
                ));
            }
            Ok(out)
        }
    }
}

#[derive(Subcommand)]
enum PcfCmd {
    /// Check a bundle: signature, every file hash, the ledger segment's chain, and that you trust the signer.
    Verify {
        pcf: PathBuf,
        #[arg(long)]
        trusted: PathBuf,
    },
    /// Show what a bundle claims (integrity checked; trust reported, not required).
    Show { pcf: PathBuf },
}

fn pcf_summary(b: &vf_pcf::Bundle) -> String {
    let m = &b.manifest;
    let mut out = format!(
        "{}\n  claim: {}\n  claim type: {:?}\n  {}\n  attacker: {:?} ({}, lineage {})\n",
        m.finding_id,
        m.claim,
        m.claim_type,
        m.cvss4_vector,
        m.exact_principal.attacker_kind,
        m.exact_principal.role,
        m.exact_principal.lineage
    );
    for c in &m.caveats {
        out.push_str(&format!("  caveat: {c}\n"));
    }
    for p in &m.principals_required {
        out.push_str(&format!(
            "  needs {}: role {}, tenant {}, attacker role {}, lineage {}{}\n",
            p.param,
            p.role,
            p.tenant,
            p.attacker_role,
            p.lineage,
            if p.features.is_empty() { String::new() } else { format!(", account features {:?}", p.features) }
        ));
    }
    for d in &m.doors_required {
        out.push_str(&format!("  needs door {} ({:?} {})\n", d.id, d.kind, d.resource));
    }
    out.push_str(&format!(
        "  ledger {}..={} root {}\n  environment {:?}, signer {}{}",
        m.ledger.first_seq,
        m.ledger.last_seq,
        m.ledger.root,
        m.environment,
        m.signer,
        if b.signer_trusted { " (trusted)" } else { " (NOT in your trust file)" }
    ));
    out
}

fn pcf(cmd: PcfCmd) -> Result<String, Fail> {
    match cmd {
        PcfCmd::Verify { pcf, trusted } => {
            let keys = signing::parse_trusted(&read(&trusted)?);
            let b = vf_pcf::open_file(&pcf, &keys, false).map_err(|e| Fail(format!("{}: {e}", pcf.display()), 1))?;
            Ok(format!("ok: {} is intact and signed by a trusted key\n{}", pcf.display(), pcf_summary(&b)))
        }
        PcfCmd::Show { pcf } => {
            let b = vf_pcf::open_file(&pcf, &[], true).map_err(|e| Fail(format!("{}: {e}", pcf.display()), 1))?;
            Ok(pcf_summary(&b))
        }
    }
}

/// Bundle a finding, if this report is one and PCF output is on. Returns the file written.
fn write_pcf(
    l: &Live,
    test: &TestFile,
    subs: &[TestFile],
    report: &vf_exec::RunReport,
    range: Option<(u64, u64)>,
) -> Result<Option<PathBuf>, Fail> {
    let (
        Some((dir, key)),
        vf_exec::RunReport::Gated { outcome: vf_verify::Outcome::Finding(f), evidence },
        Some((a, b)),
    ) = (&l.pcf, report, range)
    else {
        return Ok(None);
    };
    let ledger = vf_ledger::read_range(&l.ledger_path, a, b).map_err(|e| Fail(e.to_string(), 2))?;
    let bytes = vf_pcf::build(&vf_pcf::BundleInput {
        test,
        subtests: subs,
        evidence,
        finding: f,
        scope: l.kernel.scope(),
        scope_sha256: l.scope_sha256.clone(),
        ledger,
        signing_key: key,
        kb: match &l.kb {
            Some(kb) => {
                let c = vf_kb::classify(kb, &test.test.vuln_type, evidence.cleanup.credentials_obtained)
                    .map_err(|e| Fail(format!("classification: {e}"), 2))?;
                Some((c.snapshot.clone(), serde_json::to_value(&c).map_err(|e| Fail(e.to_string(), 2))?))
            }
            None => None,
        },
    })
    .map_err(|e| Fail(e.to_string(), 1))?;
    let name: String = f
        .candidate_id()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect();
    let path = dir.join(format!("{name}.pcf"));
    io(std::fs::write(&path, bytes), &path)?;
    Ok(Some(path))
}

fn kb(cmd: KbCmd) -> Result<String, Fail> {
    let open = |p: &PathBuf| vf_kb::Kb::open(p).map_err(|e| Fail(format!("{}: {e}", p.display()), 2));
    let kerr = |e: vf_kb::KbError| Fail(e.to_string(), 1);
    match cmd {
        KbCmd::Sync { to, ghsa, cve, osv } => {
            io(std::fs::create_dir_all(&to), &to)?;
            let files = runtime()?.block_on(vf_kb::sources::sync(&to, &ghsa, &cve, &osv)).map_err(kerr)?;
            Ok(format!("fetched {} files into {} (hashes in SOURCES.sha256)", files.len(), to.display()))
        }
        KbCmd::Build { from, out } => {
            let k = vf_kb::build(&from, &out).map_err(kerr)?;
            let mut s = format!("snapshot {}\n", k.snapshot().map_err(kerr)?);
            for i in k.sources().map_err(kerr)? {
                s.push_str(&format!("  {:<22} {:>6} records  {}\n", i.name, i.records, i.license));
            }
            s.push_str(&format!("wrote {}", out.display()));
            Ok(s)
        }
        KbCmd::Info { kb } => {
            let k = open(&kb)?;
            let mut s = format!("snapshot {}\n", k.snapshot().map_err(kerr)?);
            for i in k.sources().map_err(kerr)? {
                s.push_str(&format!(
                    "  {:<22} {:>6} records  {} files  {}  {}\n",
                    i.name,
                    i.records,
                    i.files,
                    i.version.as_deref().unwrap_or("-"),
                    i.url
                ));
            }
            Ok(s)
        }
        KbCmd::Show { id, kb } => match open(&kb)?.show(&id).map_err(kerr)? {
            Some((kind, title, body)) => Ok(format!("[{kind}] {title}\n{body}")),
            None => Err(Fail(format!("{id}: not in this snapshot"), 1)),
        },
        KbCmd::Search { query, kb, limit } => {
            let hits = open(&kb)?.search(&query, limit).map_err(kerr)?;
            Ok(hits.iter().map(|(k, id, t)| format!("{k:<16} {id:<22} {t}")).collect::<Vec<_>>().join("\n"))
        }
        KbCmd::Classify { vuln_type, kb, credential } => {
            let c = vf_kb::classify(&open(&kb)?, &vuln_type, credential).map_err(kerr)?;
            Ok(format!("| | |\n|---|---|\n{}", c.markdown()))
        }
    }
}

/// The browser's own path to the target for `vf discover --browser`: vf's proxy, with its own kernel, client
/// and ledger (`<out>/browser-ledger.jsonl`), on a loopback port.
fn browser_ctx(
    rt: &tokio::runtime::Runtime,
    target: &Target,
    scope: &vf_core::scope::ScopeFile,
    out: &std::path::Path,
) -> Result<vf_model::BrowserCtx, Fail> {
    let b = vf_browser::Browser::find().map_err(|e| Fail(e.to_string(), 2))?;
    let vault = load_vault(&target.vault, scope.scope.environment)?;
    let mut kernel = vf_policy::Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), target.arm_hours).map_err(|e| Fail(format!("arming: {e}"), 1))?;
    let lp = out.join("browser-ledger.jsonl");
    let ledger = vf_ledger::Ledger::create(&lp).map_err(|e| Fail(format!("{}: {e}", lp.display()), 2))?;
    let state = std::sync::Arc::new(tokio::sync::Mutex::new(vf_bus::proxy::ProxyState {
        kernel,
        client: vf_http::Client::new(scope.clone(), vault.clone()).map_err(|e| Fail(e.to_string(), 2))?,
        ledger,
        history: vf_bus::history::History::in_memory().map_err(|e| Fail(e.to_string(), 2))?,
        scope: scope.clone(),
        vault,
        as_principal: None,
        tap: Vec::new(),
    }));
    let addr = rt
        .block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let st = state.clone();
            tokio::spawn(async move { vf_bus::proxy::serve(listener, st, None, std::future::pending()).await });
            Ok::<_, std::io::Error>(addr)
        })
        .map_err(|e| Fail(format!("browser proxy: {e}"), 2))?;
    eprintln!("browser: {} through vf's proxy on {addr}", b.binary().display());
    Ok(vf_model::BrowserCtx { browser: b, proxy: state, addr, budget: std::time::Duration::from_secs(3) })
}

/// A suite's `ui_spa_pages`, rendered in vf's browser as every principal with a browser session: what each
/// one's UI offers, from the reads its pages made on their own. `None` when the suite has no such pages. The
/// browser's own ledger is `<ledger>.browser.jsonl`.
fn spa_policy(
    rt: &tokio::runtime::Runtime,
    target: &Target,
    scope: &vf_core::scope::ScopeFile,
    dir: &Path,
    ledger: &Path,
) -> Result<Option<vf_intent::UiPolicy>, Fail> {
    let pages = vf_exec::suite::spa_pages(dir).map_err(|e| Fail(e.to_string(), 2))?;
    if pages.is_empty() {
        return Ok(None);
    }
    let base = scope
        .scope
        .in_rules
        .iter()
        .find_map(|r| r.url.as_deref().and_then(|u| url::Url::parse(u).ok()))
        .ok_or_else(|| Fail("ui_spa_pages need a url rule in the scope".into(), 2))?;
    let out = ledger.with_extension("browser");
    std::fs::create_dir_all(&out).map_err(|e| Fail(format!("{}: {e}", out.display()), 2))?;
    let b = browser_ctx(rt, target, scope, &out)?;
    let mut policy = vf_intent::UiPolicy::default();
    for p in scope.principal.iter().filter(|p| p.browser_session) {
        let mut offered = vf_intent::Offered::default();
        for page in &pages {
            let url = base.join(page).map_err(|e| Fail(format!("{page}: {e}"), 2))?;
            let (_, tap) = rt
                .block_on(vf_model::render_as(&b, scope, &p.name, url.as_str()))
                .map_err(|e| Fail(format!("rendering {url} as {}: {e}", p.name), 2))?;
            offered.merge(vf_intent::offered_by_requests(tap.iter().map(|(u, _, _)| u.as_str())));
        }
        eprintln!("ui: {} offered {} reads, {} objects", p.name, offered.actions.len(), offered.objects.len());
        policy.by_principal.insert(p.name.clone(), offered);
    }
    // `pages` are server-rendered pages the executor reads again as plain HTML; rendered pages aren't.
    Ok(Some(policy))
}

/// `--vault keychain` uses the OS keychain; anything else is a vault file.
fn load_vault(p: &Path, env: vf_core::scope::Environment) -> Result<std::sync::Arc<dyn vf_http::Vault>, Fail> {
    if p.as_os_str() == "keychain" {
        return Ok(std::sync::Arc::new(vf_http::KeychainVault::new()));
    }
    Ok(std::sync::Arc::new(vf_http::FileVault::load(p, env).map_err(|e| Fail(e.to_string(), 1))?))
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Store one credential in the OS keychain. The secret is read from stdin, never from arguments.
    Put {
        /// e.g. vf://acme-prod/B_member
        vault_ref: String,
        #[arg(long, value_parser = ["bearer", "cookie", "basic", "login"])]
        kind: String,
        /// For basic auth or a Session Keeper login: the user name (the password comes from stdin).
        #[arg(long)]
        user: Option<String>,
    },
    /// Copy every credential from a vault file into the OS keychain.
    Import { file: PathBuf },
    /// Remove one credential from the OS keychain.
    Rm { vault_ref: String },
    /// Say whether the keychain has a credential for each principal in a scope (never prints secrets).
    Check {
        #[arg(long)]
        scope: PathBuf,
    },
}

fn vault(cmd: VaultCmd) -> Result<String, Fail> {
    let k = vf_http::KeychainVault::new();
    let kerr = |e: vf_http::KeychainError| Fail(e.to_string(), 1);
    match cmd {
        VaultCmd::Put { vault_ref, kind, user } => {
            let mut secret = String::new();
            std::io::stdin().read_line(&mut secret).map_err(|e| Fail(e.to_string(), 2))?;
            let secret = secret.trim_end_matches(['\n', '\r']).to_string();
            if secret.is_empty() {
                return Err(Fail("no secret on stdin".into(), 2));
            }
            let c = match (kind.as_str(), user) {
                ("bearer", _) => vf_http::Credential::Bearer(secret),
                ("cookie", _) => vf_http::Credential::Cookie(secret),
                ("basic", Some(user)) => vf_http::Credential::Basic { user, password: secret },
                ("login", Some(username)) => vf_http::Credential::Login { username, password: secret },
                _ => return Err(Fail("--kind basic and --kind login need --user".into(), 2)),
            };
            k.store(&vault_ref, &c).map_err(kerr)?;
            Ok(format!("stored {vault_ref} in the OS keychain"))
        }
        VaultCmd::Import { file } => {
            let f =
                vf_http::FileVault::parse(&read(&file)?).map_err(|e| Fail(format!("{}: {e}", file.display()), 1))?;
            let mut n = 0;
            for (r, c) in f.entries() {
                k.store(r, c).map_err(kerr)?;
                n += 1;
            }
            Ok(format!("imported {n} credentials into the OS keychain"))
        }
        VaultCmd::Rm { vault_ref } => {
            k.delete(&vault_ref).map_err(kerr)?;
            Ok(format!("removed {vault_ref}"))
        }
        VaultCmd::Check { scope } => {
            let s = load_scope(&scope)?;
            let mut out = String::new();
            for p in &s.principal {
                let Some(r) = &p.auth.vault_ref else { continue };
                let state = match k.read(r) {
                    Ok(Some(_)) => "present",
                    Ok(None) => "MISSING",
                    Err(_) => "unreadable",
                };
                out.push_str(&format!("{:<16} {r:<40} {state}\n", p.name));
            }
            Ok(out.trim_end().to_string())
        }
    }
}

/// Verify the scope's signature against the trust file, then load and validate it.
fn signed_scope(scope: &Path, trusted: &Path) -> Result<ScopeFile, Fail> {
    let bytes = io(std::fs::read(scope), scope)?;
    let sig = read(&sig_path(scope))?;
    let keys = signing::parse_trusted(&read(trusted)?);
    signing::verify(&bytes, &sig, &keys).map_err(|e| Fail(format!("{}: {e}", scope.display()), 1))?;
    load_scope(scope)
}

fn open_history(db: &Path) -> Result<vf_bus::history::History, Fail> {
    if let Some(dir) = db.parent().filter(|d| !d.as_os_str().is_empty()) {
        io(std::fs::create_dir_all(dir), dir)?;
    }
    vf_bus::history::History::open(db).map_err(|e| Fail(e.to_string(), 2))
}

fn row(x: &vf_bus::history::Exchange) -> String {
    format!(
        "{:>5}  {:<7} {:<6} {:<15} {:<8} {:<9} {:>3}  {}",
        x.id,
        x.source,
        x.method,
        x.principal.as_deref().unwrap_or("?"),
        x.door.as_deref().unwrap_or("-"),
        x.resource.as_deref().unwrap_or("-"),
        x.status,
        x.template
    )
}

fn bus(cmd: BusCmd) -> Result<String, Fail> {
    match cmd {
        BusCmd::ImportHar { har, scope, trusted, vault, db } => {
            let scope = signed_scope(&scope, &trusted)?;
            let vault = load_vault(&vault, scope.scope.environment)?;
            let mut h = open_history(&db)?;
            let r = vf_bus::har::import_har(&read(&har)?, &scope, vault.as_ref(), &mut h)
                .map_err(|e| Fail(e.to_string(), 1))?;
            Ok(format!(
                "imported {} (unattributed {}), skipped {} out of scope and {} unreadable; credentials dropped\nhistory: {}",
                r.imported,
                r.unattributed,
                r.out_of_scope,
                r.skipped,
                db.display()
            ))
        }
        BusCmd::List { db, principal, door, resource, template, param } => {
            let h = open_history(&db)?;
            let f = vf_bus::history::Filter { principal, door, resource, template, param };
            let rows = h.query(&f).map_err(|e| Fail(e.to_string(), 2))?;
            let mut out = format!(
                "{:>5}  {:<7} {:<6} {:<15} {:<8} {:<9} {:>3}  template",
                "id", "source", "method", "principal", "door", "resource", "st"
            );
            for x in &rows {
                out.push('\n');
                out.push_str(&row(x));
            }
            Ok(out)
        }
        BusCmd::Show { id, db } => {
            let h = open_history(&db)?;
            let x = h.get(id).map_err(|e| Fail(e.to_string(), 1))?;
            let params = h.params(id).map_err(|e| Fail(e.to_string(), 2))?;
            let mut out = format!("{}\n{} {}\n", row(&x), x.method, x.url);
            for (k, v) in &x.req_headers {
                out.push_str(&format!("  > {k}: {v}\n"));
            }
            for p in &params {
                out.push_str(&format!("  param {}:{} = {}\n", p.location, p.name, p.value));
            }
            out.push_str(&format!("  < {} ({} bytes, sha256 {})\n", x.status, x.resp_body.len(), x.resp_sha256));
            out.push_str(&String::from_utf8_lossy(&x.resp_body[..x.resp_body.len().min(2000)]));
            Ok(out)
        }
        BusCmd::Proxy { listen, db, ca_dir, no_https, target_root, target } => {
            let l = live(&target)?;
            let scope = l.kernel.scope().clone();
            let vault = load_vault(&target.vault, scope.scope.environment)?;
            let client = if target_root.is_empty() {
                l.client
            } else {
                let roots = target_root.iter().map(|p| io(std::fs::read(p), p)).collect::<Result<Vec<_>, _>>()?;
                vf_http::Client::with_roots(scope.clone(), vault.clone(), &roots).map_err(|e| Fail(e.to_string(), 1))?
            };
            let ca = if no_https {
                None
            } else {
                Some(std::sync::Arc::new(
                    vf_bus::tls::InterceptionCa::load_or_create(&ca_dir).map_err(|e| Fail(e.to_string(), 2))?,
                ))
            };
            let state = std::sync::Arc::new(tokio::sync::Mutex::new(vf_bus::proxy::ProxyState {
                kernel: l.kernel,
                client,
                ledger: l.ledger,
                history: open_history(&db)?,
                scope,
                vault,
                as_principal: None,
                tap: Vec::new(),
            }));
            let ledger_path = l.ledger_path.clone();
            runtime()?.block_on(async move {
                let listener =
                    tokio::net::TcpListener::bind(&listen).await.map_err(|e| Fail(format!("{listen}: {e}"), 2))?;
                let https = match &ca {
                    Some(_) => format!(
                        "HTTPS intercepted for in-scope origins; trust {} in that browser profile only",
                        ca_dir.join("ca.cert.pem").display()
                    ),
                    None => "HTTP only".into(),
                };
                eprintln!(
                    "vf proxy on http://{listen} ({https}). Recording to {} and {}. Ctrl-C to stop.",
                    db.display(),
                    ledger_path.display()
                );
                vf_bus::proxy::serve(listener, state, ca, async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .map_err(|e| Fail(e.to_string(), 2))
            })?;
            Ok("proxy stopped".into())
        }
        BusCmd::Replay { id, as_principal, queries, bodies, db, target } => {
            let mut mutations = Vec::new();
            for q in &queries {
                let (k, v) = q.split_once('=').ok_or_else(|| Fail(format!("--query {q}: expected name=value"), 2))?;
                mutations.push(vf_bus::replay::Mutation::Query { name: k.into(), value: v.into() });
            }
            for b in &bodies {
                let (k, v) = b.split_once('=').ok_or_else(|| Fail(format!("--body {b}: expected name=<json>"), 2))?;
                let value = serde_json::from_str(v).map_err(|e| Fail(format!("--body {b}: {e}"), 2))?;
                mutations.push(vf_bus::replay::Mutation::Body { name: k.into(), value });
            }
            let mut l = live(&target)?;
            let scope = l.kernel.scope().clone();
            let mut h = open_history(&db)?;
            let r = runtime()?
                .block_on(async {
                    let mut rp = vf_bus::replay::Replayer {
                        kernel: &mut l.kernel,
                        client: &mut l.client,
                        ledger: &mut l.ledger,
                        history: &mut h,
                        scope: &scope,
                    };
                    rp.replay(id, &as_principal, &mutations, l.approver.as_mut()).await
                })
                .map_err(|e| Fail(e.to_string(), 1))?;
            let c = &r.comparison;
            Ok(format!(
                "original {}\nreplay   {}\nlead: {} (status {} -> {}, {} -> {} bytes, {} shared values)\n\
                 This is a lead, not a finding: prove it with a vf test (oracles + gates).\nledger: {}",
                row(&r.original),
                row(&r.replayed),
                c.lead(),
                r.original.status,
                r.replayed.status,
                c.original_len,
                c.replay_len,
                c.shared_values.len(),
                l.ledger_path.display()
            ))
        }
    }
}

fn live(t: &Target) -> Result<Live, Fail> {
    let scope = signed_scope(&t.scope, &t.trusted)?;
    let env = scope.scope.environment;
    let vault = load_vault(&t.vault, env)?;
    let mut kernel = vf_policy::Kernel::new(scope.clone());
    kernel.arm(chrono::Utc::now(), t.arm_hours).map_err(|e| Fail(format!("arming: {e}"), 1))?;
    let client = vf_http::Client::new(scope.clone(), vault).map_err(|e| Fail(e.to_string(), 2))?;
    let now = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let ledger_path =
        t.ledger.clone().unwrap_or_else(|| PathBuf::from(format!(".vf/ledgers/{}-{now}.jsonl", scope.scope.id)));
    if let Some(dir) = ledger_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        io(std::fs::create_dir_all(dir), dir)?;
    }
    let ledger =
        vf_ledger::Ledger::create(&ledger_path).map_err(|e| Fail(format!("{}: {e}", ledger_path.display()), 2))?;
    if let Some(dir) = t.episodes.parent().filter(|d| !d.as_os_str().is_empty()) {
        io(std::fs::create_dir_all(dir), dir)?;
    }
    let episodes =
        vf_brain::EpisodeLog::open(&t.episodes).map_err(|e| Fail(format!("{}: {e}", t.episodes.display()), 1))?;
    let approver: Box<dyn vf_exec::Approver> = match t.approve.as_str() {
        "lab" if env != vf_core::scope::Environment::Lab => {
            return Err(Fail("--approve lab is only allowed with a lab scope".into(), 1));
        }
        "lab" => Box::new(vf_exec::LabAutoApprove),
        "deny" => Box::new(vf_exec::DenyWrites),
        _ => Box::new(PromptApprove),
    };
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 6];
    getrandom::fill(&mut key).and_then(|_| getrandom::fill(&mut nonce)).map_err(|e| Fail(e.to_string(), 2))?;
    let scope_sha256 = hex::encode(Sha256::digest(io(std::fs::read(&t.scope), &t.scope)?));
    let pcf = match (&t.pcf_dir, &t.sign_key) {
        (Some(dir), Some(k)) => {
            io(std::fs::create_dir_all(dir), dir)?;
            Some((dir.clone(), read(k)?.trim().to_string()))
        }
        _ => None,
    };
    let kb = match &t.kb {
        Some(p) => Some(vf_kb::Kb::open(p).map_err(|e| Fail(format!("{}: {e}", p.display()), 2))?),
        None => None,
    };
    Ok(Live {
        kb,
        kernel,
        client,
        ledger,
        ledger_path,
        episodes,
        approver,
        key,
        nonce: hex::encode(nonce),
        scope_sha256,
        pcf,
    })
}

/// Start the Infrastructure Kit if the scope declares one. Its listeners run on the runtime's workers until dropped.
async fn start_infra(scope: &vf_core::scope::ScopeFile) -> Result<Option<vf_infra::Infra>, Fail> {
    let Some(cfg) = &scope.infrastructure else { return Ok(None) };
    let infra = vf_infra::Infra::start(cfg).await.map_err(|e| Fail(format!("infrastructure: {e}"), 2))?;
    eprintln!("infrastructure: http listener on {} (public at {})", infra.http_addr(), cfg.public_base);
    if let Some(a) = infra.dns_addr() {
        eprintln!("infrastructure: dns listener on {a}");
    }
    if let Some(a) = infra.mail_addr() {
        eprintln!("infrastructure: mail sink on {a}");
    }
    Ok(Some(infra))
}

fn runtime() -> Result<tokio::runtime::Runtime, Fail> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| Fail(e.to_string(), 2))
}

fn load_test(path: &Path) -> Result<TestFile, Fail> {
    let text = read(path)?;
    let is_json = path.extension().is_some_and(|e| e == "json");
    if is_json { TestFile::load_json(&text) } else { TestFile::load_toml(&text) }.map_err(|e| invalid(path, e))
}

fn ground_truth(path: &Path) -> Result<vf_exec::suite::GroundTruth, Fail> {
    vf_exec::suite::GroundTruth::parse(&read(path)?).map_err(|e| Fail(format!("{}: {e}", path.display()), 1))
}

fn run(cli: Cli) -> Result<String, Fail> {
    match cli.cmd {
        Cmd::Run { test, target, subtests, ground_truth: gt, scenario } => {
            let test = load_test(&test)?;
            let subs = subtests.iter().map(|p| load_test(p)).collect::<Result<Vec<_>, _>>()?;
            let lab_intent = match (&gt, &scenario) {
                (Some(p), Some(s)) => Some(
                    ground_truth(p)?
                        .intended(s)
                        .ok_or_else(|| Fail(format!("scenario {s} isn't in {}", p.display()), 1))?,
                ),
                _ => None,
            };
            let mut l = live(&target)?;
            let rt = runtime()?;
            let infra = rt.block_on(start_infra(l.kernel.scope()))?;
            let (report, range) = rt
                .block_on(async {
                    let mut cfg = vf_exec::RunConfig {
                        campaign_key: l.key,
                        run_nonce: l.nonce.clone(),
                        approver: l.approver.as_mut(),
                        lab_intent,
                        ui: None,
                    };
                    let mut exec = vf_exec::Executor::new(&mut l.kernel, &mut l.client, &mut l.ledger)
                        .with_episodes(&mut l.episodes);
                    if let Some(i) = &infra {
                        exec = exec.with_infra(i);
                    }
                    let r = exec.run(&test, &subs, &mut cfg).await;
                    r.map(|r| (r, exec.last_ledger_range()))
                })
                .map_err(|e| Fail(e.to_string(), 1))?;
            let pcf_path = write_pcf(&l, &test, &subs, &report, range)?;
            let s = vf_exec::suite::summarize(&report);
            let mut out = format!("{}: {}", test.test.id, s.outcome);
            if let Some(ct) = &s.claim_type {
                out.push_str(&format!(" ({ct})"));
            }
            out.push_str(&format!("\n  {}", s.detail));
            if let vf_exec::RunReport::Gated { outcome: vf_verify::Outcome::Finding(f), .. } = &report {
                for c in &f.rating().caveats {
                    out.push_str(&format!("\n  caveat: {c}"));
                }
            }
            out.push_str(&format!("\n  ledger: {} (root {})", l.ledger_path.display(), l.ledger.root()));
            if let Some(p) = pcf_path {
                out.push_str(&format!("\n  pcf: {}", p.display()));
            }
            Ok(out)
        }
        Cmd::Suite { dir, target, ground_truth: gt, twin, coverage } => {
            let gt = ground_truth(&gt)?;
            let mut l = live(&target)?;
            let rt = runtime()?;
            let infra = rt.block_on(start_infra(l.kernel.scope()))?;
            let spa = spa_policy(&rt, &target, l.kernel.scope(), &dir, &l.ledger_path)?;
            let results = rt
                .block_on(async {
                    let mut exec = vf_exec::Executor::new(&mut l.kernel, &mut l.client, &mut l.ledger)
                        .with_episodes(&mut l.episodes);
                    if let Some(i) = &infra {
                        exec = exec.with_infra(i);
                    }
                    vf_exec::suite::run_suite_with_ui(
                        &mut exec,
                        &dir,
                        &gt,
                        &twin,
                        l.approver.as_mut(),
                        l.key,
                        &l.nonce,
                        spa,
                    )
                    .await
                })
                .map_err(|e| Fail(e.to_string(), 1))?;
            let table = vf_exec::suite::render(&results);
            let mut pcfs = 0;
            for r in &results {
                if let Some(run) = &r.run
                    && write_pcf(&l, &run.test, &run.subtests, &run.report, run.ledger_range)?.is_some()
                {
                    pcfs += 1;
                }
            }
            let findings = results.iter().filter(|r| r.summary.outcome == "finding").count();
            let bad = results.iter().filter(|r| !r.mismatches.is_empty()).count();
            if let Some(out) = &coverage {
                let kb = l.kb.as_ref().ok_or_else(|| Fail("--coverage needs --kb".into(), 2))?;
                let runs: Vec<vf_kb::coverage::Run> = results
                    .iter()
                    .filter_map(|r| r.run.as_ref().map(|run| (r, run)))
                    .map(|(r, run)| vf_kb::coverage::Run {
                        test: run.test.test.id.clone(),
                        vuln_type: run.test.test.vuln_type.clone(),
                        outcome: r.summary.outcome.clone(),
                    })
                    .collect();
                let c = vf_kb::coverage::coverage(kb, &runs).map_err(|e| Fail(e.to_string(), 2))?;
                let snap = kb.snapshot().map_err(|e| Fail(e.to_string(), 2))?;
                io(std::fs::write(out, c.markdown(&snap)), out)?;
            }
            let verdict = if bad == 0 { "PASS" } else { "FAIL" };
            let msg = format!(
                "{twin} twin: {findings} findings, {bad} mismatches with ground truth: {verdict}\n{table}ledger: {} (root {}){}",
                l.ledger_path.display(),
                l.ledger.root(),
                if l.pcf.is_some() { format!("\n{pcfs} PCFs written") } else { String::new() }
            );
            if bad == 0 { Ok(msg) } else { Err(Fail(msg, 1)) }
        }
        Cmd::Validate(v) => match v {
            Validate::Scope { file } => {
                let s = load_scope(&file)?;
                Ok(format!(
                    "ok: scope \"{}\" ({:?}), {} principals, {} doors",
                    s.scope.id,
                    s.scope.environment,
                    s.principal.len(),
                    s.door.len()
                ))
            }
            Validate::Test { file, scope } => {
                let text = read(&file)?;
                let is_json = file.extension().is_some_and(|e| e == "json");
                let t = if is_json { TestFile::load_json(&text) } else { TestFile::load_toml(&text) }
                    .map_err(|e| invalid(&file, e))?;
                if let Some(sp) = scope {
                    let s = load_scope(&sp)?;
                    t.validate_against(&s).map_err(|e| invalid(&file, LoadError::Invalid(e)))?;
                }
                Ok(format!("ok: {:?} \"{}\", {} steps", t.test.kind, t.test.id, t.step.len()))
            }
            Validate::Evidence { file } => {
                let ev = EvidenceSet::load(&read(&file)?).map_err(|e| invalid(&file, e))?;
                Ok(format!("ok: evidence for \"{}\"", ev.candidate.id))
            }
            Validate::PcfManifest { file } => {
                let m = Manifest::load(&read(&file)?).map_err(|e| invalid(&file, e))?;
                Ok(format!("ok: PCF manifest for \"{}\"", m.finding_id))
            }
        },
        Cmd::Gates { evidence, scope } => {
            let ev = EvidenceSet::load(&read(&evidence)?).map_err(|e| invalid(&evidence, e))?;
            let ctx = vf_verify::GateContext::from_scope(&load_scope(&scope)?);
            let outcome = vf_verify::run(&ev, &ctx);
            let mut json = serde_json::to_value(&outcome).expect("outcome serializes");
            if let vf_verify::Outcome::Finding(f) = &outcome {
                json["cvss4_vector"] = f.rating().vector().into();
                json["caveat_text"] = f.rating().caveats.iter().map(|c| c.to_string()).collect::<Vec<_>>().into();
            }
            Ok(serde_json::to_string_pretty(&json).expect("json"))
        }
        Cmd::Scope(s) => match s {
            ScopeCmd::Keygen { out } => {
                if out.exists() {
                    return Err(Fail(format!("{} already exists; not overwriting a key", out.display()), 2));
                }
                let (secret, public) = signing::keygen().map_err(|e| Fail(e.to_string(), 2))?;
                write_secret(&out, &secret)?;
                Ok(format!("wrote {}\npublic key (add it to your trust file): {public}", out.display()))
            }
            ScopeCmd::Sign { file, key } => {
                let bytes = io(std::fs::read(&file), &file)?;
                load_scope(&file)?;
                let sig = signing::sign(&bytes, &read(&key)?).map_err(|e| Fail(e.to_string(), 1))?;
                let sp = sig_path(&file);
                io(std::fs::write(&sp, format!("{sig}\n")), &sp)?;
                Ok(format!("wrote {}", sp.display()))
            }
            ScopeCmd::Verify { file, trusted, check_authorization } => {
                let bytes = io(std::fs::read(&file), &file)?;
                let sig = read(&sig_path(&file))?;
                let keys = signing::parse_trusted(&read(&trusted)?);
                let signer = signing::verify(&bytes, &sig, &keys).map_err(|e| Fail(e.to_string(), 1))?;
                let s = load_scope(&file)?;
                if check_authorization {
                    let doc = file.parent().unwrap_or(Path::new(".")).join(&s.scope.authorization.document);
                    let got = hex::encode(Sha256::digest(io(std::fs::read(&doc), &doc)?));
                    if got != s.scope.authorization.sha256 {
                        return Err(Fail(
                            format!("authorization document hash mismatch: {} has {got}", doc.display()),
                            1,
                        ));
                    }
                }
                Ok(format!("ok: signed by {signer}; scope \"{}\" is valid", s.scope.id))
            }
        },
        Cmd::Bus(cmd) => bus(cmd),
        Cmd::Campaign(cmd) => campaign(cmd),
        Cmd::Vault(cmd) => vault(cmd),
        Cmd::Pcf(cmd) => pcf(cmd),
        Cmd::Kb(cmd) => kb(cmd),
        Cmd::Recon { target, db, max_requests, rearm, bus, leads, out } => {
            let mut l = live(&target)?;
            if let Some(dir) = db.parent().filter(|d| !d.as_os_str().is_empty()) {
                io(std::fs::create_dir_all(dir), dir)?;
            }
            let store = vf_recon::Store::open(&db).map_err(|e| Fail(e.to_string(), 2))?;
            if rearm {
                store.rearm().map_err(|e| Fail(e.to_string(), 2))?;
            }
            let opts = vf_recon::Options { max_requests, ..Default::default() };
            let scope = l.kernel.scope().clone();
            let rt = runtime()?;
            let (summary, graph) = rt
                .block_on(async {
                    let mut r = vf_recon::Recon::new(
                        &mut l.kernel,
                        &mut l.client,
                        &mut l.ledger,
                        l.approver.as_mut(),
                        store,
                        opts,
                    )?;
                    if let Some(b) = &bus {
                        let h = vf_bus::history::History::open(b)
                            .map_err(|e| vf_recon::ReconError::Other(e.to_string()))?;
                        vf_recon::import_bus(&mut r.graph, &scope, &h)?;
                    }
                    for f in &leads {
                        let text = std::fs::read_to_string(f)
                            .map_err(|e| vf_recon::ReconError::Other(format!("{}: {e}", f.display())))?;
                        let v: serde_json::Value =
                            serde_json::from_str(&text).map_err(|e| vf_recon::ReconError::Other(e.to_string()))?;
                        let ls: Vec<vf_fabric::Lead> = serde_json::from_value(v["leads"].clone()).unwrap_or_default();
                        vf_recon::import_leads(&mut r.graph, &scope, &ls);
                    }
                    let s = r.run().await?;
                    Ok::<_, vf_recon::ReconError>((s, r.graph.clone()))
                })
                .map_err(|e| Fail(format!("recon: {e}"), 1))?;
            if let Some(o) = &out {
                io(std::fs::write(o, serde_json::to_vec_pretty(&graph).unwrap_or_default()), o)?;
            }
            let mut text = format!(
                "{} hosts, {} assets, {} requests; snapshot {}; {} out-of-scope hosts referenced\nledger: {}",
                summary.hosts,
                summary.assets,
                summary.requests,
                &summary.snapshot[..16],
                summary.out_of_scope_hosts,
                l.ledger_path.display()
            );
            for (o, h) in &graph.hosts {
                text.push_str(&format!(
                    "\n  host {o}{}{}",
                    if h.alive { "" } else { " (no answer)" },
                    h.alias_of.as_ref().map(|a| format!(" (alias of {a})")).unwrap_or_default()
                ));
            }
            if let Some(d) = summary.diff {
                text.push_str(&format!(
                    "\nsince the last snapshot: {} new hosts, {} new assets, {} gone, {} changed",
                    d.new_hosts.len(),
                    d.new_assets.len(),
                    d.gone_assets.len(),
                    d.changed.len()
                ));
                for a in d.new_assets.iter().take(20) {
                    text.push_str(&format!("\n  new {a}"));
                }
            }
            Ok(text)
        }
        Cmd::Intent { what, pages, target } => {
            let mut l = live(&target)?;
            let scope = l.kernel.scope().clone();
            let base = scope
                .scope
                .in_rules
                .iter()
                .find_map(|r| r.url.as_deref().and_then(|u| url::Url::parse(u).ok()))
                .ok_or_else(|| Fail("the scope needs a url rule to resolve paths against".into(), 2))?;
            let urls: Vec<url::Url> =
                pages.iter().filter_map(|p| url::Url::parse(p).or_else(|_| base.join(p)).ok()).collect();
            let rt = runtime()?;
            if what == "ui" {
                let policy = rt
                    .block_on(vf_intent::mine(&mut l.kernel, &mut l.client, &mut l.ledger, l.approver.as_mut(), &urls))
                    .map_err(|e| Fail(e, 1))?;
                let mut out = String::new();
                for (p, o) in &policy.by_principal {
                    out.push_str(&format!("{p}: {} actions, {} objects\n", o.actions.len(), o.objects.len()));
                    for (a, f) in &o.actions {
                        let fields = if f.is_empty() {
                            String::new()
                        } else {
                            format!(" [{}]", f.iter().cloned().collect::<Vec<_>>().join(", "))
                        };
                        out.push_str(&format!("  {a}{fields}\n"));
                    }
                }
                return Ok(out.trim_end().to_string());
            }
            // Docs: fetch each page anonymously through the kernel, mine statements, print them for review.
            let mut out = String::from(
                "# Mined from documentation: declared intent, the weakest signal. Review before adding to [documentation].\n",
            );
            for u in &urls {
                let intent = vf_policy::RequestIntent::new(
                    vf_core::dsl::Method::Get,
                    u.clone(),
                    "anonymous",
                    vf_core::scope::CapabilityClass::C2,
                );
                let armed = l
                    .kernel
                    .authorize(intent, chrono::Utc::now(), None)
                    .map_err(|e| Fail(format!("kernel: {e}"), 1))?;
                let x = rt.block_on(l.client.send(&armed)).map_err(|e| Fail(e.to_string(), 1))?;
                for st in vf_intent::statements(&x.body) {
                    out.push_str(&format!(
                        "\n[[documentation.statement]]\n# {} {} {}\nsource = \"{u}\"\nquote = {:?}\n",
                        st.role, st.verb, st.what, st.quote
                    ));
                }
            }
            Ok(out)
        }
        Cmd::Rank { db, top, explore, json } => {
            let store = vf_recon::Store::open(&db).map_err(|e| Fail(e.to_string(), 2))?;
            let graph = store.graph().map_err(|e| Fail(e.to_string(), 2))?;
            let ranker = vf_rank::Ranker::default();
            let ranked = match explore {
                Some(seed) => ranker.rank_explore(&graph, seed),
                None => ranker.rank(&graph),
            };
            if json {
                return Ok(serde_json::to_string_pretty(&ranked).unwrap_or_default());
            }
            let mut out =
                format!("{} assets ranked{}\n", ranked.len(), if explore.is_some() { " (Thompson draw)" } else { "" });
            for (i, r) in ranked.iter().take(top).enumerate() {
                let feats: Vec<String> = r.features.iter().map(|f| format!("{f:?}")).collect();
                out.push_str(&format!("{:>4}  {:.3}  {}  [{}]\n", i + 1, r.ev, r.key, feats.join(", ")));
            }
            Ok(out.trim_end().to_string())
        }
        Cmd::Fabric(cmd) => fabric(cmd),
        Cmd::Discover { usage, target, out, no_run, browser } => {
            let mut l = live(&target)?;
            let scope = l.kernel.scope().clone();
            let usage =
                vf_model::usage::UsageFile::load(&read(&usage)?, &scope).map_err(|e| Fail(format!("usage: {e}"), 2))?;
            io(std::fs::create_dir_all(out.join("tests")), &out)?;
            let rt = runtime()?;
            let infra = rt.block_on(start_infra(&scope))?;
            let browser_ctx = if browser { Some(browser_ctx(&rt, &target, &scope, &out)?) } else { None };
            let model = rt
                .block_on(async {
                    let mut d = vf_model::Discovery::new(
                        &mut l.kernel,
                        &mut l.client,
                        &mut l.ledger,
                        l.approver.as_mut(),
                        l.key,
                        &l.nonce,
                    );
                    if let Some(b) = browser_ctx {
                        d = d.with_browser(b);
                    }
                    d.run(&usage).await
                })
                .map_err(|e| Fail(format!("discovery: {e}"), 1))?;
            let analysis = vf_model::analyze::analyze(&model, &scope);
            io(std::fs::write(out.join("lattice.json"), serde_json::to_vec_pretty(&model).unwrap_or_default()), &out)?;
            let mut generated = Vec::new();
            for c in &analysis.candidates {
                let Some((test, sub)) = vf_model::generate::generate(c, &model, &usage, &scope) else { continue };
                let file = out.join("tests").join(format!("{}.vft.toml", test.test.id));
                let text = toml::to_string(&test).map_err(|e| Fail(format!("{}: {e}", test.test.id), 2))?;
                io(std::fs::write(&file, text), &file)?;
                if let Some(s) = &sub {
                    let f = out.join("tests").join(format!("{}.vft.toml", s.test.id));
                    let text = toml::to_string(s).map_err(|e| Fail(format!("{}: {e}", s.test.id), 2))?;
                    io(std::fs::write(&f, text), &f)?;
                }
                generated.push((test, sub));
            }
            let mut summary = vf_model::analyze::markdown(&model, &analysis, &scope);
            summary.push_str(&format!(
                "\n## Generated tests\n\n{} tests in `{}`.\n\n",
                generated.len(),
                out.join("tests").display()
            ));
            let mut findings = 0;
            if !no_run {
                summary.push_str("| Test | Outcome | Severity |\n|---|---|---|\n");
                let mut runs = Vec::new();
                rt.block_on(async {
                    let mut exec = vf_exec::Executor::new(&mut l.kernel, &mut l.client, &mut l.ledger)
                        .with_episodes(&mut l.episodes);
                    if let Some(i) = &infra {
                        exec = exec.with_infra(i);
                    }
                    for (n, (test, sub)) in generated.iter().enumerate() {
                        let subs: Vec<_> = sub.iter().cloned().collect();
                        let mut cfg = vf_exec::RunConfig {
                            campaign_key: l.key,
                            run_nonce: format!("{}-d{n}", l.nonce),
                            approver: l.approver.as_mut(),
                            lab_intent: None,
                            ui: None,
                        };
                        let r = exec.run(test, &subs, &mut cfg).await;
                        runs.push(r.map(|r| (r, exec.last_ledger_range())));
                    }
                });
                for ((test, sub), r) in generated.iter().zip(runs) {
                    let (report, range) = r.map_err(|e| Fail(e.to_string(), 1))?;
                    let s = vf_exec::suite::summarize(&report);
                    findings += usize::from(s.outcome == "finding");
                    summary.push_str(&format!("| `{}` | {} | {} |\n", test.test.id, s.outcome, s.detail));
                    let subs: Vec<_> = sub.iter().cloned().collect();
                    write_pcf(&l, test, &subs, &report, range)?;
                }
            }
            io(std::fs::write(out.join("summary.md"), &summary), &out)?;
            Ok(format!(
                "{} cells, {} requests, {} contradictions, {} leads, {} browser-channel sightings, {} generated tests{}\nwrote {}",
                analysis.cells,
                model.requests,
                analysis.candidates.len(),
                analysis.leads.len(),
                analysis.browser.len(),
                generated.len(),
                if no_run { String::new() } else { format!(", {findings} findings") },
                out.join("summary.md").display()
            ))
        }
        Cmd::Exposure { targets, target, as_principal, out } => {
            let mut l = live(&target)?;
            let Some(kb) = l.kb.take() else { return Err(Fail("vf exposure needs --kb".into(), 2)) };
            let rt = runtime()?;
            let mut sightings = Vec::new();
            for t in &targets {
                let (door_id, path) = t.split_once(':').ok_or_else(|| Fail(format!("{t}: expected door:path"), 2))?;
                let door = l.kernel.scope().door(door_id).ok_or_else(|| Fail(format!("no door {door_id}"), 2))?;
                let url = url::Url::parse(&format!("{}{path}", door.base.trim_end_matches('/')))
                    .map_err(|e| Fail(format!("{t}: {e}"), 2))?;
                let intent = vf_policy::RequestIntent::new(
                    vf_core::dsl::Method::Get,
                    url.clone(),
                    as_principal.as_str(),
                    vf_core::scope::CapabilityClass::C2,
                );
                let armed = l
                    .kernel
                    .authorize(intent, chrono::Utc::now(), None)
                    .map_err(|e| Fail(format!("kernel: {e}"), 1))?;
                l.ledger
                    .append(
                        vf_ledger::Kind::Request,
                        serde_json::json!({"source": "exposure", "method": "GET", "url": url.as_str(), "principal": as_principal}),
                    )
                    .map_err(|e| Fail(e.to_string(), 2))?;
                let x = rt.block_on(l.client.send(&armed)).map_err(|e| Fail(format!("{t}: {e}"), 1))?;
                l.ledger
                    .append(
                        vf_ledger::Kind::Response,
                        serde_json::json!({"source": "exposure", "status": x.status, "sha256": hex::encode(Sha256::digest(x.body.as_bytes()))}),
                    )
                    .map_err(|e| Fail(e.to_string(), 2))?;
                sightings.extend(vf_kb::exposure::fingerprint(&format!("GET {}", url.path()), &x.headers, &x.body));
            }
            let mut exposures = Vec::new();
            for s in &sightings {
                exposures.push(vf_kb::exposure::matches(&kb, s).map_err(|e| Fail(e.to_string(), 2))?);
            }
            let snap = kb.snapshot().map_err(|e| Fail(e.to_string(), 2))?;
            let md = vf_kb::exposure::markdown(&exposures, &snap);
            let n: usize = exposures.iter().map(|e| e.advisories.len()).sum();
            match out {
                Some(o) => {
                    io(std::fs::write(&o, md), &o)?;
                    Ok(format!(
                        "wrote {} ({} components, {n} advisories: version-based, not findings)\nledger: {}",
                        o.display(),
                        sightings.len(),
                        l.ledger_path.display()
                    ))
                }
                None => Ok(md),
            }
        }
        Cmd::Report { pcfs, trusted, title, out, include } => {
            let keys = match &trusted {
                Some(t) => signing::parse_trusted(&read(t)?),
                None => Vec::new(),
            };
            let mut files = Vec::new();
            for p in pcfs {
                if p.is_dir() {
                    let mut in_dir: Vec<PathBuf> = std::fs::read_dir(&p)
                        .map_err(|e| Fail(format!("{}: {e}", p.display()), 2))?
                        .filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|f| f.extension().is_some_and(|x| x == "pcf"))
                        .collect();
                    in_dir.sort();
                    files.extend(in_dir);
                } else {
                    files.push(p);
                }
            }
            let mut bundles = Vec::new();
            for f in &files {
                // Integrity is required; trust is reported in the finding, not required.
                let b = vf_pcf::open_file(f, &keys, true).map_err(|e| Fail(format!("{}: {e}", f.display()), 1))?;
                let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                bundles.push((name, b));
            }
            if bundles.is_empty() {
                return Err(Fail("no .pcf bundles found".into(), 2));
            }
            let mut md = vf_report::report_markdown(&title, &bundles);
            for p in &include {
                md.push('\n');
                md.push_str(&read(p)?);
            }
            match out {
                Some(o) => {
                    std::fs::write(&o, md).map_err(|e| Fail(format!("{}: {e}", o.display()), 2))?;
                    Ok(format!("wrote {} ({} findings)", o.display(), bundles.len()))
                }
                None => Ok(md),
            }
        }
        Cmd::Replay { pcf, target, binds, allow_untrusted_signer } => {
            let keys = signing::parse_trusted(&read(&target.trusted)?);
            let bundle = vf_pcf::open_file(&pcf, &keys, allow_untrusted_signer)
                .map_err(|e| Fail(format!("{}: {e}", pcf.display()), 1))?;
            let mut bind = std::collections::BTreeMap::new();
            for b in &binds {
                let (k, v) =
                    b.split_once('=').ok_or_else(|| Fail(format!("--bind {b}: expected param=principal"), 2))?;
                bind.insert(k.to_string(), v.to_string());
            }
            let mut l = live(&target)?;
            let rt = runtime()?;
            let infra = rt.block_on(start_infra(l.kernel.scope()))?;
            let r = rt
                .block_on(async {
                    let mut exec = vf_exec::Executor::new(&mut l.kernel, &mut l.client, &mut l.ledger)
                        .with_episodes(&mut l.episodes);
                    if let Some(i) = &infra {
                        exec = exec.with_infra(i);
                    }
                    vf_pcf::replay(&bundle, &mut exec, &bind, l.approver.as_mut(), l.key, &l.nonce).await
                })
                .map_err(|e| Fail(e.to_string(), 1))?;
            let verdict = match &r.verdict {
                vf_pcf::Verdict::Reproduced => "REPRODUCED".to_string(),
                vf_pcf::Verdict::NotReproduced => "NOT REPRODUCED".to_string(),
                vf_pcf::Verdict::Inconclusive(why) => format!("INCONCLUSIVE: {why}"),
            };
            let msg = format!(
                "{}: {verdict}\n  your principals: {:?}\n  ledger: {} (root {})",
                bundle.manifest.finding_id,
                r.bound,
                l.ledger_path.display(),
                l.ledger.root()
            );
            if r.verdict == vf_pcf::Verdict::Reproduced { Ok(msg) } else { Err(Fail(msg, 1)) }
        }
        Cmd::Episodes { file } => {
            let eps = vf_brain::read_all(&file).map_err(|e| Fail(format!("{}: {e}", file.display()), 1))?;
            let mut by_kind = std::collections::BTreeMap::<&str, usize>::new();
            for e in &eps {
                *by_kind.entry(e.outcome.kind.as_str()).or_default() += 1;
            }
            let requests: u64 = eps.iter().map(|e| u64::from(e.cost.requests)).sum();
            Ok(format!("ok: {} episodes, {requests} requests, outcomes {by_kind:?}", eps.len()))
        }
        Cmd::Ledger(LedgerCmd::Verify { file }) => {
            let v = vf_ledger::verify_file(&file).map_err(|e| Fail(format!("{}: {e}", file.display()), 1))?;
            Ok(format!("ok: {} entries, root {}", v.entries, v.root))
        }
    }
}

#[cfg(unix)]
fn write_secret(path: &Path, secret: &str) -> Result<(), Fail> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = io(std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path), path)?;
    io(f.write_all(secret.as_bytes()), path)
}

#[cfg(not(unix))]
fn write_secret(path: &Path, secret: &str) -> Result<(), Fail> {
    io(std::fs::write(path, secret), path)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(Fail(msg, code)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
