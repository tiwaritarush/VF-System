//! The Tool Fabric (PLAN §5b): third-party tools as **sensors**, governed by the kernel.
//!
//! - A tool is a reviewed [`manifest::Manifest`]: pinned source commit, image, capability class, typed
//!   arguments. Nothing writes a command line; vf renders the argv from checked arguments.
//! - It runs in a [`sandbox`] with no network at all except a loopback relay into vf's [`egress`] proxy, which
//!   arms every request through the kernel (scope, class, budget, arming window) and refuses writes.
//! - Its output is untrusted target data. [`parse`] turns it into [`Lead`]s, and a lead is never a finding:
//!   there is no conversion from one to the other. A lead becomes a test with an oracle, and the gates decide.
//! - [`score`] keeps per-tool, per-template scorecards from what those tests concluded.

pub mod egress;
pub mod manifest;
pub mod parse;
pub mod sandbox;
pub mod score;

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use url::Url;
use vf_core::scope::ScopeFile;
use vf_http::{Client, Credential, Vault};
use vf_ledger::{Kind, Ledger};
use vf_policy::Kernel;

pub use manifest::Manifest;
pub use parse::{Lead, LeadKind};

#[derive(Debug, thiserror::Error)]
pub enum FabricError {
    #[error("{tool} is class {class:?}, which this scope doesn't allow")]
    Class { tool: String, class: vf_core::scope::CapabilityClass },
    #[error("kernel: {0}")]
    Kernel(#[from] vf_policy::Denied),
    #[error("sandbox: {0}")]
    Sandbox(#[from] sandbox::SandboxError),
    #[error("http: {0}")]
    Http(String),
    #[error("ledger: {0}")]
    Ledger(String),
    #[error("{tool} is class {class:?}: every run needs a named human's approval (--approved-by)")]
    NeedsApproval { tool: String, class: vf_core::scope::CapabilityClass },
    #[error("{0} is C4 (high risk): the signed scope must set policy.allow_high_risk")]
    HighRisk(String),
}

/// A tool never gets a credential: the egress proxy sends as `anonymous`, and this vault has nothing in it.
struct NoCredentials;

impl Vault for NoCredentials {
    fn credential(&self, _: &str) -> Option<Credential> {
        None
    }
}

pub struct Options {
    /// Where each run's socket directory goes.
    pub work: PathBuf,
    pub relay_image: String,
    /// For a C0 tool: the directory it reads, mounted read-only (from [`Manifest::input`]).
    pub input: Option<PathBuf>,
    /// Who approved this run. Required for C3 (intrusive) and C4 (high-risk) tools; recorded in the ledger.
    pub approved_by: Option<String>,
}

impl Options {
    pub fn new(work: PathBuf, relay_image: impl Into<String>) -> Self {
        Self { work, relay_image: relay_image.into(), input: None, approved_by: None }
    }
}

/// What one run produced. Leads only.
#[derive(Debug, Serialize)]
pub struct RunReport {
    pub run: String,
    pub tool: String,
    pub image_id: String,
    pub argv: Vec<String>,
    pub exit: Option<i32>,
    pub stderr: String,
    pub leads: Vec<Lead>,
    /// Output lines that weren't valid records.
    pub skipped: usize,
    /// Leads dropped because they were about something vf refused or that isn't in scope.
    pub dropped: usize,
    pub allowed: u32,
    pub blocked: u32,
    pub refused: Vec<String>,
}

/// The `docker build` argv for a manifest's `[build]` recipe: the recipe's directory is the context, and the
/// pinned repository and commit are build arguments. vf never fetches or builds a tool at run time.
pub fn build_command(m: &Manifest) -> Result<Vec<String>, String> {
    build_command_with(m, &BuildNetwork::default())
}

/// How a build reaches the network, for operators behind a proxy.
#[derive(Debug, Clone, Default)]
pub struct BuildNetwork<'a> {
    /// A CA bundle to trust while fetching (a TLS-inspecting proxy): a build secret, never a layer.
    pub ca: Option<&'a std::path::Path>,
    /// An HTTP(S) proxy URL the fetching steps use (`http://host:port`). A proxy on the build host's
    /// loopback needs the host's network for the build, which vf then asks for (`--network host`).
    pub proxy: Option<&'a str>,
}

/// The secret id a recipe's fetching steps mount, if the operator gave one ([`build_command_with_ca`]).
pub const BUILD_CA_SECRET: &str = "vf_ca";

/// As [`build_command`], with a CA bundle for networks that inspect TLS (a corporate proxy). It's passed as a
/// BuildKit secret: the fetching steps trust it while they run, and it never becomes part of the image.
/// Verification stays on; vf never turns it off.
pub fn build_command_with_ca(m: &Manifest, ca: Option<&std::path::Path>) -> Result<Vec<String>, String> {
    build_command_with(m, &BuildNetwork { ca, proxy: None })
}

/// As [`build_command`], with the operator's network settings ([`BuildNetwork`]).
pub fn build_command_with(m: &Manifest, net: &BuildNetwork<'_>) -> Result<Vec<String>, String> {
    let ca = net.ca;
    let b = m.build.as_ref().ok_or_else(|| format!("{} has no [build] recipe", m.tool.name))?;
    let commit = m.tool.commit.as_deref().ok_or_else(|| format!("{}: a build needs tool.commit", m.tool.name))?;
    let context =
        std::path::Path::new(&b.recipe).parent().map(|p| p.display().to_string()).unwrap_or_else(|| ".".into());
    let mut argv: Vec<String> =
        ["docker", "build", "-f", &b.recipe, "-t", &m.tool.image].iter().map(|s| s.to_string()).collect();
    for (k, v) in [("REPO", m.tool.repo.as_str()), ("COMMIT", commit)]
        .into_iter()
        .chain(b.args.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    {
        argv.extend(["--build-arg".to_string(), format!("{k}={v}")]);
    }
    if let Some(ca) = ca {
        if !ca.is_file() {
            return Err(format!("CA bundle {} isn't a file", ca.display()));
        }
        argv.extend(["--secret".to_string(), format!("id={BUILD_CA_SECRET},src={}", ca.display())]);
    }
    if let Some(p) = net.proxy {
        let u = Url::parse(p).map_err(|e| format!("proxy {p}: {e}"))?;
        if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() || !u.username().is_empty() {
            return Err(format!("proxy {p}: give http(s)://host:port, with no credentials in it"));
        }
        let loopback = matches!(u.host(), Some(url::Host::Ipv4(a)) if a.is_loopback())
            || matches!(u.host(), Some(url::Host::Ipv6(a)) if a.is_loopback())
            || u.host_str() == Some("localhost");
        if loopback {
            argv.extend(["--network".to_string(), "host".to_string()]);
        }
        // Docker's predefined proxy arguments: in the steps' environment, never in the image's history.
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            argv.extend(["--build-arg".to_string(), format!("{k}={p}")]);
        }
        argv.extend(["--build-arg".to_string(), "NO_PROXY=localhost,127.0.0.1".to_string()]);
    }
    argv.extend([
        "--label".to_string(),
        format!("vf.tool={}", m.tool.name),
        "--label".to_string(),
        format!("vf.tool.commit={commit}"),
    ]);
    argv.push(context);
    Ok(argv)
}

/// The most of a tool's report vf reads.
pub const MAX_REPORT: u64 = 64 * 1024 * 1024;

/// Read a report the tool left in `/out`. The tool controls that directory, so the file is opened only if
/// it's a plain regular file there: not a symlink (which would point vf at a file on the host), one link,
/// the same inode as checked before opening, at most [`MAX_REPORT`] bytes. Anything else is ignored.
pub fn read_report(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let before = std::fs::symlink_metadata(path).ok()?;
    if !before.file_type().is_file() || before.nlink() != 1 || before.len() > MAX_REPORT {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) || !opened.is_file() || opened.nlink() != 1 {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_REPORT).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn run_id() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let seed = format!("{}-{}-{:?}", now.as_nanos(), std::process::id(), std::thread::current().id());
    hex::encode(Sha256::digest(seed.as_bytes()))[..12].to_string()
}

/// Run `m` with the already-rendered `argv` (from [`Manifest::argv`]) under `scope`, which must have passed
/// signature verification. Every request the tool makes goes through the kernel and is in `ledger`.
pub async fn run(
    m: &Manifest,
    argv: Vec<String>,
    scope: ScopeFile,
    mut ledger: Ledger,
    opts: &Options,
) -> Result<RunReport, FabricError> {
    use vf_core::scope::CapabilityClass as C;
    let class = m.tool.class;
    if !scope.policy.allow_classes.contains(&class) || class == C::C5 {
        return Err(FabricError::Class { tool: m.tool.name.clone(), class });
    }
    if class >= C::C3 && opts.approved_by.as_deref().is_none_or(|a| a.trim().is_empty()) {
        return Err(FabricError::NeedsApproval { tool: m.tool.name.clone(), class });
    }
    if class == C::C4 && !scope.policy.allow_high_risk {
        return Err(FabricError::HighRisk(m.tool.name.clone()));
    }
    let mut kernel = Kernel::new(scope.clone());
    let hours = m.limits.timeout_s.div_ceil(3600).clamp(1, scope.limits.max_arming_hours.max(1));
    kernel.arm(chrono::Utc::now(), hours)?;
    let client = Client::new(scope.clone(), Arc::new(NoCredentials)).map_err(|e| FabricError::Http(e.to_string()))?;
    let run = run_id();
    let t = &m.tool;
    let image_id = sandbox::image_id(&t.image).await?;
    let relay_id = match class {
        C::C0 => None,
        _ => Some(sandbox::image_id(&opts.relay_image).await?),
    };
    ledger
        .append(
            Kind::Note,
            json!({"event": "fabric_run", "run": run, "tool": t.name, "version": t.version, "repo": t.repo,
                   "commit": t.commit, "image": t.image, "image_id": image_id, "relay_image_id": relay_id,
                   "class": t.class, "argv": argv, "input": opts.input, "approved_by": opts.approved_by}),
        )
        .map_err(|e| FabricError::Ledger(e.to_string()))?;
    let max = u32::try_from(scope.limits.max_requests).unwrap_or(u32::MAX).min(m.limits.max_requests);
    let state =
        Arc::new(Mutex::new(egress::EgressState::new(kernel, client, ledger, t.class, &t.name, max, m.limits.rate)));
    // A tool that writes its report to a file gets an empty directory at /out for this run only. Its parent is
    // private to this user; the directory itself is writable by the container's unprivileged user.
    let out_dir = match &m.parser.file {
        None => None,
        Some(_) => {
            use std::os::unix::fs::PermissionsExt;
            let parent = opts.work.join("out");
            std::fs::create_dir_all(&parent).map_err(sandbox::SandboxError::Io)?;
            std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
                .map_err(sandbox::SandboxError::Io)?;
            let d = parent.join(&run);
            std::fs::create_dir(&d).map_err(sandbox::SandboxError::Io)?;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).map_err(sandbox::SandboxError::Io)?;
            Some(d)
        }
    };
    let out = async {
        if class == C::C0 {
            // Offline: no network at all, no relay, no proxy.
            let sb = sandbox::Sandbox::offline(&run).with_input(opts.input.clone()).with_output(out_dir.clone());
            let out = sb.run(m, &argv).await;
            sb.stop().await;
            return out;
        }
        std::fs::create_dir_all(&opts.work).map_err(sandbox::SandboxError::Io)?;
        let (sb, listener) = sandbox::Sandbox::start(&run, &opts.work, &opts.relay_image).await?;
        let sb = sb.with_input(opts.input.clone()).with_output(out_dir.clone());
        let server = tokio::spawn(egress::serve_unix(listener, state.clone()));
        let out = sb.run(m, &argv).await;
        server.abort();
        sb.stop().await;
        out
    }
    .await;
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            if let Some(d) = &out_dir {
                let _ = std::fs::remove_dir_all(d);
            }
            let mut s = state.lock().await;
            let body = json!({"event": "fabric_failed", "run": run, "tool": t.name, "error": e.to_string(), "allowed": s.allowed, "blocked": s.blocked});
            let _ = s.ledger.append(Kind::Note, body);
            return Err(e.into());
        }
    };

    let report = match (&m.parser.file, &out_dir) {
        (Some(f), Some(d)) => read_report(&d.join(f.trim_start_matches("/out/"))).unwrap_or_default(),
        _ => out.stdout.clone(),
    };
    if let Some(d) = &out_dir {
        let _ = std::fs::remove_dir_all(d);
    }
    let (leads, skipped) = parse::parse(&m.parser.format, &t.name, &report);
    let mut s = state.lock().await;
    let refused: Vec<String> = s.refused.iter().cloned().collect();
    // A lead about something vf refused, or about a URL outside the target's scope, is about the proxy or
    // someone else's site, not the target. A refused tunnel (`host:port`, from CONNECT) says nothing about
    // plain-HTTP requests to the same host:port that vf did forward (a tool trying HTTPS first, say).
    let about_refused = |l: &Lead| {
        s.refused.contains(&l.target)
            || Url::parse(&l.target).is_ok_and(|u| {
                matches!(u.scheme(), "http" | "https")
                    && (!s.scope.is_in_scope(&u)
                        || (u.scheme() == "https"
                            && s.refused.contains(&format!(
                                "{}:{}",
                                u.host_str().unwrap_or(""),
                                u.port_or_known_default().unwrap_or(0)
                            ))))
            })
    };
    let (dropped, leads): (Vec<Lead>, Vec<Lead>) = leads.into_iter().partition(about_refused);
    let (allowed, blocked) = (s.allowed, s.blocked);
    s.ledger
        .append(
            Kind::Note,
            json!({"event": "fabric_done", "run": run, "tool": t.name, "exit": out.exit, "leads": leads.iter().map(|l| &l.id).collect::<Vec<_>>(),
                   "skipped": skipped, "dropped": dropped.len(), "allowed": allowed, "blocked": blocked}),
        )
        .map_err(|e| FabricError::Ledger(e.to_string()))?;
    let stderr: String = out.stderr.chars().rev().take(2000).collect::<Vec<_>>().into_iter().rev().collect();
    Ok(RunReport {
        run,
        tool: t.name.clone(),
        image_id,
        argv,
        exit: out.exit,
        stderr,
        leads,
        skipped,
        dropped: dropped.len(),
        allowed,
        blocked,
        refused,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_that_is_a_symlink_or_hard_link_is_not_read() {
        let d = std::env::temp_dir().join(format!("vf-fabric-report-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let secret = d.join("host-secret");
        std::fs::write(&secret, "do not read").unwrap();
        std::fs::write(d.join("ok.json"), "[]").unwrap();
        assert_eq!(read_report(&d.join("ok.json")).as_deref(), Some(&b"[]"[..]));
        std::os::unix::fs::symlink(&secret, d.join("link.json")).unwrap();
        assert!(read_report(&d.join("link.json")).is_none(), "a symlink is never followed");
        std::fs::hard_link(&secret, d.join("hard.json")).unwrap();
        assert!(read_report(&d.join("hard.json")).is_none(), "a second name for a file is refused");
        std::fs::create_dir(d.join("dir.json")).unwrap();
        assert!(read_report(&d.join("dir.json")).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
