//! The sandbox. A tool gets **no network**: a relay container runs with `--network none`, and the tool runs in
//! the relay's network namespace (`--network container:<relay>`), so the only interface either can see is
//! loopback. The relay listens on `127.0.0.1:3128` there and copies each connection to vf's egress proxy over
//! a Unix socket mounted read-only from the host. No bridge, no gateway, no route: a tool that ignores
//! `HTTP_PROXY` reaches nothing, and the egress proxy decides everything else.
//!
//! Both containers are read-only, run as an unprivileged user, drop every capability, can't gain privileges,
//! and are limited in memory, CPU and processes. Neither holds a credential.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::UnixListener;
use tokio::process::Command;

use crate::manifest::Manifest;

pub const RELAY_IMAGE: &str = "vf/fabric-relay:dev";
const PROXY: &str = "http://127.0.0.1:3128";
const HARDENING: &[&str] =
    &["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65532:65532"];

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("docker: {0}")]
    Docker(String),
    #[error("the tool didn't finish within {0:?}; it was killed")]
    Timeout(Duration),
    #[error("the relay didn't start: {0}")]
    Relay(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

async fn docker(args: &[&str]) -> Result<String, SandboxError> {
    let out = Command::new("docker").args(args).output().await?;
    if !out.status.success() {
        return Err(SandboxError::Docker(String::from_utf8_lossy(&out.stderr).trim().to_string()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// One run's sandbox: the socket directory and the relay container, or neither for an offline tool.
pub struct Sandbox {
    pub run: String,
    dir: Option<PathBuf>,
    relay: Option<String>,
    /// A directory mounted read-only at `/input`.
    input: Option<PathBuf>,
    /// A temporary directory mounted writable at `/out`, for tools that write their report to a file.
    output: Option<PathBuf>,
}

/// What the tool printed.
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub exit: Option<i32>,
}

impl Sandbox {
    /// Bind the egress socket under `work/<run>` and start the relay. Serve the returned listener with
    /// [`crate::egress::serve_unix`].
    pub async fn start(run: &str, work: &Path, relay_image: &str) -> Result<(Self, UnixListener), SandboxError> {
        use std::os::unix::fs::PermissionsExt;
        // A Unix socket path must fit in sun_path (108 bytes); a deep work directory falls back to a short one.
        let mut dir = work.join(run);
        if dir.join("egress.sock").as_os_str().len() > 100 {
            dir = std::env::temp_dir().join(format!("vff-{run}"));
        }
        // Created exclusively: never a directory (or link) that was already there.
        std::fs::create_dir(&dir)?;
        // Searchable but not listable; the socket is writable so the relay's unprivileged user can connect.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711))?;
        let sock = dir.join("egress.sock");
        let listener = UnixListener::bind(&sock)?;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666))?;
        let relay = format!("vf-fabric-relay-{run}");
        let label = format!("vf.fabric.run={run}");
        let mount = format!("{}:/vf:ro", dir.display());
        let mut args = vec!["run", "-d", "--rm", "--name", &relay, "--label", &label, "--network", "none"];
        args.extend(HARDENING);
        args.extend(["--pids-limit", "128", "--memory", "64m", "--cpus", "0.5", "-v", &mount, relay_image]);
        args.extend(["--listen", "127.0.0.1:3128", "--socket", "/vf/egress.sock"]);
        docker(&args).await?;
        let sb = Self { run: run.to_string(), dir: Some(dir), relay: Some(relay.clone()), input: None, output: None };
        for _ in 0..50 {
            let logs = docker(&["logs", &relay]).await.unwrap_or_default();
            if logs.contains("listening on") {
                return Ok((sb, listener));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let logs = docker(&["logs", &relay]).await.unwrap_or_default();
        sb.stop().await;
        Err(SandboxError::Relay(logs))
    }

    /// An offline (C0) sandbox: `--network none`, no relay, no egress at all.
    pub fn offline(run: &str) -> Self {
        Self { run: run.to_string(), dir: None, relay: None, input: None, output: None }
    }

    /// Mount a fresh, empty directory writable at `/out`.
    pub fn with_output(mut self, dir: Option<PathBuf>) -> Self {
        self.output = dir;
        self
    }

    /// Mount `dir` read-only at `/input`.
    pub fn with_input(mut self, dir: Option<PathBuf>) -> Self {
        self.input = dir;
        self
    }

    /// Run the tool's image with `argv` in the relay's network namespace. Its proxy is the relay.
    pub async fn run(&self, m: &Manifest, argv: &[String]) -> Result<Output, SandboxError> {
        let name = format!("vf-fabric-tool-{}", self.run);
        let mut cmd = Command::new("docker");
        cmd.args(["run", "--rm", "--name", &name, "--label", &format!("vf.fabric.run={}", self.run)]);
        match &self.relay {
            Some(relay) => {
                cmd.args(["--network", &format!("container:{relay}")]);
                for v in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"] {
                    cmd.args(["--env", &format!("{v}={PROXY}")]);
                }
                cmd.args(["--env", "NO_PROXY=", "--env", "no_proxy="]);
            }
            None => {
                cmd.args(["--network", "none"]);
            }
        }
        cmd.args(HARDENING);
        cmd.args(["--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m"]);
        cmd.args(["--pids-limit", &m.limits.pids.to_string(), "--memory", &m.limits.memory, "--cpus", &m.limits.cpus]);
        if let Some(dir) = &self.input {
            cmd.args(["--mount", &format!("type=bind,source={},target=/input,readonly", dir.display())]);
        }
        if let Some(dir) = &self.output {
            cmd.args(["--mount", &format!("type=bind,source={},target=/out", dir.display())]);
        }
        for (k, v) in &m.tool.env {
            cmd.args(["--env", &format!("{k}={v}")]);
        }
        cmd.args(["--entrypoint", &argv[0], &m.tool.image]);
        cmd.args(&argv[1..]);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let limit = Duration::from_secs(u64::from(m.limits.timeout_s));
        match tokio::time::timeout(limit, cmd.output()).await {
            Ok(out) => {
                let out = out?;
                Ok(Output {
                    stdout: out.stdout,
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                    exit: out.status.code(),
                })
            }
            Err(_) => {
                let _ = docker(&["kill", &name]).await;
                Err(SandboxError::Timeout(limit))
            }
        }
    }

    /// Stop the relay and remove the socket.
    pub async fn stop(self) {
        if let Some(relay) = &self.relay {
            let _ = docker(&["kill", relay]).await;
        }
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The image's content id (`sha256:…`), recorded with every run. Fails if the image isn't built.
pub async fn image_id(image: &str) -> Result<String, SandboxError> {
    docker(&["image", "inspect", "--format", "{{.Id}}", image])
        .await
        .map_err(|e| SandboxError::Docker(format!("image {image} isn't available ({e}); build it first")))
}

/// The kill switch: stop this run's containers (or, with `"*"`, every fabric container) now.
pub async fn kill(run: &str) -> usize {
    let filter = if run == "*" { "label=vf.fabric.run".to_string() } else { format!("label=vf.fabric.run={run}") };
    let mut n = 0;
    if let Ok(ids) = docker(&["ps", "-q", "--filter", &filter]).await {
        for id in ids.lines().filter(|l| !l.is_empty()) {
            if docker(&["kill", id]).await.is_ok() {
                n += 1;
            }
        }
    }
    n
}
