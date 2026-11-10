//! A real browser for the Flow Graph's browser channel (PLAN §1, Phase 3): headless Chromium renders a page,
//! runs its scripts (fetches, EventSource streams, DOM updates), and hands back the rendered DOM.
//!
//! The browser never talks to the target itself: **every** request goes through vf's recording proxy
//! (`--proxy-server`, with `--proxy-bypass-list=<-loopback>` so not even loopback is exempt), which sends it
//! through the kernel as one principal. The browser holds no credential, and each render starts from an empty
//! profile that's deleted afterwards.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum BrowserError {
    #[error("no Chromium found: set VF_CHROME to a chrome or chrome-headless-shell binary")]
    NotFound,
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("the browser didn't finish within {0:?}")]
    Timeout(Duration),
    #[error("the browser failed (exit {0:?})")]
    Failed(Option<i32>),
}

pub struct Browser {
    binary: PathBuf,
}

impl Browser {
    /// `VF_CHROME`, else Playwright's headless shell or Chromium under `/opt/pw-browsers`, else `chromium`
    /// or `google-chrome` on the PATH.
    pub fn find() -> Result<Self, BrowserError> {
        if let Some(p) = std::env::var_os("VF_CHROME").map(PathBuf::from).filter(|p| p.is_file()) {
            return Ok(Self { binary: p });
        }
        // Playwright's browsers: the headless shell first (lighter), then full Chromium.
        if let Ok(entries) = std::fs::read_dir("/opt/pw-browsers") {
            let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            dirs.sort();
            for rel in ["chrome-headless-shell-linux64/chrome-headless-shell", "chrome-linux64/chrome"] {
                if let Some(p) = dirs.iter().rev().map(|d| d.join(rel)).find(|p| p.is_file()) {
                    return Ok(Self { binary: p });
                }
            }
        }
        for name in ["chromium", "chromium-browser", "google-chrome"] {
            if let Some(p) = std::env::var_os("PATH")
                .and_then(|path| std::env::split_paths(&path).map(|d| d.join(name)).find(|p| p.is_file()))
            {
                return Ok(Self { binary: p });
            }
        }
        Err(BrowserError::NotFound)
    }

    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// Load `url` through the proxy at `proxy`, let its scripts run for `budget` of virtual time, and return
    /// the rendered DOM. A browser that hangs is killed (with every process it started) and tried once more:
    /// a render is read-only (vf's proxy refuses writes), so a second attempt changes nothing on the target.
    pub async fn render(&self, proxy: SocketAddr, url: &str, budget: Duration) -> Result<String, BrowserError> {
        match self.render_once(proxy, url, budget).await {
            Err(BrowserError::Timeout(_)) => self.render_once(proxy, url, budget).await,
            other => other,
        }
    }

    async fn render_once(&self, proxy: SocketAddr, url: &str, budget: Duration) -> Result<String, BrowserError> {
        let profile = std::env::temp_dir().join(format!("vf-browser-{}-{}", std::process::id(), unique()));
        std::fs::create_dir_all(&profile)?;
        let mut cmd = tokio::process::Command::new(&self.binary);
        cmd.args([
            "--headless=new",
            // Containers have no user namespaces for Chromium's sandbox; the profile is throwaway and the
            // only network is vf's proxy.
            "--no-sandbox",
            "--disable-gpu",
            "--no-first-run",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-extensions",
            "--disable-sync",
            "--metrics-recording-only",
            &format!("--proxy-server=http://{proxy}"),
            "--proxy-bypass-list=<-loopback>",
            &format!("--user-data-dir={}", profile.display()),
            &format!("--virtual-time-budget={}", budget.as_millis()),
            "--dump-dom",
            url,
        ]);
        // vf's proxy is the only one: ignore whatever the environment configures.
        for v in
            ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"]
        {
            cmd.env_remove(v);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        // Its own process group, so a timeout kills the renderer and helper processes too, not just the parent.
        #[cfg(unix)]
        cmd.process_group(0);
        // The virtual-time budget bounds the page; startup is separate. CI runners under parallel load can
        // take well over 20 s to start Chromium, so leave it room; a genuinely hung browser still times out.
        let limit = budget + Duration::from_secs(45);
        let child = cmd.spawn()?;
        let pid = child.id();
        let out = tokio::time::timeout(limit, child.wait_with_output()).await;
        if out.is_err() {
            #[cfg(unix)]
            if let Some(pid) = pid {
                let _ = tokio::process::Command::new("kill").args(["-KILL", &format!("-{pid}")]).status().await;
            }
        }
        let _ = std::fs::remove_dir_all(&profile);
        let out = out.map_err(|_| BrowserError::Timeout(limit))??;
        if !out.status.success() {
            return Err(BrowserError::Failed(out.status.code()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}
