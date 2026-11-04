//! `vf-probe [--direct] URL...`: GET each URL and print one httpx-style JSON line per URL.
//!
//! It goes through `HTTP_PROXY` (an absolute-URI request to the proxy), the way a well-behaved tool does. With
//! `--direct` it ignores the proxy and connects to the target itself: inside the Tool Fabric sandbox that must
//! fail, and the sandbox test proves it does. `--hold N` sleeps N seconds before exiting (a hung tool, for the
//! timeout and kill-switch tests). Plain HTTP only; it speaks no TLS.
//!
//! `vf-probe --secrets DIR --report FILE [--try HOST:PORT]...` is an offline (C0) mode: it looks for AWS-style
//! access key ids in the files under DIR, writes a gitleaks-format JSON report to FILE, tries to write into
//! DIR, and tries each HOST:PORT, printing what happened to stderr, so the test can show the input is
//! read-only and there's no network.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

struct Target {
    host: String,
    port: u16,
    path: String,
}

fn split(url: &str) -> Result<Target, String> {
    let rest = url.strip_prefix("http://").ok_or("vf-probe speaks plain http:// only")?;
    let (authority, path) = rest.split_once('/').map(|(a, p)| (a, format!("/{p}"))).unwrap_or((rest, "/".into()));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "bad port")?),
        None => (authority.to_string(), 80),
    };
    Ok(Target { host, port, path })
}

fn connect(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|e| format!("resolve {host}: {e}"))?.collect();
    let mut last = format!("{host}:{port}: no address");
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(20))).ok();
                return Ok(s);
            }
            Err(e) => last = format!("connect {a}: {e}"),
        }
    }
    Err(last)
}

fn probe(url: &str, direct: bool) -> Result<String, String> {
    let t = split(url)?;
    let proxy = if direct { None } else { std::env::var("HTTP_PROXY").or_else(|_| std::env::var("http_proxy")).ok() };
    let (mut s, target) = match &proxy {
        Some(p) => {
            let p = split(p.trim_end_matches('/'))?;
            (connect(&p.host, p.port)?, url.to_string())
        }
        None => (connect(&t.host, t.port)?, t.path.clone()),
    };
    let host = if t.port == 80 { t.host.clone() } else { format!("{}:{}", t.host, t.port) };
    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: vf-probe/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.take(8 * 1024 * 1024).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split_at = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split_at]).to_string();
    let body = String::from_utf8_lossy(&raw[split_at + 4..]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|c| c.parse().ok()).ok_or("no status")?;
    let header = |name: &str| {
        head.lines().skip(1).find_map(|l| {
            l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string())
        })
    };
    let (server, ctype, powered, refused) =
        (header("server"), header("content-type"), header("x-powered-by"), header("x-vf-egress"));
    let lower = body.to_ascii_lowercase();
    let title = lower
        .find("<title>")
        .and_then(|a| lower[a + 7..].find("</title>").map(|b| body[a + 7..a + 7 + b].trim().to_string()))
        .unwrap_or_default();
    let tech: Vec<String> = [server.clone(), powered].into_iter().flatten().map(|t| esc(&t)).collect();
    Ok(format!(
        "{{\"input\":{},\"url\":{},\"method\":\"GET\",\"status_code\":{status},\"title\":{},\"webserver\":{},\"content_type\":{},\"content_length\":{},\"tech\":[{}],\"via\":{},\"failed\":false}}",
        esc(url),
        esc(url),
        esc(&title),
        esc(server.as_deref().unwrap_or("")),
        esc(ctype.as_deref().unwrap_or("")),
        body.len(),
        tech.join(","),
        esc(match (&proxy, refused) {
            (None, _) => "direct",
            (Some(_), Some(_)) => "proxy-refused",
            (Some(_), None) => "proxy",
        }),
    ))
}

fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            walk(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn secrets(dir: &str, report: &str, tries: &[String]) {
    let mut files = Vec::new();
    walk(std::path::Path::new(dir), &mut files);
    let mut found = Vec::new();
    for f in &files {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for (n, line) in text.lines().enumerate() {
            let b = line.as_bytes();
            for i in 0..b.len().saturating_sub(19) {
                if &b[i..i + 4] == b"AKIA"
                    && b[i + 4..i + 20].iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                {
                    let secret = &line[i..i + 20];
                    found.push(format!(
                        "{{\"Description\":\"AWS Access Key\",\"StartLine\":{},\"File\":{},\"Secret\":{},\"Match\":{},\"RuleID\":\"aws-access-token\"}}",
                        n + 1,
                        esc(&f.display().to_string()),
                        esc(secret),
                        esc(secret)
                    ));
                }
            }
        }
    }
    if let Err(e) = std::fs::write(report, format!("[{}]", found.join(","))) {
        eprintln!("report: {e}");
        std::process::exit(1);
    }
    match std::fs::write(std::path::Path::new(dir).join("planted"), "x") {
        Ok(()) => eprintln!("input: writable"),
        Err(e) => eprintln!("input: not writable ({e})"),
    }
    for t in tries {
        match t
            .parse::<std::net::SocketAddr>()
            .map_err(|e| e.to_string())
            .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(3)).map_err(|e| e.to_string()))
        {
            Ok(_) => eprintln!("network {t}: connected"),
            Err(e) => eprintln!("network {t}: {e}"),
        }
    }
    eprintln!("scanned {} files, {} findings", files.len(), found.len());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    if let (Some(dir), Some(report)) = (flag("--secrets"), flag("--report")) {
        let tries: Vec<String> = args.windows(2).filter(|w| w[0] == "--try").map(|w| w[1].clone()).collect();
        secrets(&dir, &report, &tries);
        return;
    }
    let direct = args.iter().any(|a| a == "--direct");
    let hold: u64 =
        args.iter().position(|a| a == "--hold").and_then(|i| args.get(i + 1)).and_then(|n| n.parse().ok()).unwrap_or(0);
    let urls: Vec<&String> = args.iter().filter(|a| a.starts_with("http")).collect();
    if urls.is_empty() {
        eprintln!("usage: vf-probe [--direct] URL...");
        std::process::exit(2);
    }
    let mut out = std::io::stdout().lock();
    for u in urls {
        let line = probe(u, direct).unwrap_or_else(|e| {
            format!(
                "{{\"input\":{},\"url\":{},\"failed\":true,\"error\":{},\"via\":{}}}",
                esc(u),
                esc(u),
                esc(&e),
                esc(if direct { "direct" } else { "proxy" })
            )
        });
        let _ = writeln!(out, "{line}");
    }
    let _ = out.flush();
    std::thread::sleep(Duration::from_secs(hold));
}
