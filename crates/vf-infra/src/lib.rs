//! The Campaign Infrastructure Kit (PLAN §0c): vf's own listener, never the target.
//!
//! - **HTTP callbacks** at `<public_base>/c/<token>/…`: anything that reaches them is recorded.
//! - **Webhook receivers** at `<public_base>/h/<token>/<receiver>`: stand-ins for a victim's endpoint. With a
//!   verification key they check `header: prefix + hex(HMAC-SHA256(key, body))` exactly as the victim's endpoint
//!   would, answer 401 if it doesn't verify, and record the result.
//! - **DNS**: every name under the delegated zone is answered with one A record and recorded.
//! - **Mail**: a catch-all SMTP sink for one domain.
//!
//! Every record is tied to a run by a **token** (`vft` + 16 base32 characters, derived from the campaign key
//! and run id) found in the path, the DNS name or the recipient. The `oob_callback` oracle looks for the
//! canary in the records of its own run's token only.

mod dns;
mod http;
mod smtp;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use vf_core::scope::Infrastructure;

pub const TOKEN_PREFIX: &str = "vft";
pub const TOKEN_LEN: usize = 3 + 16;
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Bodies and mail are kept up to this size; the hash covers what was received in full.
pub const MAX_BODY: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum InfraError {
    #[error("{what}: {source}")]
    Bind { what: String, source: std::io::Error },
    #[error("{0}")]
    Config(String),
}

/// The run token for `run_id`: `vft` + base32(first 10 bytes of HMAC-SHA256(campaign_key, "oob"␟run_id)).
pub fn token(campaign_key: &[u8], run_id: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(campaign_key).expect("HMAC accepts any key length");
    mac.update(b"oob\x1f");
    mac.update(run_id.as_bytes());
    let tag = mac.finalize().into_bytes();
    let (mut out, mut buf, mut bits) = (String::from(TOKEN_PREFIX), 0u32, 0u32);
    for &b in &tag[..10] {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((buf >> bits) & 31) as usize] as char);
        }
    }
    out
}

/// Every run token in `s` (case-insensitive; DNS resolvers randomize case), bounded by non-alphanumerics.
pub fn find_tokens(s: &str) -> Vec<String> {
    let lower = s.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = lower[i..].find(TOKEN_PREFIX).map(|p| p + i) {
        let end = at + TOKEN_LEN;
        let bounded_left = at == 0 || !b[at - 1].is_ascii_alphanumeric();
        let bounded_right = end == b.len() || (end < b.len() && !b[end].is_ascii_alphanumeric());
        if end <= b.len()
            && bounded_left
            && bounded_right
            && b[at + 3..end].iter().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(c))
        {
            out.push(lower[at..end].to_string());
        }
        i = at + 1;
    }
    out
}

/// `hex(HMAC-SHA256(key, body))`: the one signature scheme the DSL declares (`hmac_sha256`).
pub fn hmac_sha256_hex(key: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Http,
    Dns,
    Mail,
}

/// One thing that reached the listener.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub seq: u64,
    pub channel: Channel,
    pub received_at: DateTime<Utc>,
    pub remote: String,
    /// Run tokens found in the path, DNS name or recipients.
    pub tokens: Vec<String>,
    /// HTTP method, `QUERY` for DNS, `DATA` for mail.
    pub method: String,
    /// HTTP path and query; the DNS name; the recipients, comma-separated.
    pub target: String,
    /// HTTP headers, lowercase names; credential headers are redacted.
    pub headers: Vec<(String, String)>,
    /// The body or message (lossy UTF-8), up to [`MAX_BODY`].
    pub body: String,
    pub body_sha256: String,
    pub body_len: usize,
    /// The webhook receiver it was delivered to, if any.
    pub receiver: Option<String>,
    /// For a receiver with a verification key: did the signature check out?
    pub verified: Option<bool>,
}

impl Record {
    /// Does `needle` appear in the target, a header value or the body (case-insensitive)?
    pub fn contains(&self, needle: &str) -> bool {
        let n = needle.to_ascii_lowercase();
        let has = |s: &str| s.to_ascii_lowercase().contains(&n);
        has(&self.target) || self.headers.iter().any(|(_, v)| has(v)) || has(&self.body)
    }

    /// A summary for the ledger: no body, no header values.
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "seq": self.seq, "channel": self.channel, "received_at": self.received_at.to_rfc3339(),
            "method": self.method, "receiver": self.receiver, "verified": self.verified,
            "body_sha256": self.body_sha256, "body_len": self.body_len,
        })
    }
}

/// A receiver's verification rule, with its key resolved.
#[derive(Debug, Clone)]
pub struct Verify {
    pub header: String,
    pub prefix: String,
    pub key: Vec<u8>,
}

impl Verify {
    pub fn check(&self, headers: &[(String, String)], body: &[u8]) -> bool {
        let want = format!("{}{}", self.prefix, hmac_sha256_hex(&self.key, body));
        let name = self.header.to_ascii_lowercase();
        headers.iter().filter(|(k, _)| *k == name).any(|(_, v)| constant_time_eq(v.trim().as_bytes(), want.as_bytes()))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Default)]
struct Inner {
    records: Vec<Record>,
    /// (token, receiver id) → verification rule (`None`: accept and record everything).
    receivers: BTreeMap<(String, String), Option<Verify>>,
}

/// Everything the listeners received, shared by the listeners and the executor.
#[derive(Default)]
pub struct Store {
    inner: Mutex<Inner>,
    changed: tokio::sync::Notify,
}

impl Store {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Set up a receiver for one run. Deliveries to an unregistered receiver are recorded, unverified.
    pub fn register_receiver(&self, token: &str, id: &str, verify: Option<Verify>) {
        self.lock().receivers.insert((token.to_string(), id.to_string()), verify);
    }

    pub(crate) fn receiver(&self, token: &str, id: &str) -> Option<Option<Verify>> {
        self.lock().receivers.get(&(token.to_ascii_lowercase(), id.to_string())).cloned()
    }

    pub(crate) fn push(&self, mut r: Record) -> u64 {
        let seq = {
            let mut g = self.lock();
            r.seq = g.records.len() as u64;
            let seq = r.seq;
            g.records.push(r);
            seq
        };
        self.changed.notify_waiters();
        seq
    }

    /// Records carrying `token`, oldest first.
    pub fn records_for(&self, token: &str) -> Vec<Record> {
        let t = token.to_ascii_lowercase();
        self.lock().records.iter().filter(|r| r.tokens.contains(&t)).cloned().collect()
    }

    /// Every record (for `vf infra` and tests).
    pub fn all(&self) -> Vec<Record> {
        self.lock().records.clone()
    }

    /// Mail delivered to `address` (case-insensitive).
    pub fn inbox(&self, address: &str) -> Vec<Record> {
        let a = address.to_ascii_lowercase();
        self.lock()
            .records
            .iter()
            .filter(|r| r.channel == Channel::Mail && r.target.split(',').any(|x| x == a))
            .cloned()
            .collect()
    }

    /// Wait up to `timeout` for a record of `token` that `decide` settles: `Some(true)` fires, `Some(false)`
    /// settles as not fired (e.g. a delivery arrived but didn't verify), `None` keeps waiting.
    /// Returns the settling record, if any.
    pub async fn wait(
        &self,
        token: &str,
        timeout: Duration,
        decide: impl Fn(&Record) -> Option<bool>,
    ) -> (bool, Option<Record>) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.changed.notified();
            let records = self.records_for(token);
            if let Some(r) = records.iter().find(|r| decide(r) == Some(true)) {
                return (true, Some(r.clone()));
            }
            if let Some(r) = records.iter().find(|r| decide(r) == Some(false)) {
                return (false, Some(r.clone()));
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return (false, None);
            }
        }
    }
}

pub(crate) fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub(crate) fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.len().min(MAX_BODY)]).into_owned()
}

/// The running kit. Dropping it stops the listeners.
pub struct Infra {
    store: Arc<Store>,
    config: Infrastructure,
    http_addr: SocketAddr,
    dns_addr: Option<SocketAddr>,
    mail_addr: Option<SocketAddr>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Infra {
    /// Bind every listener the scope's `[infrastructure]` declares and start serving.
    pub async fn start(config: &Infrastructure) -> Result<Self, InfraError> {
        let store = Arc::new(Store::default());
        let base = url_path(&config.public_base)?;
        let bind = |what: &str, source| InfraError::Bind { what: what.into(), source };
        let l = tokio::net::TcpListener::bind(&config.http_bind).await.map_err(|e| bind("http listener", e))?;
        let http_addr = l.local_addr().map_err(|e| bind("http listener", e))?;
        let mut tasks = vec![tokio::spawn(http::serve(l, store.clone(), base))];
        let mut dns_addr = None;
        if let Some(d) = &config.dns {
            let sock = tokio::net::UdpSocket::bind(&d.bind).await.map_err(|e| bind("dns listener", e))?;
            dns_addr = Some(sock.local_addr().map_err(|e| bind("dns listener", e))?);
            tasks.push(tokio::spawn(dns::serve(sock, store.clone(), d.zone.clone(), d.answer)));
        }
        let mut mail_addr = None;
        if let Some(m) = &config.mail {
            let l = tokio::net::TcpListener::bind(&m.bind).await.map_err(|e| bind("mail sink", e))?;
            mail_addr = Some(l.local_addr().map_err(|e| bind("mail sink", e))?);
            tasks.push(tokio::spawn(smtp::serve(l, store.clone(), m.domain.clone())));
        }
        Ok(Self { store, config: config.clone(), http_addr, dns_addr, mail_addr, tasks })
    }

    pub fn store(&self) -> Arc<Store> {
        self.store.clone()
    }

    pub fn config(&self) -> &Infrastructure {
        &self.config
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn dns_addr(&self) -> Option<SocketAddr> {
        self.dns_addr
    }

    pub fn mail_addr(&self) -> Option<SocketAddr> {
        self.mail_addr
    }
}

impl Drop for Infra {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// A free loopback TCP port, for tests that need to write a listener's port into a scope before starting it.
pub fn free_local_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(0)
}

/// Values a test can use for one run (`{oob.*}`, DSL spec §7a).
pub fn run_values(config: &Infrastructure, token: &str, receivers: &[String]) -> BTreeMap<String, String> {
    let base = config.public_base.trim_end_matches('/');
    let mut v = BTreeMap::from([
        ("oob.token".to_string(), token.to_string()),
        ("oob.url".to_string(), format!("{base}/c/{token}")),
    ]);
    if let Some(d) = &config.dns {
        v.insert("oob.host".into(), format!("{token}.{}", d.zone));
    }
    if let Some(m) = &config.mail {
        v.insert("oob.mail".into(), format!("{token}@{}", m.domain));
    }
    for r in receivers {
        v.insert(format!("oob.hook.{r}"), format!("{base}/h/{token}/{r}"));
    }
    v
}

fn url_path(public_base: &str) -> Result<String, InfraError> {
    // The path part of public_base, without a trailing slash ("" for the root).
    let after_scheme = public_base
        .split_once("://")
        .map(|x| x.1)
        .ok_or_else(|| InfraError::Config(format!("public_base \"{public_base}\" has no scheme")))?;
    let path = after_scheme.find('/').map(|i| &after_scheme[i..]).unwrap_or("");
    Ok(path.trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_derived_found_and_bounded() {
        let t = token(b"k", "run-0");
        assert_eq!(t.len(), TOKEN_LEN);
        assert_eq!(t, token(b"k", "run-0"));
        assert_ne!(t, token(b"k", "run-1"));
        assert_eq!(find_tokens(&format!("/c/{t}/x")), vec![t.clone()]);
        assert_eq!(find_tokens(&format!("a.{}.oob.lab.test", t.to_uppercase())), vec![t.clone()], "DNS case");
        assert!(find_tokens(&format!("x{t}")).is_empty(), "must be bounded");
        assert!(find_tokens(&format!("{t}9")).is_empty());
    }

    #[test]
    fn signatures_verify_only_with_the_key() {
        let v = Verify { header: "X-Sig".into(), prefix: "sha256=".into(), key: b"secret".to_vec() };
        let body = br#"{"a":1}"#;
        let good = format!("sha256={}", hmac_sha256_hex(b"secret", body));
        assert!(v.check(&[("x-sig".into(), good.clone())], body));
        assert!(!v.check(&[("x-sig".into(), good)], br#"{"a":2}"#), "body changed");
        let bad = format!("sha256={}", hmac_sha256_hex(b"other", body));
        assert!(!v.check(&[("x-sig".into(), bad)], body), "wrong key");
        assert!(!v.check(&[], body), "missing header");
        // RFC 4231 test case 2.
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
