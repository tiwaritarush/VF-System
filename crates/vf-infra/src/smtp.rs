//! A catch-all SMTP sink for one domain (RFC 5321, the minimal command set). Every message to
//! `anything@domain` is accepted and recorded; other domains are refused, so it's never a relay.

use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{Channel, MAX_BODY, Record, Store, find_tokens, lossy, sha256_hex};

/// Messages bigger than this are refused with 552.
const MAX_MESSAGE: usize = 1024 * 1024;

pub(crate) async fn serve(l: tokio::net::TcpListener, store: Arc<Store>, domain: String) {
    loop {
        let Ok((conn, from)) = l.accept().await else { continue };
        let (store, domain) = (store.clone(), domain.clone());
        tokio::spawn(async move {
            let _ = session(conn, from.to_string(), &store, &domain).await;
        });
    }
}

fn address(arg: &str) -> Option<String> {
    let a = arg.split_once('<')?.1.split_once('>')?.0.trim().to_ascii_lowercase();
    (!a.is_empty()).then_some(a)
}

async fn session(conn: tokio::net::TcpStream, remote: String, store: &Store, domain: &str) -> std::io::Result<()> {
    let (r, mut w) = conn.into_split();
    let mut r = BufReader::new(r);
    w.write_all(format!("220 {domain} vf mail sink\r\n").as_bytes()).await?;
    let (mut from, mut rcpt): (Option<String>, Vec<String>) = (None, Vec::new());
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let cmd = line.trim_end();
        let upper = cmd.to_ascii_uppercase();
        let reply: String = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            format!("250 {domain}\r\n")
        } else if upper.starts_with("MAIL FROM:") {
            from = address(cmd).or(Some(String::new()));
            rcpt.clear();
            "250 OK\r\n".into()
        } else if upper.starts_with("RCPT TO:") {
            match address(cmd) {
                _ if from.is_none() => "503 MAIL first\r\n".into(),
                Some(a) if a.ends_with(&format!("@{domain}")) => {
                    rcpt.push(a);
                    "250 OK\r\n".into()
                }
                _ => "550 not a mailbox here\r\n".into(),
            }
        } else if upper == "DATA" {
            if rcpt.is_empty() {
                "503 RCPT first\r\n".into()
            } else {
                w.write_all(b"354 end with <CRLF>.<CRLF>\r\n").await?;
                let mut data = Vec::new();
                let mut too_big = false;
                loop {
                    line.clear();
                    if r.read_line(&mut line).await? == 0 {
                        return Ok(());
                    }
                    if line == ".\r\n" || line == ".\n" {
                        break;
                    }
                    // Dot-unstuffing (RFC 5321 §4.5.2).
                    let l = line.strip_prefix('.').unwrap_or(&line);
                    if data.len() + l.len() > MAX_MESSAGE {
                        too_big = true;
                    } else {
                        data.extend_from_slice(l.as_bytes());
                    }
                }
                if too_big {
                    "552 message too big\r\n".into()
                } else {
                    let target = rcpt.join(",");
                    let mut tokens = find_tokens(&target);
                    tokens.extend(find_tokens(&lossy(&data)));
                    tokens.dedup();
                    store.push(Record {
                        seq: 0,
                        channel: Channel::Mail,
                        received_at: chrono::Utc::now(),
                        remote: remote.clone(),
                        tokens,
                        method: "DATA".into(),
                        target,
                        headers: vec![("mail-from".into(), from.clone().unwrap_or_default())],
                        body: String::from_utf8_lossy(&data[..data.len().min(MAX_BODY)]).into_owned(),
                        body_sha256: sha256_hex(&data),
                        body_len: data.len(),
                        receiver: None,
                        verified: None,
                    });
                    from = None;
                    rcpt.clear();
                    "250 OK: queued\r\n".into()
                }
            }
        } else if upper == "RSET" {
            from = None;
            rcpt.clear();
            "250 OK\r\n".into()
        } else if upper == "NOOP" {
            "250 OK\r\n".into()
        } else if upper == "QUIT" {
            w.write_all(b"221 bye\r\n").await?;
            return Ok(());
        } else {
            "502 not implemented\r\n".into()
        };
        w.write_all(reply.as_bytes()).await?;
    }
}
