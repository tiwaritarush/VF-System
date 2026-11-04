//! A DNS listener for one delegated zone: every A query under it is answered with one address and
//! recorded; anything outside the zone is refused. Just enough of RFC 1035 for that, nothing more.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use crate::{Channel, Record, Store, find_tokens, sha256_hex};

const TYPE_A: u16 = 1;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;

pub(crate) async fn serve(sock: tokio::net::UdpSocket, store: Arc<Store>, zone: String, answer: Ipv4Addr) {
    let mut buf = [0u8; 512];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
        if let Some(reply) = handle(&buf[..n], from, &store, &zone, answer) {
            let _ = sock.send_to(&reply, from).await;
        }
    }
}

/// The query's name (lowercased), type and the end offset of the question section.
fn question(q: &[u8]) -> Option<(String, u16, usize)> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    let (mut i, mut labels) = (12usize, Vec::new());
    loop {
        let len = *q.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        // Compression pointers never appear in a question we accept; reject them and oversize labels.
        if len > 63 {
            return None;
        }
        labels.push(std::str::from_utf8(q.get(i..i + len)?).ok()?.to_ascii_lowercase());
        i += len;
        if i > 255 + 12 {
            return None;
        }
    }
    let qtype = u16::from_be_bytes([*q.get(i)?, *q.get(i + 1)?]);
    let qclass = u16::from_be_bytes([*q.get(i + 2)?, *q.get(i + 3)?]);
    (qclass == CLASS_IN).then(|| (labels.join("."), qtype, i + 4))
}

fn handle(q: &[u8], from: SocketAddr, store: &Store, zone: &str, answer: Ipv4Addr) -> Option<Vec<u8>> {
    // Only standard queries (QR = 0, opcode 0).
    if q.len() < 12 || q[2] & 0x80 != 0 || (q[2] >> 3) & 0x0f != 0 {
        return None;
    }
    let (name, qtype, end) = question(q)?;
    let in_zone = name == zone || name.ends_with(&format!(".{zone}"));
    let answers = in_zone && (qtype == TYPE_A || qtype == TYPE_ANY);
    if in_zone {
        store.push(Record {
            seq: 0,
            channel: Channel::Dns,
            received_at: chrono::Utc::now(),
            remote: from.to_string(),
            tokens: find_tokens(&name),
            method: "QUERY".into(),
            target: name.clone(),
            headers: vec![("qtype".into(), qtype.to_string())],
            body: String::new(),
            body_sha256: sha256_hex(b""),
            body_len: 0,
            receiver: None,
            verified: None,
        });
    }
    let mut r = Vec::with_capacity(end + 16);
    r.extend_from_slice(&q[0..2]); // id
    let rd = q[2] & 0x01;
    r.push(0x80 | 0x04 | rd); // QR, AA, RD copied
    r.push(if in_zone { 0 } else { 5 }); // NOERROR or REFUSED
    r.extend_from_slice(&[0, 1]); // QDCOUNT
    r.extend_from_slice(&[0, u8::from(answers)]); // ANCOUNT
    r.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
    r.extend_from_slice(&q[12..end]); // the question, as asked
    if answers {
        r.extend_from_slice(&[0xc0, 0x0c]); // name: pointer to the question
        r.extend_from_slice(&TYPE_A.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&0u32.to_be_bytes()); // TTL 0: every lookup reaches us
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&answer.octets());
    }
    Some(r)
}
