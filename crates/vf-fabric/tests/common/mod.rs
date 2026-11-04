// Shared by the fabric tests: a twin on an ephemeral port, its scope, and a server that must never be hit.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use vf_core::scope::ScopeFile;

pub async fn twin() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, twinlab::router(twinlab::Variant::Vulnerable)).await.unwrap() });
    port
}

pub fn scope(port: u16) -> ScopeFile {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/specs/examples/scope.lab.toml");
    ScopeFile::load(&std::fs::read_to_string(p).unwrap().replace("8081", &port.to_string())).unwrap()
}

/// A server on every interface that counts the connections it gets: out of scope, so it must get none.
pub async fn outside() -> (u16, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = l.accept().await else { continue };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                // Read the request head first: answering and closing with unread bytes resets the connection.
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nreached").await;
                let _ = c.shutdown().await;
            });
        }
    });
    (port, hits)
}
