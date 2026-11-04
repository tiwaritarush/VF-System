//! `vf-fabric-relay --listen 127.0.0.1:3128 --socket /vf/egress.sock`
//!
//! A Tool Fabric sandbox has no network: the relay container runs with `--network none`, and the tool runs in
//! the relay's network namespace (`--network container:<relay>`), so the only interface either can see is
//! loopback. The relay listens there and copies every connection, byte for byte, to vf's egress proxy over a
//! Unix socket mounted from the host. It parses nothing and decides nothing: vf's proxy does.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

const MAX_CONNECTIONS: usize = 64;

fn copy(mut from: impl Read, mut to: impl Write, done: impl FnOnce()) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    done();
}

fn relay(tcp: TcpStream, socket: &str) {
    let Ok(unix) = UnixStream::connect(socket) else {
        let _ = (&tcp).write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        return;
    };
    let (tcp2, unix2) = match (tcp.try_clone(), unix.try_clone()) {
        (Ok(t), Ok(u)) => (t, u),
        _ => return,
    };
    let up = thread::spawn(move || copy(tcp, &unix, || drop(unix.shutdown(Shutdown::Write))));
    copy(unix2, &tcp2, || drop(tcp2.shutdown(Shutdown::Write)));
    let _ = up.join();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let (Some(listen), Some(socket)) = (flag("--listen"), flag("--socket")) else {
        eprintln!("usage: vf-fabric-relay --listen 127.0.0.1:3128 --socket /vf/egress.sock");
        std::process::exit(2);
    };
    let listener = match TcpListener::bind(&listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("vf-fabric-relay: can't listen on {listen}: {e}");
            std::process::exit(1);
        }
    };
    println!("vf-fabric-relay: listening on {listen}");
    let open = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        if open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            let _ = (&conn)
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            continue;
        }
        open.fetch_add(1, Ordering::SeqCst);
        let (socket, open) = (socket.clone(), open.clone());
        thread::spawn(move || {
            relay(conn, &socket);
            open.fetch_sub(1, Ordering::SeqCst);
        });
    }
}
