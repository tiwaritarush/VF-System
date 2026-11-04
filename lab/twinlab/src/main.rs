//! `twinlab --variant vulnerable|fixed [--bind 127.0.0.1] [--port 8081] [--session-ttl SECS]`

use twinlab::{Options, Variant, router_with};

fn usage() -> ! {
    eprintln!("usage: twinlab --variant vulnerable|fixed [--bind ADDR] [--port PORT] [--session-ttl SECS]");
    std::process::exit(2)
}

#[tokio::main]
async fn main() {
    let mut variant = None;
    let mut bind = "127.0.0.1".to_string();
    let mut port: u16 = 8081;
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--variant" => variant = Some(Variant::parse(&val()).unwrap_or_else(|| usage())),
            "--bind" => bind = val(),
            "--port" => port = val().parse().unwrap_or_else(|_| usage()),
            "--session-ttl" => {
                options.session_ttl = std::time::Duration::from_secs(val().parse().unwrap_or_else(|_| usage()))
            }
            _ => usage(),
        }
    }
    let variant = variant.unwrap_or_else(|| usage());
    let listener = tokio::net::TcpListener::bind((bind.as_str(), port)).await.expect("bind");
    println!("twinlab {} listening on http://{}", variant.name(), listener.local_addr().expect("addr"));
    axum::serve(listener, router_with(variant, options))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server");
}
