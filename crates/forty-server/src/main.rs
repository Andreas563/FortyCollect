//! FortyCollect for Docker: the same UI and logic as the desktop app, served
//! over HTTP to a browser on the same machine (or through an SSH tunnel).
//!
//! * The vault key is wrapped with a passphrase (Argon2id). After a restart
//!   nothing can be read until someone unlocks it. Signing out, or an hour
//!   without an open browser tab, locks it again.
//! * Compose publishes the port on 127.0.0.1 only. As a second line of defence
//!   the server only answers to known host names (against DNS rebinding) and
//!   refuses requests that come from other web sites.

mod auth;
mod web;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn env(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() {
    let listen = env("FORTY_LISTEN", "127.0.0.1:8088");
    if std::env::args().nth(1).as_deref() == Some("health") {
        std::process::exit(if health(&listen).await { 0 } else { 1 });
    }
    let cfg = web::Config {
        data: PathBuf::from(env("FORTY_DATA", "/data")),
        ui: PathBuf::from(env("FORTY_UI", "/app/ui")),
        // This machine is always allowed; the variable adds names to it.
        hosts: format!("localhost,127.0.0.1,[::1],{}", env("FORTY_ALLOWED_HOSTS", "")).split(',').map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()).collect(),
        secure_cookie: env("FORTY_SECURE_COOKIE", "0") == "1",
    };
    let state = match web::State::new(cfg) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("FortyCollect could not start: {e}");
            std::process::exit(1);
        }
    };
    let listener = match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("FortyCollect could not listen on {listen}: {e}");
            std::process::exit(1);
        }
    };
    println!("FortyCollect {} is listening on {listen}", env!("CARGO_PKG_VERSION"));
    let sweeper = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            sweeper.sweep();
        }
    });
    let app = web::router(state.clone());
    let stop = async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        state.lock_all();
        // Open event streams would hold the shutdown.
        tokio::time::sleep(Duration::from_millis(300)).await;
        std::process::exit(0);
    };
    tokio::spawn(stop);
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
    }
}

/// Used by the container health check.
async fn health(listen: &str) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port = listen.rsplit(':').next().unwrap_or("8088");
    let go = async {
        let mut s = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await.ok()?;
        s.write_all(b"GET /api/state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.ok()?;
        let mut out = String::new();
        s.read_to_string(&mut out).await.ok()?;
        out.starts_with("HTTP/1.1 200").then_some(())
    };
    tokio::time::timeout(Duration::from_secs(4), go).await.ok().flatten().is_some()
}
