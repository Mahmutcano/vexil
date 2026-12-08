//! Listeners and background tasks.

use std::sync::Arc;
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;

use crate::admin;
use crate::engine::Vexil;
use crate::error::VexilError;

fn builder() -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10)) // slowloris
        .max_buf_size(64 * 1024);
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(200);
    b
}

/// Serve the proxy on an already-bound listener (used by tests).
pub async fn serve_proxy(v: Arc<Vexil>, listener: TcpListener) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let v = v.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| v.clone().handle(req, peer));
            if let Err(e) = builder()
                .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                .await
            {
                tracing::debug!("connection: {e}");
            }
        });
    }
}

pub async fn serve_admin(v: Arc<Vexil>, listener: TcpListener) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let v = v.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| admin::handle(v.clone(), req));
            let _ = builder().serve_connection(TokioIo::new(stream), svc).await;
        });
    }
}

pub fn spawn_maintenance(v: Arc<Vexil>) {
    let gc = v.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(60));
        loop {
            t.tick().await;
            gc.gc();
        }
    });
    if v.cfg.bots.iter().any(|b| b.directory.is_some()) {
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(3600));
            loop {
                t.tick().await;
                v.botauth.refresh_directories(&v.cfg.bots).await;
            }
        });
    }
}

pub async fn run(v: Arc<Vexil>) -> Result<(), VexilError> {
    let proxy = TcpListener::bind(v.cfg.server.listen_addr).await?;
    let admin = TcpListener::bind(v.cfg.server.admin_addr).await?;
    tracing::info!(
        listen = %v.cfg.server.listen_addr,
        upstream = %v.cfg.server.upstream_url,
        admin = %v.cfg.server.admin_addr,
        mode = ?v.cfg.protection.mode,
        "vexil started"
    );
    if !v.cfg.server.admin_addr.ip().is_loopback() {
        tracing::warn!(
            "admin listener is not on localhost — keep the token secret and firewall the port"
        );
    }
    spawn_maintenance(v.clone());
    tokio::select! {
        _ = serve_proxy(v.clone(), proxy) => {}
        _ = serve_admin(v.clone(), admin) => {}
        _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
    }
    Ok(())
}
