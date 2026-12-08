//! Overhead benchmark: the same requests direct-to-upstream vs. through Vexil.
//! Run: `cargo run --release --example bench`
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

const CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

async fn upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|_r: Request<hyper::body::Incoming>| async {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    a
}

fn pct(v: &mut [Duration], p: f64) -> f64 {
    v.sort();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i].as_secs_f64() * 1e6
}

async fn run(target: SocketAddr, total: usize, concurrency: usize) -> (f64, f64, f64) {
    let client: Client<_, Empty<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let client = Arc::new(client);
    let per = total / concurrency;
    let t0 = Instant::now();
    let mut handles = vec![];
    for w in 0..concurrency {
        let c = client.clone();
        handles.push(tokio::spawn(async move {
            let mut lat = Vec::with_capacity(per);
            for i in 0..per {
                let req = Request::get(format!("http://{target}/api/item/{}", (w * per + i) % 50))
                    .header("user-agent", CHROME)
                    .header("accept", "application/json")
                    .header("accept-language", "en-US")
                    .header("accept-encoding", "gzip")
                    .header("sec-fetch-dest", "empty")
                    .body(Empty::new())
                    .unwrap();
                let t = Instant::now();
                let r = c.request(req).await.unwrap();
                let _ = r.into_body().collect().await;
                lat.push(t.elapsed());
            }
            lat
        }));
    }
    let mut all = vec![];
    for h in handles {
        all.extend(h.await.unwrap());
    }
    let rps = all.len() as f64 / t0.elapsed().as_secs_f64();
    (pct(&mut all, 0.5), pct(&mut all, 0.99), rps)
}

fn rss_mb() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.starts_with("VmRSS:")).map(|l| {
                l.split_whitespace()
                    .nth(1)
                    .unwrap_or("0")
                    .parse::<f64>()
                    .unwrap_or(0.0)
            })
        })
        .unwrap_or(0.0)
        / 1024.0
}

#[tokio::main]
async fn main() {
    let up = upstream().await;
    let mut cfg: vexil::Config = toml::from_str(&vexil::Config::starter_toml(
        "bench-secret-bench-secret-bench-secret",
        "t",
    ))
    .unwrap();
    cfg.server.upstream_url = format!("http://{up}");
    cfg.server.public_https = false;
    cfg.protection.rate_limit_per_min = u32::MAX; // measure the pipeline, not the rate signal
    let v = Arc::new(vexil::Vexil::new(cfg).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = l.local_addr().unwrap();
    tokio::spawn(vexil::server::serve_proxy(v.clone(), l));

    let rss0 = rss_mb();
    // warm-up
    run(up, 2_000, 8).await;
    run(proxy, 2_000, 8).await;
    for (label, conc) in [("sequential", 1usize), ("64 concurrent", 64)] {
        let n = if conc == 1 { 5_000 } else { 64_000 };
        let (d50, d99, drps) = run(up, n, conc).await;
        let (p50, p99, prps) = run(proxy, n, conc).await;
        println!(
            "{label:>14}: direct p50 {d50:>7.1}µs p99 {d99:>8.1}µs {drps:>8.0} req/s | via vexil p50 {p50:>7.1}µs p99 {p99:>8.1}µs {prps:>8.0} req/s | added p50 {:>6.1}µs",
            p50 - d50
        );
    }
    println!(
        "RSS (bench process incl. upstream + clients): {:.1} MB (start {:.1} MB)",
        rss_mb(),
        rss0
    );
    println!(
        "decision stats: {}",
        v.stats.snapshot(v.runtime_stats())["avg_decision_micros"]
    );
}
