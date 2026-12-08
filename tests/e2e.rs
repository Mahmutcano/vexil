//! End-to-end tests: a real upstream, a real Vexil, real HTTP clients.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use vexil::botauth;
use vexil::config::{BotConfig, Config};
use vexil::pow;

const CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const PAGE: &str = "<!doctype html><html><head><title>t</title></head><body><h1>Hello from upstream</h1></body></html>";

async fn upstream_handler(
    mut req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.uri().path() == "/ws" {
        let key = req.headers().get("sec-websocket-key").cloned();
        let accept = key
            .map(|k| tokio_tungstenite::tungstenite::handshake::derive_accept_key(k.as_bytes()))
            .unwrap_or_default();
        let on = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(up) = on.await {
                let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                    TokioIo::new(up),
                    tokio_tungstenite::tungstenite::protocol::Role::Server,
                    None,
                )
                .await;
                let (mut tx, mut rx) = ws.split();
                while let Some(Ok(m)) = rx.next().await {
                    if m.is_text() && tx.send(m).await.is_err() {
                        break;
                    }
                }
            }
        });
        return Ok(Response::builder()
            .status(101)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", accept)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    if req.uri().path() == "/robots.txt" {
        return Ok(Response::builder()
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from_static(
                b"User-agent: Googlebot\nAllow: /\n",
            )))
            .unwrap());
    }
    let seen_bot = req
        .headers()
        .get("x-vexil-bot")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let real_ip = req
        .headers()
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    Ok(Response::builder()
        .header("content-type", "text/html; charset=utf-8")
        .header("x-seen-bot", seen_bot)
        .header("x-seen-real-ip", real_ip)
        .body(Full::new(Bytes::from_static(PAGE.as_bytes())))
        .unwrap())
}

async fn spawn_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), service_fn(upstream_handler))
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

struct Harness {
    proxy: SocketAddr,
    admin: SocketAddr,
    _v: Arc<vexil::Vexil>,
}

impl Harness {
    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.proxy, path)
    }
}

fn base_config(upstream: SocketAddr) -> Config {
    let mut cfg: Config = toml::from_str(&Config::starter_toml(
        "test-secret-test-secret-test-secret-123",
        "admintoken",
    ))
    .unwrap();
    cfg.server.upstream_url = format!("http://{upstream}");
    cfg.server.public_https = false;
    cfg.server.trusted_proxies = vec!["127.0.0.1".parse().unwrap()];
    cfg.protection.labyrinth_tarpit_delay_ms = 1;
    cfg.protection.pow_difficulty = 8;
    cfg.protection.pow_max_difficulty = 12;
    cfg
}

async fn start(cfg: Config) -> Harness {
    let v = Arc::new(vexil::Vexil::new(cfg).unwrap());
    let pl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (proxy, admin) = (pl.local_addr().unwrap(), al.local_addr().unwrap());
    tokio::spawn(vexil::server::serve_proxy(v.clone(), pl));
    tokio::spawn(vexil::server::serve_admin(v.clone(), al));
    Harness {
        proxy,
        admin,
        _v: v,
    }
}

async fn harness() -> Harness {
    let up = spawn_upstream().await;
    start(base_config(up)).await
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn browser(c: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
    c.get(url)
        .header("user-agent", CHROME)
        .header(
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .header("accept-language", "en-US,en;q=0.9")
        .header("accept-encoding", "gzip, deflate, br")
}

/// Solve the challenge contained in a challenge page, return the clearance cookie.
async fn solve_page(
    c: &reqwest::Client,
    h: &Harness,
    html: &str,
    ua: &str,
    xff: Option<&str>,
) -> String {
    let token = html
        .split("var TOKEN = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let diff: u8 = html
        .split("DIFFICULTY = ")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let nonce = pow::solve(&token, diff);
    let mut rb = c
        .post(h.url("/.vexil/verify"))
        .header("user-agent", ua)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("token={token}&nonce={nonce}"));
    if let Some(x) = xff {
        rb = rb.header("x-forwarded-for", x);
    }
    let r = rb.send().await.unwrap();
    assert_eq!(r.status(), 204);
    let set = r
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    set.split(';').next().unwrap().to_string()
}

#[tokio::test]
async fn real_browser_passes_with_canary() {
    let h = harness().await;
    let c = client();
    let r = browser(&c, &h.url("/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().get("x-seen-real-ip").unwrap(), "127.0.0.1");
    let body = r.text().await.unwrap();
    assert!(body.contains("Hello from upstream"));
    assert!(
        body.contains("href=\"/_vx/"),
        "canary link injected: {body}"
    );
    assert!(body.trim_end().ends_with("</body></html>"));
}

#[tokio::test]
async fn curl_is_challenged_then_cleared() {
    let h = harness().await;
    let c = client();
    let ua = "curl/8.5.0";
    let r = c
        .get(h.url("/article"))
        .header("user-agent", ua)
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let html = r.text().await.unwrap();
    assert!(html.contains("checking your browser"));
    let cookie = solve_page(&c, &h, &html, ua, None).await;
    let r = c
        .get(h.url("/article"))
        .header("user-agent", ua)
        .header("accept", "text/html")
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    // The token is single-use.
}

#[tokio::test]
async fn shared_cookie_is_revoked() {
    let h = harness().await;
    let c = client();
    let ua = "python-requests/2.31";
    let first = c
        .get(h.url("/"))
        .header("user-agent", ua)
        .header("accept", "text/html")
        .header("x-forwarded-for", "198.51.100.7")
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 403);
    let html = first.text().await.unwrap();
    let cookie = solve_page(&c, &h, &html, ua, Some("198.51.100.7")).await;
    let mut statuses = vec![];
    for net in [
        "198.51.100.9",
        "203.0.113.5",
        "192.0.2.10",
        "100.64.1.1",
        "100.65.1.1",
    ] {
        let r = c
            .get(h.url("/"))
            .header("user-agent", ua)
            .header("accept", "text/html")
            .header("cookie", &cookie)
            .header("x-forwarded-for", net)
            .send()
            .await
            .unwrap();
        statuses.push(r.headers().contains_key("x-seen-real-ip"));
    }
    // Same /24 and up to 3 networks reach the site, then the cookie is revoked.
    assert_eq!(statuses, vec![true, true, true, false, false]);
}

#[tokio::test]
async fn honeypot_marks_client() {
    let h = harness().await;
    let c = client();
    let body = browser(&c, &h.url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let href = body
        .split("href=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let r = c
        .get(h.url(&href))
        .header("user-agent", CHROME)
        .header("x-forwarded-for", "203.0.113.50")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers().get("x-robots-tag").unwrap(),
        "noindex, nofollow"
    );
    let maze = r.text().await.unwrap();
    assert!(maze.contains("/_vx/"));
    // That client is now challenged even with perfect browser headers.
    let r = browser(&c, &h.url("/"))
        .header("x-forwarded-for", "203.0.113.50")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    // Others are unaffected.
    let r = browser(&c, &h.url("/"))
        .header("x-forwarded-for", "203.0.113.51")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn robots_txt_protects_every_group() {
    let h = harness().await;
    let txt = client()
        .get(h.url("/robots.txt"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        txt.contains("User-agent: Googlebot\nDisallow: /_vx/"),
        "{txt}"
    );
    assert!(txt.contains("User-agent: *\nDisallow: /_vx/"), "{txt}");
}

fn signed_bot_config(up: SocketAddr, category: &str) -> (Config, [u8; 32]) {
    let kp = botauth::generate_keypair();
    let secret = botauth::decode_secret(&kp.secret_b64).unwrap();
    let x = match &kp.jwk {
        web_bot_auth::keyring::Thumbprintable::OKP { x, .. } => x.clone(),
        _ => unreachable!(),
    };
    let mut cfg = base_config(up);
    cfg.bots.push(BotConfig {
        name: "TestAgent".into(),
        category: category.into(),
        directory: None,
        jwks_file: None,
        ed25519_keys: vec![x],
    });
    (cfg, secret)
}

#[tokio::test]
async fn web_bot_auth_verified_spoofed_and_denied() {
    let up = spawn_upstream().await;
    let (cfg, secret) = signed_bot_config(up, "ai_assistant");
    let h = start(cfg).await;
    let c = client();
    let authority = h.proxy.to_string();

    // Valid signature → allowed, identity passed upstream.
    let s = botauth::sign(&secret, &authority, None, Duration::from_secs(60)).unwrap();
    let r = c
        .get(h.url("/doc"))
        .header("user-agent", "TestAgent/1.0")
        .header("signature-input", &s.signature_input)
        .header("signature", &s.signature)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().get("x-seen-bot").unwrap(), "TestAgent");

    // Replaying the exact same signature → rejected.
    let r = c
        .get(h.url("/doc"))
        .header("user-agent", "TestAgent/1.0")
        .header("signature-input", &s.signature_input)
        .header("signature", &s.signature)
        .send()
        .await
        .unwrap();
    assert!(
        !r.headers().contains_key("x-seen-real-ip"),
        "replay must not reach upstream"
    );
    assert_eq!(
        r.headers().get("x-robots-tag").map(|v| v.to_str().unwrap()),
        Some("noindex, nofollow")
    );

    // Signature made for another host → spoofed → labyrinth.
    let s2 = botauth::sign(&secret, "victim.example", None, Duration::from_secs(60)).unwrap();
    let r = c
        .get(h.url("/doc"))
        .header("signature-input", &s2.signature_input)
        .header("signature", &s2.signature)
        .send()
        .await
        .unwrap();
    let body = r.text().await.unwrap();
    assert!(!body.contains("Hello from upstream"));
    assert!(body.contains("noindex"));

    // Training crawler category → denied by policy.
    let up = spawn_upstream().await;
    let (cfg, secret) = signed_bot_config(up, "ai_training");
    let h = start(cfg).await;
    let s = botauth::sign(&secret, &h.proxy.to_string(), None, Duration::from_secs(60)).unwrap();
    let r = c
        .get(h.url("/"))
        .header("signature-input", &s.signature_input)
        .header("signature", &s.signature)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

#[tokio::test]
async fn fake_googlebot_and_unsigned_ai_agents() {
    let h = harness().await;
    let c = client();
    let r = c
        .get(h.url("/"))
        .header(
            "user-agent",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        )
        .send()
        .await
        .unwrap();
    let body = r.text().await.unwrap();
    assert!(
        !body.contains("Hello from upstream"),
        "fake Googlebot must not reach upstream"
    );
    let r = c.get(h.url("/")).header("user-agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)").send().await.unwrap();
    assert_eq!(r.status(), 403);
}

#[tokio::test]
async fn upstream_down_is_502() {
    let dead = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap(); // dropped → closed
    let h = start(base_config(dead)).await;
    let r = browser(&client(), &h.url("/")).send().await.unwrap();
    assert_eq!(r.status(), 502);
}

#[tokio::test]
async fn admin_api_and_overrides() {
    let h = harness().await;
    let c = client();
    let admin = format!("http://{}", h.admin);
    assert_eq!(
        c.get(format!("{admin}/api/stats"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        c.get(format!("{admin}/api/stats"))
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let dash = c
        .get(format!("{admin}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash.contains("Vexil"));

    let r = c
        .post(format!("{admin}/api/rules/override"))
        .bearer_auth("admintoken")
        .json(&serde_json::json!({"ip": "192.0.2.77", "action": "deny", "ttl_secs": 60}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = browser(&c, &h.url("/"))
        .header("x-forwarded-for", "192.0.2.77")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let stats: serde_json::Value = c
        .get(format!("{admin}/api/stats"))
        .bearer_auth("admintoken")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(stats["requests"].as_u64().unwrap() >= 1);
    assert!(stats["denied"].as_u64().unwrap() >= 1);
    let events: serde_json::Value = c
        .get(format!("{admin}/api/events?flagged=1"))
        .bearer_auth("admintoken")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        events
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["ip"] == "192.0.2.77")
    );
}

#[tokio::test]
async fn forged_internal_headers_are_stripped() {
    let h = harness().await;
    let r = browser(&client(), &h.url("/"))
        .header("x-vexil-bot", "Googlebot")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers().get("x-seen-bot").unwrap(), "");
}

#[tokio::test]
async fn websocket_passthrough() {
    let h = harness().await;
    let url = format!("ws://{}/ws", h.proxy);
    let mut req =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(url)
            .unwrap();
    req.headers_mut()
        .insert("user-agent", CHROME.parse().unwrap());
    req.headers_mut()
        .insert("accept-language", "en".parse().unwrap());
    req.headers_mut()
        .insert("accept-encoding", "gzip".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    ws.send(tokio_tungstenite::tungstenite::Message::text("ping"))
        .await
        .unwrap();
    let echo = ws.next().await.unwrap().unwrap();
    assert_eq!(echo.into_text().unwrap().as_str(), "ping");
}

#[tokio::test]
async fn tarpit_is_slow_and_bounded() {
    let up = spawn_upstream().await;
    let mut cfg = base_config(up);
    cfg.protection.labyrinth_tarpit_delay_ms = 20;
    let h = start(cfg).await;
    let t = Instant::now();
    let body = client()
        .get(h.url("/_vx/abc/def"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let per_chunk = t.elapsed().as_millis() as usize / (body.len() / 64).max(1);
    assert!(per_chunk >= 15, "tarpit too fast: {per_chunk}ms/chunk");
}

#[tokio::test]
async fn observe_mode_never_blocks() {
    let up = spawn_upstream().await;
    let mut cfg = base_config(up);
    cfg.protection.mode = vexil::config::Mode::Observe;
    let h = start(cfg).await;
    let r = client()
        .get(h.url("/"))
        .header("user-agent", "curl/8")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}
