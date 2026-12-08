//! Request pipeline: decide, then allow / challenge / deny / labyrinth.

use std::convert::Infallible;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};

use crate::botauth::{BotAuth, BotAuthOutcome};
use crate::canary;
use crate::config::{Action, Config, Mode};
use crate::error::{BoxError, VexilError};
use crate::labyrinth::Labyrinth;
use crate::net;
use crate::pow::{self, CookieCheck, Pow};
use crate::rdns::{DnsVerdict, RdnsVerifier};
use crate::signals::{self, Behavior, Risk};
use crate::stats::{Event, Stats};

pub type Body = http_body_util::combinators::BoxBody<Bytes, BoxError>;

pub const VERIFY_PATH: &str = "/.vexil/verify";

pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|never| match never {}).boxed()
}
fn stream_body(s: tokio_stream::wrappers::ReceiverStream<Result<Bytes, std::io::Error>>) -> Body {
    BodyExt::boxed(StreamBody::new(
        s.map(|r| r.map(Frame::data).map_err(BoxError::from)),
    ))
}

/// Outcome of the decision stage.
#[derive(Debug, Clone)]
pub struct Decision {
    pub action: Action,
    pub risk: Risk,
    pub bot: Option<String>,
    pub difficulty: u8,
}

impl Decision {
    fn fixed(action: Action, risk: Risk, bot: Option<String>) -> Self {
        Self {
            action,
            risk,
            bot,
            difficulty: 0,
        }
    }
}

pub struct Vexil {
    pub cfg: Config,
    upstream_authority: String,
    client: Client<HttpConnector, Body>,
    pub botauth: BotAuth,
    pub pow: Pow,
    pub labyrinth: Labyrinth,
    pub rdns: RdnsVerifier,
    pub behavior: Behavior,
    pub stats: Stats,
    canary_link: String,
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop_by_hop(h: &mut HeaderMap, keep_upgrade: bool) {
    let listed: Vec<String> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| {
            v.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect();
    for name in listed
        .iter()
        .map(String::as_str)
        .chain(HOP_BY_HOP.iter().copied())
    {
        if keep_upgrade && (name == "upgrade" || name == "connection") {
            continue;
        }
        h.remove(name);
    }
}

fn is_upgrade(h: &HeaderMap) -> bool {
    h.get(header::UPGRADE).is_some()
        && h.get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.to_ascii_lowercase().contains("upgrade"))
}

fn cookie_value<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for v in h.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for pair in s.split(';') {
            if let Some((k, val)) = pair.trim().split_once('=')
                && k == name
            {
                return Some(val);
            }
        }
    }
    None
}

fn path_hash(path: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    path.split('?').next().unwrap_or(path).hash(&mut h);
    h.finish()
}

fn hv(s: &str) -> HeaderValue {
    HeaderValue::from_str(s).unwrap_or_else(|_| HeaderValue::from_static("-"))
}

fn simple(status: StatusCode, ctype: &'static str, body: impl Into<Bytes>) -> Response<Body> {
    let mut r = Response::new(full(body));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Per-request context computed once.
pub(crate) struct Ctx {
    peer: SocketAddr,
    ip: IpAddr,
    prefix: String,
    host: String,
    path_and_query: String,
    ua: String,
    navigation: bool,
}

impl Vexil {
    pub fn new(cfg: Config) -> Result<Self, VexilError> {
        cfg.validate()?;
        let upstream: hyper::Uri = cfg
            .server
            .upstream_url
            .parse()
            .map_err(|e| VexilError::Config(format!("upstream_url: {e}")))?;
        let upstream_authority = upstream
            .authority()
            .map(|a| a.to_string())
            .ok_or_else(|| VexilError::Config("upstream_url has no host".into()))?;
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(5)));
        connector.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .build(connector);
        let p = &cfg.protection;
        let labyrinth = Labyrinth::new(
            &cfg.server.secret,
            &p.labyrinth_prefix,
            Duration::from_millis(p.labyrinth_tarpit_delay_ms),
            p.labyrinth_max_concurrent,
        );
        let canary_link = canary::link_html(&labyrinth.entrance());
        let botauth = BotAuth::new(p.reject_replayed_nonces);
        botauth.load_static(&cfg.bots)?;
        Ok(Self {
            pow: Pow::new(&cfg.server.secret),
            labyrinth,
            botauth,
            rdns: RdnsVerifier::new(),
            behavior: Behavior::default(),
            stats: Stats::default(),
            upstream_authority,
            client,
            canary_link,
            cfg,
        })
    }

    fn enforcing(&self) -> bool {
        self.cfg.protection.mode != Mode::Observe
    }

    pub async fn handle(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<Body>, Infallible> {
        let t0 = Instant::now();
        let h = req.headers();
        let ip = net::client_ip(peer, h, &self.cfg.server.trusted_proxies);
        let host = h
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .or_else(|| req.uri().authority().map(|a| a.to_string()))
            .unwrap_or_default();
        let ctx = Ctx {
            peer,
            ip,
            prefix: net::network_prefix(ip),
            host,
            path_and_query: req
                .uri()
                .path_and_query()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_else(|| "/".into()),
            ua: h
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned(),
            navigation: signals::is_navigation(req.method(), h),
        };
        let path = req.uri().path().to_owned();

        // Internal endpoints.
        if path == VERIFY_PATH && req.method() == Method::POST {
            return Ok(self.verify_challenge(req, &ctx).await);
        }
        if self.labyrinth.is_labyrinth_path(&path) {
            self.stats.mark_trap(ip, self.cfg.protection.trap_ttl_secs);
            let mut risk = Risk::default();
            risk.add(100, "requested a robots.txt-disallowed honeypot path");
            let d = Decision::fixed(Action::Labyrinth, risk, None);
            self.log(&ctx, req.method(), &path, &d, true, t0);
            return Ok(self.serve_labyrinth(&path));
        }
        if path == "/robots.txt" && req.method() == Method::GET {
            return Ok(self.robots(req, &ctx).await);
        }

        let d = self.decide(&req, &ctx).await;
        let enforce = self.enforcing();
        self.log(&ctx, req.method(), &path, &d, enforce, t0);
        let action = if enforce { d.action } else { Action::Allow };

        let resp = match action {
            Action::Allow => self.forward(req, &ctx, &d).await,
            Action::Challenge if ctx.navigation => self.challenge(&ctx, &d),
            Action::Challenge => simple(
                StatusCode::FORBIDDEN,
                "text/plain; charset=utf-8",
                "Verification required. Reload the page in a browser.\n",
            ),
            Action::Deny => self.deny(&d),
            Action::Labyrinth if req.method() == Method::GET || req.method() == Method::HEAD => {
                self.serve_labyrinth(&path)
            }
            Action::Labyrinth => simple(
                StatusCode::FORBIDDEN,
                "text/plain; charset=utf-8",
                "Forbidden\n",
            ),
        };
        Ok(resp)
    }

    /// The scoring algorithm. Order matters: cryptographic proof first, then
    /// verifiable claims, then statistical signals.
    pub(crate) async fn decide(&self, req: &Request<Incoming>, ctx: &Ctx) -> Decision {
        let h = req.headers();
        let p = &self.cfg.protection;
        let policy = &self.cfg.ai_policy;
        let mut risk = Risk::default();
        let path = req.uri().path();

        if let Some(a) = self.stats.override_for(ctx.ip) {
            risk.note("admin override");
            return Decision::fixed(a, risk, None);
        }
        if p.bypass_paths.iter().any(|b| path.starts_with(b.as_str())) {
            risk.note("bypass path");
            return Decision::fixed(Action::Allow, risk, None);
        }

        // 1. Web Bot Auth — cryptographic identity.
        let scheme = if self.cfg.server.public_https {
            "https"
        } else {
            "http"
        };
        match self.botauth.check(
            h,
            &ctx.host,
            scheme,
            req.method().as_str(),
            &ctx.path_and_query,
        ) {
            BotAuthOutcome::Verified(id) => {
                self.stats.inc_verified();
                risk.note(format!(
                    "web-bot-auth verified: {} ({})",
                    id.name, id.category
                ));
                return Decision::fixed(policy.verified_action(&id.category), risk, Some(id.name));
            }
            BotAuthOutcome::Invalid(why) => {
                self.stats.inc_spoofed();
                risk.add(100, format!("invalid web-bot-auth signature: {why}"));
                return Decision::fixed(policy.spoofed, risk, None);
            }
            BotAuthOutcome::UnknownKey(k) => risk.add(10, format!("signed with unknown key {k}")),
            BotAuthOutcome::Unsigned => {}
        }

        let ua_l = ctx.ua.to_ascii_lowercase();

        // 2. Search engines — forward-confirmed reverse DNS.
        if let Some((name, suffixes)) = signals::declared_search_engine(&ua_l) {
            match self.rdns.verify(ctx.ip, name, suffixes).await {
                DnsVerdict::Verified => {
                    self.stats.inc_verified();
                    risk.note(format!("{name} verified by reverse DNS"));
                    return Decision::fixed(policy.search_engines, risk, Some(name.to_string()));
                }
                DnsVerdict::Spoofed => {
                    self.stats.inc_spoofed();
                    risk.add(100, format!("claims {name} but reverse DNS disagrees"));
                    return Decision::fixed(policy.spoofed, risk, Some(format!("fake {name}")));
                }
                DnsVerdict::Unknown => risk.add(40, format!("{name} claim unverifiable (DNS)")),
            }
        }

        // 3. Self-declared AI agents without a signature.
        if let Some(b) = signals::declared_ai_agent(&ua_l) {
            risk.note(format!(
                "self-declared {} ({}), unsigned",
                b.name, b.category
            ));
            return Decision::fixed(
                policy.unverified_action(b.category),
                risk,
                Some(b.name.to_string()),
            );
        }

        // 4. Honeypot memory.
        if self.stats.is_trapped(ctx.ip) {
            risk.add(70, "previously followed a honeypot link");
        }

        // 5. Header consistency.
        signals::header_signals(
            req.method(),
            req.version(),
            h,
            self.cfg.server.public_https,
            &mut risk,
        );

        // 6. Behaviour.
        let asset = signals::looks_like_asset(&ctx.path_and_query, h);
        let snap = self.behavior.record(ctx.ip, path_hash(path), !asset);
        signals::behavior_signals(snap, p.rate_limit_per_min, &mut risk);

        // 7. Clearance cookie.
        let cleared = match self.pow.check_cookie(
            cookie_value(h, pow::COOKIE_NAME),
            &ctx.prefix,
            &ctx.ua,
            p.cookie_max_networks,
        ) {
            CookieCheck::Valid => true,
            CookieCheck::Shared => {
                self.stats.inc_shared();
                risk.add(60, "clearance cookie reused across networks (revoked)");
                false
            }
            CookieCheck::Invalid(w) => {
                risk.note(format!("clearance rejected: {w}"));
                false
            }
            CookieCheck::Missing => false,
        };

        let (ct, lt) = self.cfg.thresholds();
        let challenge_all = p.challenge_all || p.mode == Mode::Strict;
        let action = if risk.score >= lt {
            Action::Labyrinth
        } else if cleared {
            Action::Allow
        } else if risk.score >= ct || (challenge_all && ctx.navigation) {
            Action::Challenge
        } else {
            Action::Allow
        };
        let difficulty = Pow::difficulty(p.pow_difficulty, p.pow_max_difficulty, risk.score, ct);
        Decision {
            action,
            risk,
            bot: None,
            difficulty,
        }
    }

    fn log(
        &self,
        ctx: &Ctx,
        method: &Method,
        path: &str,
        d: &Decision,
        enforced: bool,
        t0: Instant,
    ) {
        let micros = t0.elapsed().as_micros() as u64;
        let ev = Event {
            ts: crate::botauth::unix_now(),
            ip: ctx.ip.to_string(),
            method: method.to_string(),
            path: path.chars().take(200).collect(),
            user_agent: ctx.ua.chars().take(200).collect(),
            action: d.action,
            enforced,
            score: d.risk.score,
            bot: d.bot.clone(),
            reasons: d.risk.reasons.clone(),
        };
        if d.action != Action::Allow || d.risk.score > 0 {
            tracing::info!(ip = %ctx.ip, path, action = ?d.action, score = d.risk.score, reasons = ?d.risk.reasons, "decision");
        }
        self.stats.record(ev, micros);
    }

    fn challenge(&self, ctx: &Ctx, d: &Decision) -> Response<Body> {
        let token = self.pow.issue(&ctx.prefix, &ctx.ua, d.difficulty);
        let page = pow::challenge_page(
            &token,
            d.difficulty,
            &ctx.path_and_query,
            &format!("difficulty {}", d.difficulty),
        );
        let mut r = simple(StatusCode::FORBIDDEN, "text/html; charset=utf-8", page);
        r.headers_mut().insert(
            "x-robots-tag",
            HeaderValue::from_static("noindex, nofollow"),
        );
        r
    }

    fn deny(&self, d: &Decision) -> Response<Body> {
        let msg = match &d.bot {
            Some(b) => format!(
                "{b} is not permitted on this site by the site's AI policy. See /robots.txt.\n"
            ),
            None => "Access denied.\n".to_string(),
        };
        simple(StatusCode::FORBIDDEN, "text/plain; charset=utf-8", msg)
    }

    fn serve_labyrinth(&self, path: &str) -> Response<Body> {
        let body = match self.labyrinth.stream(path) {
            Some(s) => stream_body(s),
            None => full(self.labyrinth.page_chunks(path).concat()), // tarpit full: answer fast
        };
        let mut r = Response::new(body);
        let hd = r.headers_mut();
        hd.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        hd.insert(
            "x-robots-tag",
            HeaderValue::from_static("noindex, nofollow"),
        );
        hd.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    }

    async fn verify_challenge(&self, req: Request<Incoming>, ctx: &Ctx) -> Response<Body> {
        let body = match Limited::new(req.into_body(), 2048).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return simple(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "too large\n"),
        };
        let mut token = None;
        let mut nonce = None;
        for (k, v) in url_form(&body) {
            match k.as_str() {
                "token" => token = Some(v),
                "nonce" => nonce = Some(v),
                _ => {}
            }
        }
        let (Some(token), Some(nonce)) = (token, nonce) else {
            self.stats.inc_failed();
            return simple(StatusCode::BAD_REQUEST, "text/plain", "missing fields\n");
        };
        match self.pow.redeem(&token, &nonce, &ctx.prefix, &ctx.ua) {
            Ok(_) => {
                self.stats.inc_solved();
                let ttl = Duration::from_secs(self.cfg.protection.clearance_ttl_secs);
                let cookie = self.pow.mint_cookie(&ctx.prefix, &ctx.ua, ttl);
                let secure = if self.cfg.server.public_https {
                    "; Secure"
                } else {
                    ""
                };
                let set = format!(
                    "{}={cookie}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
                    pow::COOKIE_NAME,
                    ttl.as_secs()
                );
                let mut r = simple(StatusCode::NO_CONTENT, "text/plain", Bytes::new());
                r.headers_mut().insert(header::SET_COOKIE, hv(&set));
                r
            }
            Err(why) => {
                self.stats.inc_failed();
                tracing::info!(ip = %ctx.ip, why, "challenge rejected");
                simple(StatusCode::FORBIDDEN, "text/plain", format!("{why}\n"))
            }
        }
    }

    async fn robots(&self, req: Request<Incoming>, ctx: &Ctx) -> Response<Body> {
        let mut d = Decision::fixed(Action::Allow, Risk::default(), None);
        d.risk.note("robots.txt");
        let upstream = self.forward_raw(req, ctx, &d, false).await;
        let original = match upstream {
            Ok(resp) if resp.status() == StatusCode::OK => {
                match Limited::new(resp.into_body(), 512 * 1024).collect().await {
                    Ok(b) => String::from_utf8_lossy(&b.to_bytes()).into_owned(),
                    Err(_) => String::new(),
                }
            }
            _ => String::new(),
        };
        let text = canary::augment_robots(&original, self.labyrinth.prefix());
        let mut r = simple(StatusCode::OK, "text/plain; charset=utf-8", text);
        r.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=300"),
        );
        r
    }

    async fn forward(&self, req: Request<Incoming>, ctx: &Ctx, d: &Decision) -> Response<Body> {
        let inject = self.cfg.protection.canary_enabled && ctx.navigation && d.bot.is_none();
        match self.forward_raw(req, ctx, d, inject).await {
            Ok(resp) => {
                let html = resp
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.starts_with("text/html"))
                    .unwrap_or(false);
                let plain = resp.headers().get(header::CONTENT_ENCODING).is_none();
                let (mut parts, body) = resp.into_parts();
                if inject && html && plain && parts.status == StatusCode::OK {
                    parts.headers.remove(header::CONTENT_LENGTH);
                    Response::from_parts(
                        parts,
                        stream_body(canary::inject(body, self.canary_link.clone())),
                    )
                } else {
                    Response::from_parts(parts, body.map_err(BoxError::from).boxed())
                }
            }
            Err(r) => r,
        }
    }

    /// Proxy to upstream. On success returns the upstream response (hop-by-hop
    /// headers removed); on failure an error response ready to send.
    async fn forward_raw(
        &self,
        mut req: Request<Incoming>,
        ctx: &Ctx,
        d: &Decision,
        want_identity: bool,
    ) -> Result<Response<Incoming>, Response<Body>> {
        let upgrade = is_upgrade(req.headers());
        if let Some(len) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && len > self.cfg.server.max_body_bytes
        {
            return Err(simple(
                StatusCode::PAYLOAD_TOO_LARGE,
                "text/plain",
                "Payload too large\n",
            ));
        }
        let client_upgrade = if upgrade {
            Some(hyper::upgrade::on(&mut req))
        } else {
            None
        };
        let (mut parts, body) = req.into_parts();
        let trusted_peer = self.cfg.server.trusted_proxies.contains(&ctx.peer.ip());
        let prior_xff = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        strip_hop_by_hop(&mut parts.headers, upgrade);
        if upgrade {
            parts
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        }
        // Never let clients forge Vexil's own headers.
        let forged: Vec<HeaderName> = parts
            .headers
            .keys()
            .filter(|k| k.as_str().starts_with("x-vexil-"))
            .cloned()
            .collect();
        for k in forged {
            parts.headers.remove(k);
        }
        let xff = match (trusted_peer, prior_xff) {
            (true, Some(prev)) => format!("{prev}, {}", ctx.peer.ip()),
            _ => ctx.ip.to_string(),
        };
        parts.headers.insert("x-forwarded-for", hv(&xff));
        parts.headers.insert("x-real-ip", hv(&ctx.ip.to_string()));
        parts.headers.insert(
            "x-forwarded-proto",
            HeaderValue::from_static(if self.cfg.server.public_https {
                "https"
            } else {
                "http"
            }),
        );
        if !ctx.host.is_empty() {
            parts.headers.insert("x-forwarded-host", hv(&ctx.host));
        }
        parts
            .headers
            .insert("x-vexil-score", hv(&d.risk.score.to_string()));
        if let Some(b) = &d.bot {
            parts.headers.insert("x-vexil-bot", hv(b));
        }
        if want_identity && self.cfg.protection.canary_force_identity {
            parts.headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
        let uri = format!("http://{}{}", self.upstream_authority, ctx.path_and_query);
        parts.uri = match uri.parse() {
            Ok(u) => u,
            Err(_) => {
                return Err(simple(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    "Bad request\n",
                ));
            }
        };
        parts.version = hyper::Version::HTTP_11;
        let body: Body = Limited::new(body, self.cfg.server.max_body_bytes as usize).boxed();
        let upstream_req = Request::from_parts(parts, body);

        let timeout = Duration::from_secs(self.cfg.server.upstream_timeout_secs);
        let mut resp = match tokio::time::timeout(timeout, self.client.request(upstream_req)).await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                self.stats.inc_upstream_error();
                tracing::warn!("upstream error: {e}");
                return Err(simple(
                    StatusCode::BAD_GATEWAY,
                    "text/plain",
                    "Bad gateway\n",
                ));
            }
            Err(_) => {
                self.stats.inc_upstream_error();
                return Err(simple(
                    StatusCode::GATEWAY_TIMEOUT,
                    "text/plain",
                    "Gateway timeout\n",
                ));
            }
        };

        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_up) = client_upgrade {
                let upstream_up = hyper::upgrade::on(&mut resp);
                tokio::spawn(async move {
                    match (client_up.await, upstream_up.await) {
                        (Ok(c), Ok(u)) => {
                            let mut c = TokioIo::new(c);
                            let mut u = TokioIo::new(u);
                            let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                        }
                        (a, b) => tracing::debug!("upgrade failed: {:?} / {:?}", a.err(), b.err()),
                    }
                });
            }
            return Ok(resp);
        }
        strip_hop_by_hop(resp.headers_mut(), false);
        Ok(resp)
    }

    /// Background maintenance.
    pub fn gc(&self) {
        self.behavior.gc();
        self.pow.gc();
        self.stats.gc();
    }

    pub fn runtime_stats(&self) -> serde_json::Value {
        serde_json::json!({
            "tracked_clients": self.behavior.tracked(),
            "tarpits_open": self.labyrinth.in_use(),
            "bot_keys": self.botauth.key_count(),
            "mode": format!("{:?}", self.cfg.protection.mode).to_lowercase(),
        })
    }
}

/// Minimal `application/x-www-form-urlencoded` parser.
fn url_form(body: &[u8]) -> Vec<(String, String)> {
    fn dec(s: &str) -> String {
        let s = s.replace('+', " ");
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|x| u8::from_str_radix(x, 16).ok())
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (dec(k), dec(v)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_decoding() {
        let f = url_form(b"token=a%2Eb&nonce=12+3");
        assert_eq!(
            f,
            vec![
                ("token".into(), "a.b".into()),
                ("nonce".into(), "12 3".into())
            ]
        );
    }

    #[test]
    fn hop_by_hop() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-secret"),
        );
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("x-keep", HeaderValue::from_static("1"));
        strip_hop_by_hop(&mut h, false);
        assert!(h.get("x-secret").is_none() && h.get("x-keep").is_some());
    }
}
