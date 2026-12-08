//! Admin listener: embedded dashboard and a small JSON API (bearer token).

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::botauth::unix_now;
use crate::config::Action;
use crate::engine::{Body, Vexil, full};

const DASHBOARD: &str = include_str!("../assets/dashboard.html");

fn json(status: StatusCode, v: serde_json::Value) -> Response<Body> {
    let mut r = Response::new(full(v.to_string()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn authorized(v: &Vexil, req: &Request<Incoming>) -> bool {
    let token = &v.cfg.server.admin_token;
    if token.is_empty() {
        return false;
    }
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("");
    given.as_bytes().ct_eq(token.as_bytes()).into()
}

#[derive(Deserialize)]
struct OverrideReq {
    ip: IpAddr,
    /// allow | deny | challenge | labyrinth | clear
    action: String,
    #[serde(default)]
    ttl_secs: u64,
}

fn query_param<'a>(q: &'a str, key: &str) -> Option<&'a str> {
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

pub async fn handle(v: Arc<Vexil>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    let path = req.uri().path().to_owned();
    if req.method() == Method::GET && (path == "/" || path == "/index.html") {
        let mut r = Response::new(full(DASHBOARD));
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        h.insert(
            "content-security-policy",
            HeaderValue::from_static("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'"),
        );
        h.insert("x-frame-options", HeaderValue::from_static("DENY"));
        return Ok(r);
    }
    if !path.starts_with("/api/") {
        return Ok(json(
            StatusCode::NOT_FOUND,
            serde_json::json!({"error": "not found"}),
        ));
    }
    if v.cfg.server.admin_token.is_empty() {
        return Ok(json(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "admin_token not configured"}),
        ));
    }
    if !authorized(&v, &req) {
        return Ok(json(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "unauthorized"}),
        ));
    }
    let query = req.uri().query().unwrap_or("").to_owned();
    let resp = match (req.method().clone(), path.as_str()) {
        (Method::GET, "/api/stats") => json(StatusCode::OK, v.stats.snapshot(v.runtime_stats())),
        (Method::GET, "/api/events") => {
            let limit = query_param(&query, "limit")
                .and_then(|l| l.parse().ok())
                .unwrap_or(100usize)
                .min(2000);
            let flagged = query_param(&query, "flagged")
                .map(|f| f == "1" || f == "true")
                .unwrap_or(false);
            json(
                StatusCode::OK,
                serde_json::to_value(v.stats.recent(limit, flagged)).unwrap_or_default(),
            )
        }
        (Method::GET, "/api/rules") => {
            let rules: Vec<serde_json::Value> = v
                .stats
                .overrides
                .iter()
                .map(|e| serde_json::json!({"ip": e.key().to_string(), "action": e.value().0, "expires": e.value().1}))
                .collect();
            json(StatusCode::OK, serde_json::json!(rules))
        }
        (Method::POST, "/api/rules/override") => {
            let body = match Limited::new(req.into_body(), 4096).collect().await {
                Ok(b) => b.to_bytes(),
                Err(_) => {
                    return Ok(json(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        serde_json::json!({"error": "too large"}),
                    ));
                }
            };
            match serde_json::from_slice::<OverrideReq>(&body) {
                Ok(o) => {
                    let exp = if o.ttl_secs == 0 {
                        0
                    } else {
                        unix_now() + o.ttl_secs as i64
                    };
                    let action = match o.action.as_str() {
                        "allow" => Some(Action::Allow),
                        "deny" => Some(Action::Deny),
                        "challenge" => Some(Action::Challenge),
                        "labyrinth" => Some(Action::Labyrinth),
                        "clear" => None,
                        _ => {
                            return Ok(json(
                                StatusCode::BAD_REQUEST,
                                serde_json::json!({"error": "unknown action"}),
                            ));
                        }
                    };
                    match action {
                        Some(a) => {
                            v.stats.overrides.insert(o.ip, (a, exp));
                        }
                        None => {
                            v.stats.overrides.remove(&o.ip);
                            v.stats.traps.remove(&o.ip);
                        }
                    }
                    tracing::info!(ip = %o.ip, action = %o.action, "admin override");
                    json(StatusCode::OK, serde_json::json!({"ok": true}))
                }
                Err(e) => json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": e.to_string()}),
                ),
            }
        }
        _ => json(
            StatusCode::NOT_FOUND,
            serde_json::json!({"error": "not found"}),
        ),
    };
    Ok(resp)
}
