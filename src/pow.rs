//! Adaptive proof-of-work and clearance cookies.
//!
//! * The challenge is stateless: an HMAC-signed token binding the client's
//!   network prefix, a User-Agent hash, an issue time and the difficulty.
//! * Each token can be redeemed once.
//! * The clearance cookie is bound to the same network prefix and User-Agent.
//!   If one cookie id shows up from too many networks it was shared across a
//!   proxy pool and is revoked — solving one challenge no longer buys access
//!   for a whole botnet.

use std::collections::HashSet;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::botauth::unix_now;

type HmacSha256 = Hmac<Sha256>;

const CHALLENGE_TTL: i64 = 300;
pub const COOKIE_NAME: &str = "vexil_clearance";

pub struct Pow {
    key: Vec<u8>,
    used_tokens: DashMap<String, i64>,
    cookie_networks: DashMap<String, HashSet<String>>,
    revoked: DashMap<String, i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CookieCheck {
    Missing,
    Valid,
    Invalid(&'static str),
    Shared,
}

pub fn ua_hash(ua: &str) -> String {
    let d = Sha256::digest(ua.as_bytes());
    hex::encode(&d[..8])
}

/// Number of leading zero bits in a hash.
pub fn leading_zero_bits(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

impl Pow {
    pub fn new(secret: &str) -> Self {
        let key = Sha256::digest(format!("vexil-pow:{secret}").as_bytes()).to_vec();
        Self {
            key,
            used_tokens: DashMap::new(),
            cookie_networks: DashMap::new(),
            revoked: DashMap::new(),
        }
    }

    fn mac(&self, data: &str) -> String {
        // HMAC accepts keys of any length; fall back to an empty tag if that ever changes.
        match HmacSha256::new_from_slice(&self.key) {
            Ok(mut m) => {
                m.update(data.as_bytes());
                URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
            }
            Err(_) => String::new(),
        }
    }

    fn mac_ok(&self, data: &str, tag: &str) -> bool {
        let expected = self.mac(data);
        !expected.is_empty() && expected.as_bytes().ct_eq(tag.as_bytes()).into()
    }

    /// Map a risk score to a difficulty.
    pub fn difficulty(base: u8, max: u8, score: u32, challenge_threshold: u32) -> u8 {
        let extra = score.saturating_sub(challenge_threshold) / 15;
        (base as u32 + extra).min(max as u32) as u8
    }

    pub fn issue(&self, prefix: &str, ua: &str, difficulty: u8) -> String {
        let mut rnd = [0u8; 12];
        rand::Rng::fill(&mut rand::rng(), &mut rnd);
        let body = format!(
            "{}|{}|{}|{}|{}",
            unix_now(),
            difficulty,
            prefix,
            ua_hash(ua),
            URL_SAFE_NO_PAD.encode(rnd)
        );
        let body_b64 = URL_SAFE_NO_PAD.encode(body.as_bytes());
        let tag = self.mac(&body_b64);
        format!("{body_b64}.{tag}")
    }

    /// Verify a solved challenge. Returns the difficulty on success.
    pub fn redeem(
        &self,
        token: &str,
        nonce: &str,
        prefix: &str,
        ua: &str,
    ) -> Result<u8, &'static str> {
        if token.len() > 512 || nonce.len() > 64 {
            return Err("oversized");
        }
        let (body_b64, tag) = token.split_once('.').ok_or("malformed token")?;
        if !self.mac_ok(body_b64, tag) {
            return Err("bad token signature");
        }
        let body = URL_SAFE_NO_PAD
            .decode(body_b64)
            .map_err(|_| "malformed token")?;
        let body = String::from_utf8(body).map_err(|_| "malformed token")?;
        let parts: Vec<&str> = body.split('|').collect();
        let [ts, diff, tprefix, tua, _rnd] = parts.as_slice() else {
            return Err("malformed token");
        };
        let ts: i64 = ts.parse().map_err(|_| "malformed token")?;
        let diff: u8 = diff.parse().map_err(|_| "malformed token")?;
        let now = unix_now();
        if now - ts > CHALLENGE_TTL || ts > now + 5 {
            return Err("challenge expired");
        }
        if *tprefix != prefix {
            return Err("network changed");
        }
        if *tua != ua_hash(ua) {
            return Err("user agent changed");
        }
        let hash = Sha256::digest(format!("{token}{nonce}").as_bytes());
        if leading_zero_bits(&hash) < diff as u32 {
            return Err("insufficient work");
        }
        if self
            .used_tokens
            .insert(tag.to_string(), ts + CHALLENGE_TTL)
            .is_some()
        {
            return Err("challenge already used");
        }
        if self.used_tokens.len() > 100_000 {
            self.used_tokens.retain(|_, exp| *exp >= now);
        }
        Ok(diff)
    }

    pub fn mint_cookie(&self, prefix: &str, ua: &str, ttl: Duration) -> String {
        let mut id = [0u8; 12];
        rand::Rng::fill(&mut rand::rng(), &mut id);
        let id = URL_SAFE_NO_PAD.encode(id);
        let exp = unix_now() + ttl.as_secs() as i64;
        let body = format!("{id}|{exp}|{}|{}", prefix, ua_hash(ua));
        let body_b64 = URL_SAFE_NO_PAD.encode(body.as_bytes());
        let tag = self.mac(&body_b64);
        self.cookie_networks
            .insert(id, HashSet::from([prefix.to_string()]));
        format!("{body_b64}.{tag}")
    }

    pub fn check_cookie(
        &self,
        value: Option<&str>,
        prefix: &str,
        ua: &str,
        max_networks: usize,
    ) -> CookieCheck {
        let Some(value) = value else {
            return CookieCheck::Missing;
        };
        let Some((body_b64, tag)) = value.split_once('.') else {
            return CookieCheck::Invalid("malformed");
        };
        if !self.mac_ok(body_b64, tag) {
            return CookieCheck::Invalid("bad signature");
        }
        let Some(body) = URL_SAFE_NO_PAD
            .decode(body_b64)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        else {
            return CookieCheck::Invalid("malformed");
        };
        let parts: Vec<&str> = body.split('|').collect();
        let [id, exp, cprefix, cua] = parts.as_slice() else {
            return CookieCheck::Invalid("malformed");
        };
        if self.revoked.contains_key(*id) {
            return CookieCheck::Shared;
        }
        let exp: i64 = exp.parse().unwrap_or(0);
        if exp < unix_now() {
            return CookieCheck::Invalid("expired");
        }
        if *cua != ua_hash(ua) {
            return CookieCheck::Invalid("user agent changed");
        }
        // Track networks per cookie id. A different prefix is tolerated a few times
        // (Wi-Fi ↔ mobile), beyond that the cookie is considered shared.
        let mut nets = self
            .cookie_networks
            .entry(id.to_string())
            .or_insert_with(|| HashSet::from([cprefix.to_string()]));
        if nets.len() < 64 {
            nets.insert(prefix.to_string());
        }
        if nets.len() > max_networks {
            drop(nets);
            self.revoked.insert(id.to_string(), exp);
            self.cookie_networks.remove(*id);
            return CookieCheck::Shared;
        }
        CookieCheck::Valid
    }

    pub fn gc(&self) {
        let now = unix_now();
        self.used_tokens.retain(|_, e| *e >= now);
        self.revoked.retain(|_, e| *e >= now);
        if self.cookie_networks.len() > 500_000 {
            self.cookie_networks.clear();
        }
    }
}

/// Solve a challenge (used by tests and the CLI; browsers run the JS version).
pub fn solve(token: &str, difficulty: u8) -> String {
    let mut n: u64 = 0;
    loop {
        let nonce = n.to_string();
        let h = Sha256::digest(format!("{token}{nonce}").as_bytes());
        if leading_zero_bits(&h) >= difficulty as u32 {
            return nonce;
        }
        n += 1;
    }
}

pub fn challenge_page(token: &str, difficulty: u8, redirect: &str, reasons_hint: &str) -> String {
    let redirect_js = serde_json::to_string(redirect).unwrap_or_else(|_| "\"/\"".into());
    let token_js = serde_json::to_string(token).unwrap_or_else(|_| "\"\"".into());
    include_str!("../assets/challenge.html")
        .replace("{{TOKEN}}", &token_js)
        .replace("{{DIFFICULTY}}", &difficulty.to_string())
        .replace("{{REDIRECT}}", &redirect_js)
        .replace("{{HINT}}", &html_escape(reasons_hint))
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_and_redeem_once() {
        let p = Pow::new("0123456789abcdef0123456789abcdef");
        let t = p.issue("1.2.3.0/24", "UA", 8);
        let n = solve(&t, 8);
        assert_eq!(p.redeem(&t, &n, "1.2.3.0/24", "UA"), Ok(8));
        assert_eq!(
            p.redeem(&t, &n, "1.2.3.0/24", "UA"),
            Err("challenge already used")
        );
    }

    #[test]
    fn bound_to_network_and_ua() {
        let p = Pow::new("0123456789abcdef0123456789abcdef");
        let t = p.issue("1.2.3.0/24", "UA", 4);
        let n = solve(&t, 4);
        assert!(p.redeem(&t, &n, "9.9.9.0/24", "UA").is_err());
        assert!(p.redeem(&t, &n, "1.2.3.0/24", "other").is_err());
    }

    #[test]
    fn tampered_token_rejected() {
        let p = Pow::new("0123456789abcdef0123456789abcdef");
        let t = p.issue("1.2.3.0/24", "UA", 20);
        let forged = t.replacen("MjA", "MQ", 1); // try lowering difficulty
        assert!(p.redeem(&forged, "0", "1.2.3.0/24", "UA").is_err());
    }

    #[test]
    fn shared_cookie_revoked() {
        let p = Pow::new("0123456789abcdef0123456789abcdef");
        let c = p.mint_cookie("1.2.3.0/24", "UA", Duration::from_secs(60));
        assert_eq!(
            p.check_cookie(Some(&c), "1.2.3.0/24", "UA", 3),
            CookieCheck::Valid
        );
        assert_eq!(
            p.check_cookie(Some(&c), "2.2.2.0/24", "UA", 3),
            CookieCheck::Valid
        );
        assert_eq!(
            p.check_cookie(Some(&c), "3.3.3.0/24", "UA", 3),
            CookieCheck::Valid
        );
        assert_eq!(
            p.check_cookie(Some(&c), "4.4.4.0/24", "UA", 3),
            CookieCheck::Shared
        );
        // stays revoked even from the original network
        assert_eq!(
            p.check_cookie(Some(&c), "1.2.3.0/24", "UA", 3),
            CookieCheck::Shared
        );
    }

    #[test]
    fn difficulty_scales() {
        assert_eq!(Pow::difficulty(16, 22, 30, 30), 16);
        assert_eq!(Pow::difficulty(16, 22, 60, 30), 18);
        assert_eq!(Pow::difficulty(16, 22, 500, 30), 22);
    }
}
