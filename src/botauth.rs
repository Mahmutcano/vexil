//! Web Bot Auth (IETF draft-ietf-webbotauth-httpsig-protocol, built on RFC 9421).
//!
//! Verification is fully local: keys come from operator-configured directories,
//! JWKS files or inline keys. Vexil never fetches a URL taken from a request
//! header (`Signature-Agent`), which rules out SSRF and key-fetch amplification.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use dashmap::DashMap;
use hyper::HeaderMap;
use indexmap::IndexMap;
use web_bot_auth::WebBotAuthVerifier;
use web_bot_auth::components::{
    CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParametersSet,
};
use web_bot_auth::keyring::{Algorithm, JSONWebKeySet, KeyRing, Thumbprintable};
use web_bot_auth::message_signatures::{MessageSigner, SignedMessage, UnsignedMessage};

use crate::config::BotConfig;
use crate::error::VexilError;

/// Identity of a verified bot.
#[derive(Debug, Clone)]
pub struct BotIdentity {
    pub name: String,
    pub category: String,
}

/// Result of checking a request for a Web Bot Auth signature.
#[derive(Debug)]
pub enum BotAuthOutcome {
    /// No `Signature-Input` with `tag="web-bot-auth"` present.
    Unsigned,
    /// Valid signature from a configured bot.
    Verified(BotIdentity),
    /// Signed with a key we do not know. Not proof of anything either way.
    UnknownKey(String),
    /// Present but invalid (bad signature, expired, replayed, wrong host ...).
    Invalid(String),
}

/// Adapter exposing a hyper request to the verifier.
struct RequestView<'a> {
    headers: &'a HeaderMap,
    authority: String,
    target_uri: String,
    method: &'a str,
    path: &'a str,
}

impl SignedMessage for RequestView<'_> {
    fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
        match name {
            CoveredComponent::HTTP(HTTPField { name, .. }) => self
                .headers
                .get_all(name.as_str())
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_owned))
                .collect(),
            CoveredComponent::Derived(DerivedComponent::Authority { .. }) => {
                vec![self.authority.clone()]
            }
            CoveredComponent::Derived(DerivedComponent::TargetUri { .. }) => {
                vec![self.target_uri.clone()]
            }
            CoveredComponent::Derived(DerivedComponent::Method { .. }) => {
                vec![self.method.to_owned()]
            }
            CoveredComponent::Derived(DerivedComponent::Path { .. }) => vec![self.path.to_owned()],
            _ => vec![],
        }
    }
}

pub struct BotAuth {
    keyring: RwLock<KeyRing>,
    owners: RwLock<HashMap<String, BotIdentity>>,
    nonces: DashMap<String, i64>,
    reject_replay: bool,
    last_gc: RwLock<Instant>,
}

impl BotAuth {
    pub fn new(reject_replay: bool) -> Self {
        Self {
            keyring: RwLock::new(KeyRing::default()),
            owners: RwLock::new(HashMap::new()),
            nonces: DashMap::new(),
            reject_replay,
            last_gc: RwLock::new(Instant::now()),
        }
    }

    pub fn key_count(&self) -> usize {
        self.owners.read().map(|o| o.len()).unwrap_or(0)
    }

    /// Register every key in a JWKS for `bot`. Returns the number imported.
    pub fn import_jwks(&self, bot: &BotConfig, jwks: &JSONWebKeySet) -> usize {
        let mut n = 0;
        for jwk in &jwks.keys {
            if self.import_jwk(bot, jwk) {
                n += 1;
            }
        }
        n
    }

    fn import_jwk(&self, bot: &BotConfig, jwk: &Thumbprintable) -> bool {
        let thumb = jwk.b64_thumbprint();
        let (Ok(mut ring), Ok(mut owners)) = (self.keyring.write(), self.owners.write()) else {
            return false;
        };
        if owners.contains_key(&thumb) {
            return false;
        }
        if ring.try_import_jwk(jwk).is_err() {
            return false;
        }
        owners.insert(
            thumb,
            BotIdentity {
                name: bot.name.clone(),
                category: bot.category.clone(),
            },
        );
        true
    }

    /// Load keys from inline config and local files (directories are fetched separately).
    pub fn load_static(&self, bots: &[BotConfig]) -> Result<usize, VexilError> {
        let mut total = 0;
        for bot in bots {
            for x in &bot.ed25519_keys {
                let jwk = Thumbprintable::OKP {
                    crv: "Ed25519".into(),
                    x: x.clone(),
                };
                if jwk.public_key().is_err() {
                    return Err(VexilError::Key(format!(
                        "bot {}: invalid Ed25519 key {x}",
                        bot.name
                    )));
                }
                if self.import_jwk(bot, &jwk) {
                    total += 1;
                }
            }
            if let Some(path) = &bot.jwks_file {
                let raw = std::fs::read_to_string(path)?;
                let jwks: JSONWebKeySet = serde_json::from_str(&raw)
                    .map_err(|e| VexilError::Key(format!("{path}: {e}")))?;
                total += self.import_jwks(bot, &jwks);
            }
        }
        Ok(total)
    }

    /// Fetch configured `http-message-signatures-directory` URLs.
    pub async fn refresh_directories(&self, bots: &[BotConfig]) -> usize {
        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::limited(2))
            .https_only(true)
            .user_agent(concat!("Vexil/", env!("CARGO_PKG_VERSION")))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("cannot build directory client: {e}");
                return 0;
            }
        };
        let mut total = 0;
        for bot in bots {
            let Some(url) = &bot.directory else { continue };
            let res = async {
                let resp = client.get(url).send().await?.error_for_status()?;
                let bytes = resp.bytes().await?;
                Ok::<_, reqwest::Error>(bytes)
            }
            .await;
            match res {
                Ok(bytes) if bytes.len() <= 256 * 1024 => {
                    match serde_json::from_slice::<JSONWebKeySet>(&bytes) {
                        Ok(jwks) => {
                            let n = self.import_jwks(bot, &jwks);
                            tracing::info!(bot = %bot.name, keys = n, "directory loaded");
                            total += n;
                        }
                        Err(e) => tracing::warn!(bot = %bot.name, "directory is not a JWKS: {e}"),
                    }
                }
                Ok(_) => tracing::warn!(bot = %bot.name, "directory too large"),
                Err(e) => tracing::warn!(bot = %bot.name, "directory fetch failed: {e}"),
            }
        }
        total
    }

    /// Verify a request. `authority` must be the Host the client addressed.
    pub fn check(
        &self,
        headers: &HeaderMap,
        authority: &str,
        scheme: &str,
        method: &str,
        path_and_query: &str,
    ) -> BotAuthOutcome {
        let Some(input) = headers.get("signature-input").and_then(|v| v.to_str().ok()) else {
            return BotAuthOutcome::Unsigned;
        };
        if !input.contains("web-bot-auth") {
            return BotAuthOutcome::Unsigned;
        }
        if headers.get("signature").is_none() {
            return BotAuthOutcome::Invalid("Signature-Input without Signature".into());
        }
        let path = path_and_query.split('?').next().unwrap_or("/");
        let view = RequestView {
            headers,
            authority: authority.to_ascii_lowercase(),
            target_uri: format!("{scheme}://{authority}{path_and_query}"),
            method,
            path,
        };
        let verifier = match WebBotAuthVerifier::parse(&view) {
            Ok(v) => v,
            Err(e) => return BotAuthOutcome::Invalid(format!("unparsable signature: {e:?}")),
        };
        let details = verifier.get_parsed_label().base.parameters.details.clone();
        let Some(keyid) = details.keyid.clone() else {
            return BotAuthOutcome::Invalid("missing keyid".into());
        };
        let identity = match self.owners.read() {
            Ok(o) => o.get(&keyid).cloned(),
            Err(_) => None,
        };
        let Some(identity) = identity else {
            return BotAuthOutcome::UnknownKey(keyid);
        };
        let verified = match self.keyring.read() {
            Ok(ring) => verifier.verify(&ring, None),
            Err(_) => return BotAuthOutcome::Invalid("keyring unavailable".into()),
        };
        if let Err(e) = verified {
            return BotAuthOutcome::Invalid(format!("{} signature rejected: {e:?}", identity.name));
        }
        if self.reject_replay {
            match details.nonce {
                Some(nonce) => {
                    let exp = details.expires.unwrap_or(0);
                    if self
                        .nonces
                        .insert(format!("{keyid}:{nonce}"), exp)
                        .is_some()
                    {
                        return BotAuthOutcome::Invalid(format!(
                            "{} nonce replayed",
                            identity.name
                        ));
                    }
                    self.gc_nonces();
                }
                None => {
                    return BotAuthOutcome::Invalid(format!(
                        "{} signature without nonce",
                        identity.name
                    ));
                }
            }
        }
        BotAuthOutcome::Verified(identity)
    }

    fn gc_nonces(&self) {
        let due = self
            .last_gc
            .read()
            .map(|t| t.elapsed() > Duration::from_secs(30))
            .unwrap_or(false);
        if !due {
            return;
        }
        if let Ok(mut t) = self.last_gc.write() {
            *t = Instant::now();
        }
        let now = unix_now();
        self.nonces.retain(|_, exp| *exp >= now);
    }
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Signing (used by `vexil keygen` / `vexil sign-request` and the test-suite).
// ---------------------------------------------------------------------------

/// A freshly generated Ed25519 key pair.
pub struct KeyPair {
    pub secret_b64: String,
    pub jwk: Thumbprintable,
}

pub fn generate_keypair() -> KeyPair {
    let mut seed = [0u8; 32];
    rand::Rng::fill(&mut rand::rng(), &mut seed);
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    KeyPair {
        secret_b64: STANDARD.encode(seed),
        jwk: Thumbprintable::OKP {
            crv: "Ed25519".into(),
            x: URL_SAFE_NO_PAD.encode(public),
        },
    }
}

pub fn public_jwk_from_secret(secret: &[u8; 32]) -> Thumbprintable {
    let signing = ed25519_dalek::SigningKey::from_bytes(secret);
    Thumbprintable::OKP {
        crv: "Ed25519".into(),
        x: URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes()),
    }
}

pub fn decode_secret(b64: &str) -> Result<[u8; 32], VexilError> {
    let raw = STANDARD
        .decode(b64.trim())
        .map_err(|e| VexilError::Key(format!("secret key is not base64: {e}")))?;
    raw.try_into()
        .map_err(|_| VexilError::Key("secret key must be 32 bytes".into()))
}

struct Outgoing {
    authority: String,
    signature_agent: Option<String>,
    out: Option<(String, String)>,
}

impl UnsignedMessage for Outgoing {
    fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
        let mut m = IndexMap::new();
        m.insert(
            CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
            self.authority.clone(),
        );
        if let Some(agent) = &self.signature_agent {
            m.insert(
                CoveredComponent::HTTP(HTTPField {
                    name: "signature-agent".into(),
                    parameters: HTTPFieldParametersSet(vec![]),
                }),
                agent.clone(),
            );
        }
        m
    }
    fn register_header_contents(&mut self, signature_input: String, signature_header: String) {
        self.out = Some((signature_input, signature_header));
    }
}

/// Headers a bot attaches to a request.
#[derive(Debug, Clone)]
pub struct SignatureHeaders {
    pub signature_input: String,
    pub signature: String,
    pub signature_agent: Option<String>,
}

/// Sign a request to `authority` (host[:port]) with `tag="web-bot-auth"`.
pub fn sign(
    secret: &[u8; 32],
    authority: &str,
    signature_agent_url: Option<&str>,
    validity: Duration,
) -> Result<SignatureHeaders, VexilError> {
    let jwk = public_jwk_from_secret(secret);
    let mut nonce = [0u8; 32];
    rand::Rng::fill(&mut rand::rng(), &mut nonce);
    let signer = MessageSigner {
        keyid: jwk.b64_thumbprint(),
        nonce: STANDARD.encode(nonce),
        tag: "web-bot-auth".into(),
    };
    let agent_header = signature_agent_url.map(|u| format!("agent1=\"{u}\""));
    let mut msg = Outgoing {
        authority: authority.to_ascii_lowercase(),
        signature_agent: agent_header.clone(),
        out: None,
    };
    signer
        .generate_signature_headers_content(&mut msg, validity, Algorithm::Ed25519, secret)
        .map_err(|e| VexilError::Signature(format!("{e:?}")))?;
    let (input, sig) = msg
        .out
        .ok_or_else(|| VexilError::Signature("signer produced nothing".into()))?;
    Ok(SignatureHeaders {
        signature_input: format!("sig1={input}"),
        signature: format!("sig1={sig}"),
        signature_agent: agent_header,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn bot() -> BotConfig {
        BotConfig {
            name: "TestBot".into(),
            category: "ai_assistant".into(),
            directory: None,
            jwks_file: None,
            ed25519_keys: vec![],
        }
    }

    fn signed_headers(secret: &[u8; 32], host: &str) -> HeaderMap {
        let s = sign(secret, host, None, Duration::from_secs(60)).unwrap_or_else(|e| panic!("{e}"));
        let mut h = HeaderMap::new();
        h.insert(
            "signature-input",
            HeaderValue::from_str(&s.signature_input).unwrap_or_else(|e| panic!("{e}")),
        );
        h.insert(
            "signature",
            HeaderValue::from_str(&s.signature).unwrap_or_else(|e| panic!("{e}")),
        );
        h
    }

    #[test]
    fn roundtrip_and_replay() {
        let kp = generate_keypair();
        let secret = decode_secret(&kp.secret_b64).unwrap_or_else(|e| panic!("{e}"));
        let ba = BotAuth::new(true);
        let mut cfg = bot();
        if let Thumbprintable::OKP { x, .. } = &kp.jwk {
            cfg.ed25519_keys.push(x.clone());
        }
        assert_eq!(ba.load_static(&[cfg]).unwrap_or(0), 1);

        let h = signed_headers(&secret, "example.com");
        assert!(matches!(
            ba.check(&h, "example.com", "https", "GET", "/"),
            BotAuthOutcome::Verified(_)
        ));
        // same signature again → replay
        assert!(matches!(
            ba.check(&h, "example.com", "https", "GET", "/"),
            BotAuthOutcome::Invalid(_)
        ));
        // signature for another host
        let h2 = signed_headers(&secret, "other.com");
        assert!(matches!(
            ba.check(&h2, "example.com", "https", "GET", "/"),
            BotAuthOutcome::Invalid(_)
        ));
    }

    #[test]
    fn unknown_key() {
        let kp = generate_keypair();
        let secret = decode_secret(&kp.secret_b64).unwrap_or_else(|e| panic!("{e}"));
        let ba = BotAuth::new(true);
        let h = signed_headers(&secret, "example.com");
        assert!(matches!(
            ba.check(&h, "example.com", "https", "GET", "/"),
            BotAuthOutcome::UnknownKey(_)
        ));
    }
}
