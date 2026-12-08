//! Configuration (`vexil.toml`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::VexilError;

/// What to do with a request once a decision has been made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Forward to the upstream.
    Allow,
    /// Present a proof-of-work challenge.
    Challenge,
    /// Answer 403 with a short explanation.
    Deny,
    /// Serve the labyrinth (endless decoy pages, slowly).
    Labyrinth,
}

/// Protection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Score and log everything, block nothing.
    Observe,
    /// Default thresholds.
    Balanced,
    /// Lower thresholds, harder challenges.
    Strict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub protection: ProtectionConfig,
    #[serde(default)]
    pub ai_policy: AiPolicy,
    #[serde(default)]
    pub bots: Vec<BotConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Public listener, e.g. `0.0.0.0:8080`.
    pub listen_addr: SocketAddr,
    /// Upstream origin, e.g. `http://127.0.0.1:3000` (plain HTTP in v0.1).
    pub upstream_url: String,
    /// Admin listener (dashboard + API). Keep it on localhost.
    #[serde(default = "default_admin_addr")]
    pub admin_addr: SocketAddr,
    /// Bearer token for the admin API. Empty disables the API.
    #[serde(default)]
    pub admin_token: String,
    /// Secret used for HMAC (challenges, cookies, labyrinth seeds). At least 32 chars.
    pub secret: String,
    /// Peers whose `X-Forwarded-For` is trusted (your load balancer / CDN).
    #[serde(default)]
    pub trusted_proxies: Vec<IpAddr>,
    /// Maximum request body forwarded upstream.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: u64,
    /// Set when clients reach you over HTTPS (TLS terminated in front of Vexil).
    /// Enables `Secure` cookies and the secure-context header checks.
    #[serde(default = "default_true")]
    pub public_https: bool,
    /// Upstream request timeout in seconds.
    #[serde(default = "default_upstream_timeout")]
    pub upstream_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProtectionConfig {
    pub mode: Mode,
    /// Minimum PoW difficulty in leading zero bits.
    pub pow_difficulty: u8,
    /// Upper bound for the adaptive difficulty.
    pub pow_max_difficulty: u8,
    /// Clearance cookie lifetime.
    pub clearance_ttl_secs: u64,
    /// Challenge every first-time browser navigation, like Anubis does.
    /// Off by default: Vexil challenges only when signals add up. `strict` turns it on.
    pub challenge_all: bool,
    /// Score at or above which a challenge is shown.
    pub challenge_threshold: u32,
    /// Score at or above which the labyrinth is served.
    pub labyrinth_threshold: u32,
    /// Delay between labyrinth chunks.
    pub labyrinth_tarpit_delay_ms: u64,
    /// Maximum concurrent tarpit connections (protects Vexil itself).
    pub labyrinth_max_concurrent: usize,
    /// Path prefix used for decoy pages.
    pub labyrinth_prefix: String,
    /// Inject an invisible honeypot link into HTML pages.
    pub canary_enabled: bool,
    /// Ask upstream for uncompressed HTML so the canary can be injected.
    pub canary_force_identity: bool,
    /// How long a client that hit a trap stays marked.
    pub trap_ttl_secs: u64,
    /// Requests per minute per IP before the rate signal fires.
    pub rate_limit_per_min: u32,
    /// Distinct clearance-cookie networks (/24 or /48) before the cookie is revoked.
    pub cookie_max_networks: usize,
    /// Reject Web Bot Auth signatures whose nonce was already seen.
    pub reject_replayed_nonces: bool,
    /// Paths never challenged (health checks, webhooks). Prefix match.
    pub bypass_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AiPolicy {
    /// Action for cryptographically verified bots, by category.
    pub verified: HashMap<String, Action>,
    /// Action for bots that announce themselves in the User-Agent but are not signed.
    pub unverified: HashMap<String, Action>,
    /// Action for verified search engines (forward-confirmed reverse DNS).
    pub search_engines: Action,
    /// Action for clients that claim an identity they cannot prove
    /// (bad signature, fake Googlebot ...).
    pub spoofed: Action,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    /// Display name, e.g. `ExampleBot`.
    pub name: String,
    /// Category: `ai_training`, `ai_search`, `ai_assistant`, `search`, `monitoring`, `other`.
    pub category: String,
    /// HTTPS URL of the bot's `http-message-signatures-directory` (JWKS).
    #[serde(default)]
    pub directory: Option<String>,
    /// Local JWKS file.
    #[serde(default)]
    pub jwks_file: Option<String>,
    /// Inline Ed25519 public keys (base64url `x` values).
    #[serde(default)]
    pub ed25519_keys: Vec<String>,
}

fn default_admin_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9877))
}
fn default_max_body() -> u64 {
    10 * 1024 * 1024
}
fn default_true() -> bool {
    true
}
fn default_upstream_timeout() -> u64 {
    30
}

impl Default for ProtectionConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Balanced,
            pow_difficulty: 16,
            pow_max_difficulty: 22,
            clearance_ttl_secs: 6 * 3600,
            challenge_all: false,
            challenge_threshold: 30,
            labyrinth_threshold: 90,
            labyrinth_tarpit_delay_ms: 250,
            labyrinth_max_concurrent: 256,
            labyrinth_prefix: "/_vx/".into(),
            canary_enabled: true,
            canary_force_identity: true,
            trap_ttl_secs: 3600,
            rate_limit_per_min: 120,
            cookie_max_networks: 3,
            reject_replayed_nonces: true,
            bypass_paths: vec!["/robots.txt".into(), "/favicon.ico".into()],
        }
    }
}

impl Default for AiPolicy {
    fn default() -> Self {
        let verified = HashMap::from([
            ("search".to_string(), Action::Allow),
            ("ai_search".to_string(), Action::Allow),
            ("ai_assistant".to_string(), Action::Allow),
            ("monitoring".to_string(), Action::Allow),
            ("ai_training".to_string(), Action::Deny),
            ("other".to_string(), Action::Allow),
        ]);
        let unverified = HashMap::from([
            ("ai_search".to_string(), Action::Deny),
            ("ai_assistant".to_string(), Action::Deny),
            ("ai_training".to_string(), Action::Deny),
        ]);
        Self {
            verified,
            unverified,
            search_engines: Action::Allow,
            spoofed: Action::Labyrinth,
        }
    }
}

impl AiPolicy {
    pub fn verified_action(&self, category: &str) -> Action {
        self.verified
            .get(category)
            .or_else(|| self.verified.get("other"))
            .copied()
            .unwrap_or(Action::Allow)
    }
    pub fn unverified_action(&self, category: &str) -> Action {
        self.unverified
            .get(category)
            .copied()
            .unwrap_or(Action::Challenge)
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, VexilError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| VexilError::Config(format!("cannot read {}: {e}", path.display())))?;
        let cfg: Config = toml::from_str(&raw)
            .map_err(|e| VexilError::Config(format!("{}: {e}", path.display())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), VexilError> {
        if self.server.secret.len() < 32 {
            return Err(VexilError::Config(
                "server.secret must be at least 32 characters (run `vexil init`)".into(),
            ));
        }
        if !self.server.upstream_url.starts_with("http://") {
            return Err(VexilError::Config(
                "server.upstream_url must be http:// in v0.1 (terminate TLS in front of Vexil)"
                    .into(),
            ));
        }
        let p = &self.protection;
        if p.pow_difficulty == 0 || p.pow_difficulty > 32 || p.pow_max_difficulty < p.pow_difficulty
        {
            return Err(VexilError::Config(
                "protection.pow_difficulty must be 1..=32 and <= pow_max_difficulty".into(),
            ));
        }
        if p.pow_max_difficulty > 32 {
            return Err(VexilError::Config(
                "protection.pow_max_difficulty must be <= 32".into(),
            ));
        }
        if !p.labyrinth_prefix.starts_with('/') || !p.labyrinth_prefix.ends_with('/') {
            return Err(VexilError::Config(
                "protection.labyrinth_prefix must start and end with '/'".into(),
            ));
        }
        if p.labyrinth_threshold <= p.challenge_threshold {
            return Err(VexilError::Config(
                "labyrinth_threshold must be greater than challenge_threshold".into(),
            ));
        }
        for b in &self.bots {
            if let Some(d) = &b.directory
                && !d.starts_with("https://")
            {
                return Err(VexilError::Config(format!(
                    "bot {}: directory must be an https:// URL",
                    b.name
                )));
            }
        }
        Ok(())
    }

    /// Effective thresholds after applying the mode.
    pub fn thresholds(&self) -> (u32, u32) {
        let p = &self.protection;
        match p.mode {
            Mode::Strict => (
                p.challenge_threshold.saturating_mul(2) / 3,
                p.labyrinth_threshold.saturating_mul(2) / 3,
            ),
            _ => (p.challenge_threshold, p.labyrinth_threshold),
        }
    }

    /// A commented starter config with a fresh random secret.
    pub fn starter_toml(secret: &str, admin_token: &str) -> String {
        format!(
            r#"# Vexil configuration — https://github.com/Mahmutcano/vexil

[server]
listen_addr = "0.0.0.0:8080"
upstream_url = "http://127.0.0.1:3000"
admin_addr = "127.0.0.1:9877"
admin_token = "{admin_token}"
secret = "{secret}"
# Load balancers / CDNs in front of Vexil whose X-Forwarded-For is trusted:
trusted_proxies = []
public_https = true

[protection]
mode = "balanced"            # observe | balanced | strict
pow_difficulty = 16          # leading zero bits for low-risk visitors
pow_max_difficulty = 22      # cap for high-risk visitors
challenge_all = false        # true = challenge every new browser (Anubis-style)
challenge_threshold = 30
labyrinth_threshold = 90
labyrinth_tarpit_delay_ms = 250
labyrinth_max_concurrent = 256
canary_enabled = true
rate_limit_per_min = 120
bypass_paths = ["/robots.txt", "/favicon.ico", "/healthz"]

[ai_policy]
search_engines = "allow"     # verified Googlebot, Bingbot, ... (reverse DNS)
spoofed = "labyrinth"        # claims an identity it cannot prove

[ai_policy.verified]         # Web Bot Auth signature verified
search = "allow"
ai_search = "allow"
ai_assistant = "allow"
ai_training = "deny"
other = "allow"

[ai_policy.unverified]       # announces itself in User-Agent, no signature
ai_search = "deny"
ai_assistant = "deny"
ai_training = "deny"

# Bots allowed to identify with Web Bot Auth (RFC 9421 signatures).
# [[bots]]
# name = "ExampleBot"
# category = "ai_assistant"
# directory = "https://bot.example.com/.well-known/http-message-signatures-directory"
"#
        )
    }
}
