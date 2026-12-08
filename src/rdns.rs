//! Forward-confirmed reverse DNS for search-engine crawlers — the method Google,
//! Bing, Apple and Yandex document for verifying their bots. Real crawlers pass
//! untouched (SEO is never harmed); impostors using their User-Agent are caught.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use hickory_resolver::TokioResolver;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsVerdict {
    /// PTR is in the vendor's domain and resolves back to the same IP.
    Verified,
    /// DNS answered and the address does not belong to the vendor.
    Spoofed,
    /// DNS failed or timed out — inconclusive, never treated as proof.
    Unknown,
}

pub struct RdnsVerifier {
    resolver: Option<TokioResolver>,
    cache: DashMap<(IpAddr, &'static str), (DnsVerdict, Instant)>,
}

const TTL_OK: Duration = Duration::from_secs(24 * 3600);
const TTL_UNKNOWN: Duration = Duration::from_secs(60);

impl RdnsVerifier {
    pub fn new() -> Self {
        let resolver = match TokioResolver::builder_tokio() {
            Ok(b) => Some(b.build()),
            Err(e) => {
                tracing::warn!(
                    "system DNS config unavailable, search-engine verification disabled: {e}"
                );
                None
            }
        };
        Self {
            resolver,
            cache: DashMap::new(),
        }
    }

    pub async fn verify(&self, ip: IpAddr, engine: &'static str, suffixes: &[&str]) -> DnsVerdict {
        if let Some(hit) = self.cache.get(&(ip, engine)) {
            let (v, at) = *hit;
            let ttl = if v == DnsVerdict::Unknown {
                TTL_UNKNOWN
            } else {
                TTL_OK
            };
            if at.elapsed() < ttl {
                return v;
            }
        }
        let v = match tokio::time::timeout(Duration::from_secs(2), self.lookup(ip, suffixes)).await
        {
            Ok(v) => v,
            Err(_) => DnsVerdict::Unknown,
        };
        if self.cache.len() > 100_000 {
            self.cache.clear();
        }
        self.cache.insert((ip, engine), (v, Instant::now()));
        v
    }

    async fn lookup(&self, ip: IpAddr, suffixes: &[&str]) -> DnsVerdict {
        let Some(r) = &self.resolver else {
            return DnsVerdict::Unknown;
        };
        if ip.is_loopback() || is_private(ip) {
            return DnsVerdict::Spoofed; // no search engine crawls from private space
        }
        let ptrs = match r.reverse_lookup(ip).await {
            Ok(p) => p,
            Err(e) if e.is_no_records_found() => return DnsVerdict::Spoofed,
            Err(_) => return DnsVerdict::Unknown,
        };
        for ptr in ptrs.iter() {
            let name = ptr.to_utf8().trim_end_matches('.').to_ascii_lowercase();
            if !suffixes.iter().any(|s| name.ends_with(s)) {
                continue;
            }
            match r.lookup_ip(name.as_str()).await {
                Ok(ips) => {
                    if ips.iter().any(|a| a == ip) {
                        return DnsVerdict::Verified;
                    }
                }
                Err(_) => return DnsVerdict::Unknown,
            }
        }
        DnsVerdict::Spoofed
    }
}

impl Default for RdnsVerifier {
    fn default() -> Self {
        Self::new()
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_unspecified(),
        IpAddr::V6(v) => {
            (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}
