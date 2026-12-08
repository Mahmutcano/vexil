//! Passive request signals: User-Agent classification, header consistency and
//! per-client behaviour. Every signal contributes points *and* a human-readable
//! reason, so each decision can be explained on the dashboard.

use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use hyper::{HeaderMap, Method, Version};

/// Accumulated risk with explanations.
#[derive(Debug, Default, Clone)]
pub struct Risk {
    pub score: u32,
    pub reasons: Vec<String>,
}

impl Risk {
    pub fn add(&mut self, points: u32, reason: impl Into<String>) {
        self.score = self.score.saturating_add(points);
        self.reasons.push(format!("+{points} {}", reason.into()));
    }
    pub fn note(&mut self, reason: impl Into<String>) {
        self.reasons.push(reason.into());
    }
}

/// A crawler that announces itself in the User-Agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredBot {
    pub name: &'static str,
    pub category: &'static str,
}

/// Self-declared AI agents (User-Agent token → category).
const AI_AGENTS: &[(&str, &str, &str)] = &[
    ("gptbot", "GPTBot", "ai_training"),
    ("oai-searchbot", "OAI-SearchBot", "ai_search"),
    ("chatgpt-user", "ChatGPT-User", "ai_assistant"),
    ("claudebot", "ClaudeBot", "ai_training"),
    ("claude-searchbot", "Claude-SearchBot", "ai_search"),
    ("claude-user", "Claude-User", "ai_assistant"),
    ("anthropic-ai", "anthropic-ai", "ai_training"),
    ("ccbot", "CCBot", "ai_training"),
    ("perplexitybot", "PerplexityBot", "ai_search"),
    ("perplexity-user", "Perplexity-User", "ai_assistant"),
    ("bytespider", "Bytespider", "ai_training"),
    ("meta-externalagent", "meta-externalagent", "ai_training"),
    (
        "meta-externalfetcher",
        "meta-externalfetcher",
        "ai_assistant",
    ),
    ("amazonbot", "Amazonbot", "ai_training"),
    (
        "google-cloudvertexbot",
        "Google-CloudVertexBot",
        "ai_training",
    ),
    ("cohere-ai", "cohere-ai", "ai_training"),
    (
        "cohere-training-data-crawler",
        "cohere-training-data-crawler",
        "ai_training",
    ),
    ("diffbot", "Diffbot", "ai_training"),
    ("imagesiftbot", "ImagesiftBot", "ai_training"),
    ("timpibot", "Timpibot", "ai_training"),
    ("youbot", "YouBot", "ai_search"),
    ("mistralai-user", "MistralAI-User", "ai_assistant"),
    ("duckassistbot", "DuckAssistBot", "ai_assistant"),
    ("petalbot", "PetalBot", "ai_search"),
];

/// Search engines verifiable with forward-confirmed reverse DNS.
pub const SEARCH_ENGINES: &[(&str, &str, &[&str])] = &[
    (
        "googlebot",
        "Googlebot",
        &[".googlebot.com", ".google.com", ".googleusercontent.com"],
    ),
    (
        "google-inspectiontool",
        "Google-InspectionTool",
        &[".googlebot.com", ".google.com"],
    ),
    ("bingbot", "Bingbot", &[".search.msn.com"]),
    ("applebot", "Applebot", &[".applebot.apple.com"]),
    (
        "yandexbot",
        "YandexBot",
        &[".yandex.ru", ".yandex.net", ".yandex.com"],
    ),
    ("baiduspider", "Baiduspider", &[".baidu.com", ".baidu.jp"]),
];

/// HTTP libraries and headless tooling. Not malicious by themselves, but never a person.
const AUTOMATION: &[&str] = &[
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "python-httpx",
    "aiohttp",
    "httpx",
    "go-http-client",
    "java/",
    "okhttp",
    "scrapy",
    "headlesschrome",
    "phantomjs",
    "node-fetch",
    "axios/",
    "libwww-perl",
    "guzzlehttp",
    "httpclient",
    "reqwest",
    "colly",
    "puppeteer",
    "playwright",
    "selenium",
    "mechanize",
    "postmanruntime",
];

pub fn declared_ai_agent(ua_lower: &str) -> Option<DeclaredBot> {
    AI_AGENTS
        .iter()
        .find(|(tok, _, _)| ua_lower.contains(tok))
        .map(|(_, name, cat)| DeclaredBot {
            name,
            category: cat,
        })
}

pub fn declared_search_engine(ua_lower: &str) -> Option<(&'static str, &'static [&'static str])> {
    SEARCH_ENGINES
        .iter()
        .find(|(tok, _, _)| ua_lower.contains(tok))
        .map(|(_, name, suffixes)| (*name, *suffixes))
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Major version following `token` in a UA string, e.g. `Chrome/124.0` → 124.
fn major_after(ua: &str, token: &str) -> Option<u32> {
    let idx = ua.find(token)? + token.len();
    let digits: String = ua[idx..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// Is this a top-level navigation that expects an HTML document?
pub fn is_navigation(method: &Method, h: &HeaderMap) -> bool {
    if method != Method::GET && method != Method::HEAD {
        return false;
    }
    match header(h, "sec-fetch-dest") {
        Some(d) => d == "document",
        None => header(h, "accept")
            .map(|a| a.contains("text/html"))
            .unwrap_or(false),
    }
}

/// Header-consistency analysis. Browsers send a very regular set of headers;
/// HTTP libraries that copy a browser User-Agent rarely reproduce all of them.
pub fn header_signals(
    method: &Method,
    version: Version,
    h: &HeaderMap,
    secure_context: bool,
    risk: &mut Risk,
) {
    let ua = header(h, "user-agent").unwrap_or("");
    if ua.trim().is_empty() {
        risk.add(60, "no User-Agent");
        return;
    }
    let ua_l = ua.to_ascii_lowercase();
    if let Some(tool) = AUTOMATION.iter().find(|t| ua_l.contains(*t)) {
        risk.add(
            50,
            format!("automation client ({})", tool.trim_end_matches('/')),
        );
    }
    if version == Version::HTTP_10 {
        risk.add(20, "HTTP/1.0");
    }

    let claims_browser = ua.starts_with("Mozilla/")
        && (ua.contains("Chrome/") || ua.contains("Firefox/") || ua.contains("Safari/"));
    if !claims_browser {
        return;
    }
    let navigation = is_navigation(method, h);

    if h.get("accept-language").is_none() {
        risk.add(20, "browser UA without Accept-Language");
    }
    if h.get("accept-encoding").is_none() {
        risk.add(15, "browser UA without Accept-Encoding");
    }
    if navigation {
        if let Some(acc) = header(h, "accept") {
            if !acc.contains("text/html") && !acc.contains("*/*") {
                risk.add(15, "navigation without text/html in Accept");
            }
        } else {
            risk.add(20, "browser UA without Accept");
        }
    }

    let chrome = if ua.contains("Firefox/") {
        None
    } else {
        major_after(ua, "Chrome/")
    };
    let firefox = major_after(ua, "Firefox/");

    // Fetch Metadata: Chrome 76+, Firefox 90+, Safari 16.4+ — secure contexts only.
    if secure_context && h.get("sec-fetch-mode").is_none() {
        let modern =
            chrome.map(|v| v >= 80).unwrap_or(false) || firefox.map(|v| v >= 90).unwrap_or(false);
        if modern {
            risk.add(25, "modern browser UA without Sec-Fetch-* headers");
        }
    }

    // Client Hints: Chromium only. Firefox and Safari never send them.
    let ch = header(h, "sec-ch-ua");
    match (chrome, firefox, ch) {
        (_, Some(_), Some(_)) => risk.add(30, "Firefox UA but sends Chromium client hints"),
        (Some(v), None, Some(hint)) => {
            let hinted: Vec<u32> = hint
                .split(',')
                .filter_map(|part| {
                    let p = part.trim();
                    let lower = p.to_ascii_lowercase();
                    if lower.contains("chrom") || lower.contains("edge") || lower.contains("opera")
                    {
                        p.split("v=\"")
                            .nth(1)
                            .and_then(|r| r.trim_end_matches('"').parse().ok())
                    } else {
                        None
                    }
                })
                .collect();
            if !hinted.is_empty() && !hinted.contains(&v) {
                risk.add(30, format!("UA says Chrome/{v} but client hints disagree"));
            }
        }
        (Some(v), None, None) if secure_context && v >= 90 && h.get("sec-fetch-mode").is_some() => {
            risk.add(10, "Chromium UA without client hints");
        }
        _ => {}
    }
    if ua_l.contains("headless") {
        risk.add(30, "headless browser");
    }
}

/// Per-client sliding-window behaviour.
#[derive(Debug)]
struct Window {
    hits: VecDeque<(Instant, bool)>, // (time, is_page)
    paths: HashSet<u64>,
    paths_reset: Instant,
    last_seen: Instant,
}

/// Behaviour tracker keyed by client IP.
#[derive(Debug, Default)]
pub struct Behavior {
    map: DashMap<IpAddr, Window>,
}

const WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, Default)]
pub struct BehaviorSnapshot {
    pub requests: usize,
    pub pages: usize,
    pub assets: usize,
    pub distinct_paths: usize,
}

impl Behavior {
    pub fn record(&self, ip: IpAddr, path_hash: u64, is_page: bool) -> BehaviorSnapshot {
        let now = Instant::now();
        let mut w = self.map.entry(ip).or_insert_with(|| Window {
            hits: VecDeque::new(),
            paths: HashSet::new(),
            paths_reset: now,
            last_seen: now,
        });
        while let Some((t, _)) = w.hits.front() {
            if now.duration_since(*t) > WINDOW {
                w.hits.pop_front();
            } else {
                break;
            }
        }
        if w.hits.len() < 10_000 {
            w.hits.push_back((now, is_page));
        }
        if now.duration_since(w.paths_reset) > WINDOW {
            w.paths.clear();
            w.paths_reset = now;
        }
        if w.paths.len() < 10_000 {
            w.paths.insert(path_hash);
        }
        w.last_seen = now;
        let pages = w.hits.iter().filter(|(_, p)| *p).count();
        BehaviorSnapshot {
            requests: w.hits.len(),
            pages,
            assets: w.hits.len() - pages,
            distinct_paths: w.paths.len(),
        }
    }

    pub fn tracked(&self) -> usize {
        self.map.len()
    }

    /// Drop idle clients. Call periodically.
    pub fn gc(&self) {
        let now = Instant::now();
        self.map
            .retain(|_, w| now.duration_since(w.last_seen) < WINDOW * 5);
    }
}

pub fn behavior_signals(s: BehaviorSnapshot, rate_limit: u32, risk: &mut Risk) {
    if s.requests as u32 > rate_limit {
        risk.add(30, format!("{} requests in the last minute", s.requests));
    }
    // Browsers fetch CSS/JS/images with pages; scrapers fetch documents only.
    if s.pages >= 15 && s.assets * 10 < s.pages {
        risk.add(
            35,
            format!("{} pages but only {} assets in a minute", s.pages, s.assets),
        );
    }
    if s.distinct_paths > 60 {
        risk.add(
            25,
            format!("{} distinct paths in a minute", s.distinct_paths),
        );
    }
}

/// Guess whether a path is a sub-resource rather than a page.
pub fn looks_like_asset(path: &str, h: &HeaderMap) -> bool {
    if let Some(dest) = header(h, "sec-fetch-dest") {
        return dest != "document" && dest != "iframe";
    }
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    const EXT: &[&str] = &[
        ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".map", ".json", ".mp4", ".webm",
    ];
    EXT.iter().any(|e| p.ends_with(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn hm(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, HeaderValue::from_static(v));
        }
        h
    }

    const CHROME: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    #[test]
    fn real_chrome_scores_zero() {
        let h = hm(&[
            ("user-agent", CHROME),
            ("accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
            ("accept-language", "en-US,en;q=0.9"),
            ("accept-encoding", "gzip, deflate, br, zstd"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
            (
                "sec-ch-ua",
                "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
            ),
        ]);
        let mut r = Risk::default();
        header_signals(&Method::GET, Version::HTTP_11, &h, true, &mut r);
        assert_eq!(r.score, 0, "{:?}", r.reasons);
    }

    #[test]
    fn python_with_chrome_ua_is_caught() {
        let h = hm(&[
            ("user-agent", CHROME),
            ("accept", "*/*"),
            ("accept-encoding", "gzip"),
        ]);
        let mut r = Risk::default();
        header_signals(&Method::GET, Version::HTTP_11, &h, true, &mut r);
        assert!(r.score >= 30, "{:?}", r.reasons);
    }

    #[test]
    fn mismatched_client_hints() {
        let h = hm(&[
            ("user-agent", CHROME),
            ("accept", "text/html"),
            ("accept-language", "en"),
            ("accept-encoding", "gzip"),
            ("sec-fetch-mode", "navigate"),
            ("sec-ch-ua", "\"Chromium\";v=\"99\""),
        ]);
        let mut r = Risk::default();
        header_signals(&Method::GET, Version::HTTP_11, &h, true, &mut r);
        assert!(
            r.reasons
                .iter()
                .any(|x| x.contains("client hints disagree"))
        );
    }

    #[test]
    fn curl_flagged() {
        let h = hm(&[("user-agent", "curl/8.5.0")]);
        let mut r = Risk::default();
        header_signals(&Method::GET, Version::HTTP_11, &h, true, &mut r);
        assert!(r.score >= 50);
    }

    #[test]
    fn scraper_behaviour() {
        let b = Behavior::default();
        let ip: IpAddr = "1.1.1.1".parse().unwrap_or_else(|_| unreachable!());
        let mut snap = BehaviorSnapshot::default();
        for i in 0..80u64 {
            snap = b.record(ip, i, true);
        }
        let mut r = Risk::default();
        behavior_signals(snap, 120, &mut r);
        assert!(r.score >= 60, "{:?}", r.reasons);
    }

    #[test]
    fn declared_agents() {
        assert_eq!(
            declared_ai_agent("mozilla/5.0 gptbot/1.2").map(|b| b.category),
            Some("ai_training")
        );
        assert!(declared_search_engine("mozilla/5.0 (compatible; googlebot/2.1)").is_some());
    }
}
