//! The labyrinth: an endless, deterministic graph of decoy pages, streamed slowly.
//!
//! * Deterministic — the same URL always yields the same page, so revisits look
//!   like a real site and caching crawlers cannot tell it apart by flapping content.
//! * Cheap — pages are generated from a keyed hash of the path; nothing is stored.
//! * Safe for search engines — every page carries `noindex, nofollow` (header and
//!   meta) and the entrance is `Disallow`ed in robots.txt, so well-behaved
//!   crawlers never enter and nothing leaks into search results.
//! * Bounded — a semaphore caps concurrent tarpits so the defence cannot be
//!   turned against Vexil itself.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

const WORDS: &[&str] = &[
    "system",
    "archive",
    "network",
    "quarterly",
    "analysis",
    "framework",
    "protocol",
    "review",
    "summary",
    "process",
    "design",
    "theory",
    "report",
    "migration",
    "baseline",
    "signal",
    "history",
    "volume",
    "index",
    "record",
    "catalog",
    "structure",
    "method",
    "survey",
    "evaluation",
    "notes",
    "edition",
    "release",
    "module",
    "density",
    "estimate",
    "pattern",
    "regional",
    "internal",
    "applied",
    "general",
    "extended",
    "revised",
    "annual",
    "primary",
    "secondary",
    "historical",
    "comparative",
    "technical",
    "practical",
    "standard",
    "modern",
    "classic",
    "open",
    "public",
    "field",
    "study",
    "model",
    "sample",
    "measure",
    "factor",
    "outline",
    "chapter",
    "appendix",
    "reference",
    "topic",
    "section",
    "overview",
    "detail",
];

/// Small deterministic PRNG (SplitMix64) seeded from the page hash.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn word(&mut self) -> &'static str {
        WORDS[self.below(WORDS.len())]
    }
}

pub struct Labyrinth {
    key: Vec<u8>,
    prefix: String,
    delay: Duration,
    permits: Arc<Semaphore>,
    capacity: usize,
}

fn capitalize(w: &str) -> String {
    let mut c = w.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

impl Labyrinth {
    pub fn new(secret: &str, prefix: &str, delay: Duration, max_concurrent: usize) -> Self {
        Self {
            key: Sha256::digest(format!("vexil-labyrinth:{secret}").as_bytes()).to_vec(),
            prefix: prefix.to_string(),
            delay,
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
            capacity: max_concurrent.max(1),
        }
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Tarpit connections currently held open.
    pub fn in_use(&self) -> usize {
        self.capacity
            .saturating_sub(self.permits.available_permits())
    }

    pub fn is_labyrinth_path(&self, path: &str) -> bool {
        path.starts_with(&self.prefix)
    }

    /// A stable entrance URL (used for the canary link and robots.txt).
    pub fn entrance(&self) -> String {
        let d = Sha256::digest([self.key.as_slice(), b"entrance"].concat());
        format!("{}{}/", self.prefix, hex::encode(&d[..6]))
    }

    fn seed(&self, path: &str) -> u64 {
        let d = Sha256::digest([self.key.as_slice(), path.as_bytes()].concat());
        let mut b = [0u8; 8];
        b.copy_from_slice(&d[..8]);
        u64::from_le_bytes(b)
    }

    fn link(&self, rng: &mut Rng) -> (String, String) {
        let id = format!("{:012x}", rng.next() & 0xffff_ffff_ffff);
        let slug = format!("{}-{}", rng.word(), rng.word());
        let text = format!("{} {}", capitalize(rng.word()), rng.word());
        (format!("{}{id}/{slug}", self.prefix), text)
    }

    fn sentence(rng: &mut Rng) -> String {
        let n = 8 + rng.below(12);
        let mut s = capitalize(rng.word());
        for _ in 1..n {
            s.push(' ');
            s.push_str(rng.word());
        }
        s.push('.');
        s
    }

    /// Render the page for `path` as a list of chunks.
    pub fn page_chunks(&self, path: &str) -> Vec<String> {
        let mut rng = Rng(self.seed(path));
        let title = format!("{} {} {}", capitalize(rng.word()), rng.word(), rng.word());
        let mut chunks = vec![format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>{title}</title></head><body><h1>{title}</h1>\n"
        )];
        let paragraphs = 3 + rng.below(4);
        for _ in 0..paragraphs {
            let mut p = String::from("<p>");
            for _ in 0..(3 + rng.below(4)) {
                p.push_str(&Self::sentence(&mut rng));
                p.push(' ');
            }
            if rng.below(2) == 0 {
                let (href, text) = self.link(&mut rng);
                p.push_str(&format!("See <a href=\"{href}\">{text}</a>."));
            }
            p.push_str("</p>\n");
            chunks.push(p);
        }
        let mut nav = String::from("<ul>\n");
        for _ in 0..(5 + rng.below(4)) {
            let (href, text) = self.link(&mut rng);
            nav.push_str(&format!("<li><a href=\"{href}\">{text}</a></li>\n"));
        }
        nav.push_str("</ul></body></html>\n");
        chunks.push(nav);
        chunks
    }

    /// Start streaming a page. Returns `None` when the tarpit is saturated; the
    /// caller then serves the page immediately instead of holding a connection.
    pub fn stream(
        &self,
        path: &str,
    ) -> Option<tokio_stream::wrappers::ReceiverStream<Result<Bytes, std::io::Error>>> {
        let permit = self.permits.clone().try_acquire_owned().ok()?;
        let chunks = self.page_chunks(path);
        let delay = self.delay;
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tokio::spawn(async move {
            let _permit = permit;
            for c in chunks {
                // Split each chunk further so the drip is steady.
                for piece in c.as_bytes().chunks(64) {
                    tokio::time::sleep(delay).await;
                    if tx.send(Ok(Bytes::copy_from_slice(piece))).await.is_err() {
                        return; // client went away
                    }
                }
            }
        });
        Some(tokio_stream::wrappers::ReceiverStream::new(rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> Labyrinth {
        Labyrinth::new(
            "0123456789abcdef0123456789abcdef",
            "/_vx/",
            Duration::from_millis(1),
            2,
        )
    }

    #[test]
    fn deterministic_and_distinct() {
        let l = lab();
        assert_eq!(l.page_chunks("/_vx/a"), l.page_chunks("/_vx/a"));
        assert_ne!(l.page_chunks("/_vx/a"), l.page_chunks("/_vx/b"));
    }

    #[test]
    fn links_stay_inside() {
        let l = lab();
        let html = l.page_chunks("/_vx/x").concat();
        for part in html.split("href=\"").skip(1) {
            assert!(part.starts_with("/_vx/"), "{part}");
        }
        assert!(html.contains("noindex"));
    }

    #[tokio::test]
    async fn saturates() {
        let l = lab();
        let a = l.stream("/_vx/1");
        let b = l.stream("/_vx/2");
        let c = l.stream("/_vx/3");
        assert!(a.is_some() && b.is_some() && c.is_none());
        assert_eq!(l.in_use(), 2);
    }
}
