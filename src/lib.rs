//! Vexil — a self-hosted reverse proxy that tells verified AI agents, search
//! engines, browsers and scrapers apart, and treats each according to your policy.
//!
//! Pipeline per request:
//! 1. Web Bot Auth (RFC 9421 signatures) → cryptographic identity
//! 2. Forward-confirmed reverse DNS → real vs. fake search-engine crawlers
//! 3. Self-declared AI agents → per-category policy
//! 4. Honeypot memory, header consistency, behaviour → risk score with reasons
//! 5. Clearance cookie (bound to network + UA, revoked when shared)
//! 6. Allow · adaptive proof-of-work · deny · labyrinth tarpit
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod admin;
pub mod botauth;
pub mod canary;
pub mod config;
pub mod engine;
pub mod error;
pub mod labyrinth;
pub mod net;
pub mod pow;
pub mod rdns;
pub mod server;
pub mod signals;
pub mod stats;

pub use config::Config;
pub use engine::Vexil;
pub use error::VexilError;
