# Changelog

## 0.1.0 — 2026-12-08

First release.

- Reverse proxy (HTTP/1.1 and HTTP/2 clients, WebSocket tunnelling, 502/504 on upstream failure, body limits, slowloris timeout)
- Web Bot Auth verification (RFC 9421) with replay protection, inline/JWKS-file/HTTPS-directory keys, and per-category policy
- Forward-confirmed reverse DNS for Googlebot, Bingbot, Applebot, YandexBot and Baiduspider
- Self-declared AI agent policy (24 known agents)
- Risk scoring from header-consistency and behaviour signals, with reasons
- Adaptive proof-of-work (pure-JS SHA-256 in Web Workers) and HMAC clearance cookies bound to network prefix and UA, revoked when shared
- Honeypot link injection (streaming lol_html) and robots.txt augmentation for every user-agent group
- Deterministic labyrinth with a bounded tarpit
- Embedded dashboard and admin API (stats, events, IP overrides)
- CLI: `init`, `start`, `check`, `keygen`, `sign-request`
