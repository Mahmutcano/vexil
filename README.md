<div align="center">

# Vexil

**A self-hosted reverse proxy that verifies AI agents, catches spoofed crawlers and traps scrapers, with no CAPTCHAs for real people.**

[![CI](https://github.com/Mahmutcano/vexil/actions/workflows/ci.yml/badge.svg)](https://github.com/Mahmutcano/vexil/actions)
![Rust](https://img.shields.io/badge/rust-1.85%2B-orange)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

</div>

AI crawlers now make up a large share of traffic on many sites. Most bot walls treat this as a yes/no question and put the same proof-of-work in front of everyone. Vexil asks a different question: **who is this, and can they prove it?**

- **AI agents that sign their requests** with [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/) (IETF, built on RFC 9421 HTTP Message Signatures) are verified cryptographically. Your policy then lets them in or keeps them out by category, for example *allow AI assistants, deny training crawlers*.
- **Search engines** are verified with forward-confirmed reverse DNS, the check Google and Bing document themselves. The real Googlebot is never challenged, so your SEO stays intact. A fake "Googlebot" ends up in the labyrinth.
- **Everyone else gets a risk score** built from several independent signals. Each point comes with a reason you can read on the dashboard.
- **Scrapers** get an adaptive proof-of-work challenge, or an endless labyrinth of decoy pages streamed very slowly.

```
          ┌───────────────────────── Vexil ──────────────────────────┐
request ─▶│ 1 Web Bot Auth ─▶ 2 rDNS ─▶ 3 declared AI ─▶ 4 signals ─▶│─▶ allow  ─▶ upstream
          │   (RFC 9421)     search      agents         score +      │─▶ PoW challenge (adaptive)
          │                  engines                    reasons      │─▶ deny (policy)
          └──────────────────────────────────────────────────────────┘─▶ labyrinth + tarpit
```

## Why another bot wall?

| | Vexil | PoW walls (e.g. Anubis) | Tarpits (e.g. iocaine, Nepenthes) |
|---|---|---|---|
| Verifies signed AI agents (Web Bot Auth) | ✅ | not built in at the time of writing | ❌ |
| Real vs. fake Googlebot (reverse DNS) | ✅ | allow-lists by UA / IP ranges | ❌ |
| Real visitors see a challenge | only when the signals add up (or `challenge_all`) | everyone, on first visit | never |
| Cookie bound to network and UA, revoked if shared | ✅ | ❌ | n/a |
| Honeypot link + robots.txt trap | ✅ | ❌ | partly |
| Endless decoy pages, rate-limited tarpit | ✅ | ❌ | ✅ |
| Explains every decision | ✅ dashboard + logs | partly | ❌ |

All of these are good projects. Vexil combines their ideas behind one identity-first pipeline. Corrections to this table are welcome; please open an issue.

## Quick start

```bash
cargo install vexil-proxy            # or: cargo build --release
vexil init                           # writes vexil.toml with fresh secrets
$EDITOR vexil.toml                   # set upstream_url
vexil start
```

Put Vexil behind your TLS terminator (Caddy, nginx, a load balancer) and in front of your app:

```
client ─TLS─▶ Caddy/nginx ─▶ Vexil :8080 ─▶ your app :3000
```

Add the terminator's address to `trusted_proxies` so `X-Forwarded-For` is honoured (it is ignored from anyone else). The dashboard runs on `http://127.0.0.1:9877`; log in with `admin_token`.

Start in `mode = "observe"` for a few days: Vexil scores and logs everything but blocks nothing. Then switch to `balanced`.

## How a decision is made

| Step | Signal | Effect |
|---|---|---|
| 1 | Valid Web Bot Auth signature from a configured bot | category policy (`allow` / `deny` / …) |
| 1 | Signature present but invalid, expired, replayed or made for another host | **spoofed** → labyrinth |
| 2 | UA claims Googlebot / Bingbot / Applebot / Yandex / Baidu | rDNS verified → allow · mismatch → **spoofed** |
| 3 | UA announces an AI agent (GPTBot, ClaudeBot, CCBot, PerplexityBot, …) without a signature | `ai_policy.unverified` |
| 4 | Previously fetched the honeypot link | +70 |
| 4 | No UA · HTTP library UA · headless browser | +60 · +50 · +30 |
| 4 | Browser UA without `Accept-Language` / `Accept-Encoding` / `Sec-Fetch-*` | +20 / +15 / +25 |
| 4 | Chrome UA whose `sec-ch-ua` version disagrees · Firefox UA sending client hints | +30 |
| 4 | > `rate_limit_per_min` requests · many pages with no CSS/JS/images · > 60 distinct paths per minute | +30 · +35 · +25 |
| 5 | Clearance cookie seen from more than `cookie_max_networks` networks | revoked, +60 |

**Score ≥ 30 → proof-of-work, score ≥ 90 → labyrinth.** Both thresholds can be configured. The challenge gets harder as the score rises (16 → 22 bits by default). A valid clearance cookie skips the challenge, but it does not skip the labyrinth threshold: a client that behaves like a scraper after solving one challenge is still caught.

The full algorithm and threat model are in [SPECIFICATION.md](SPECIFICATION.md).

## Web Bot Auth for bot operators

```bash
vexil keygen --out mybot.key     # prints the JWKS to publish at
                                 # /.well-known/http-message-signatures-directory
vexil sign-request --key mybot.key --authority example.com
# → Signature-Input / Signature headers you can try with curl
```

Site owners add your bot like this:

```toml
[[bots]]
name = "MyBot"
category = "ai_assistant"   # ai_training | ai_search | ai_assistant | search | monitoring | other
directory = "https://mybot.example/.well-known/http-message-signatures-directory"
```

Vexil fetches only the directories listed in its config. It never fetches a URL taken from a request header, which rules out SSRF and key-fetch amplification. Nonces are tracked so a signature cannot be replayed.

## Admin API

All endpoints require `Authorization: Bearer <admin_token>`.

| Method | Path | |
|---|---|---|
| GET | `/api/stats` | counters, top bots, runtime info |
| GET | `/api/events?limit=100&flagged=1` | recent decisions with reasons |
| GET | `/api/rules` | active IP overrides |
| POST | `/api/rules/override` | `{"ip":"203.0.113.7","action":"deny","ttl_secs":3600}` (action: `allow`, `deny`, `challenge`, `labyrinth` or `clear`) |

## Performance

On a 2-vCPU cloud sandbox, with the load generator, the upstream and Vexil all sharing those two cores (`cargo run --release --example bench`):

| | p50 | p99 |
|---|---|---|
| direct to upstream | 7.7 µs | 23 µs |
| through Vexil | 21.8 µs | 48 µs |
| **added latency** | **≈ 14 µs** | |

The decision pipeline itself averages about 5 µs per request. The bench process, including the upstream and the clients, stays under 20 MB RSS. The release binary is about 12 MB. These numbers come from an unrepresentative machine. Run the bench on your own hardware before you rely on them.

## Security notes

- `X-Forwarded-For` is trusted only from `trusted_proxies`, and Vexil takes the right-most untrusted hop.
- Clients cannot forge Vexil's own `X-Vexil-*` headers; incoming ones are stripped. Your app receives `X-Vexil-Score` and `X-Vexil-Bot`.
- Challenges are stateless and HMAC-signed, valid for 5 minutes and usable once. They are bound to the client's network (/24 or /48) and its User-Agent.
- Every labyrinth page carries `noindex, nofollow`, and the labyrinth entrance is `Disallow`ed in **every** robots.txt group. Search engines never index decoys.
- The tarpit has a concurrency cap (`labyrinth_max_concurrent`). Beyond the cap, decoys are served instantly, so the tarpit cannot be used to exhaust Vexil itself.
- Slowloris protection: a 10 s header-read timeout. Request bodies are size-limited, and an unreachable upstream returns 502/504 instead of hanging.
- The crate uses `#![forbid(unsafe_code)]` and denies `unwrap`, `expect` and `panic` in non-test code.

## Limitations (v0.1)

- The upstream must be plain `http://`; terminate TLS in front of Vexil.
- Single node: state is kept in memory and resets on restart.
- No TLS fingerprinting (JA3/JA4), because Vexil does not terminate TLS itself.
- The proof-of-work raises the cost of scraping; it does not make scraping impossible. A determined operator with real browsers can still solve it. That is why the behaviour and honeypot signals exist.
- Web Bot Auth is still an IETF draft, and few crawlers sign their requests yet. Vexil follows `draft-ietf-webbotauth-httpsig-protocol` through Cloudflare's [`web-bot-auth`](https://crates.io/crates/web-bot-auth) crate.

## Roadmap

TLS termination with JA4 fingerprints · Redis-backed shared state · Prometheus metrics · per-path policies · Signature-Agent directory discovery with an allow-list · `llms.txt`-aware policies

## License

MIT OR Apache-2.0
