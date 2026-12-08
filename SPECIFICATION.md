# Vexil specification (v0.1)

## 1. Goals

1. Let **identifiable** automated clients through on the site owner's terms: signed AI agents and verified search engines.
2. Make **unidentified scraping** expensive: proof-of-work, decoys, tarpits.
3. Keep **real visitors** out of the way: no CAPTCHA, and usually no challenge at all.
4. Make **every decision explainable**: each point in a score comes with a reason.

## 2. Threat model

| Adversary | What they do | Vexil's answer |
|---|---|---|
| Honest AI crawler (GPTBot, ClaudeBot …) | Announces itself in the UA | Per-category policy (`ai_policy.unverified`) |
| Signed AI agent | Web Bot Auth signature | Verified → per-category policy (`ai_policy.verified`) |
| UA spoofer | Copies Googlebot's or a known agent's UA | rDNS / signature fails → **spoofed** → labyrinth |
| Signature replayer | Re-sends a captured signed request | Nonce cache → rejected |
| Cross-site signature reuse | Sends a signature made for another host | `@authority` is covered → rejected |
| HTTP library scraper | Uses curl / requests / httpx with a fake browser UA | Header-consistency signals → challenge |
| Headless browser farm | Solves the PoW once, shares the cookie | Cookie bound to /24 + UA; too many networks → revoked |
| Patient headless browser | Solves the PoW, then crawls | Behaviour signals (page/asset ratio, breadth, rate) + honeypot → labyrinth |
| Robots.txt ignorer | Follows every link | Hidden honeypot link `Disallow`ed in robots.txt → trapped |
| Attacker targeting Vexil | Opens thousands of slow connections | Header-read timeout, tarpit concurrency cap, bounded caches |
| Header forger | Sends `X-Forwarded-For` or `X-Vexil-Bot` | XFF trusted only from configured proxies; `X-Vexil-*` stripped |

Out of scope for v0.1: TLS fingerprinting, distributed state, residential-proxy reputation feeds.

## 3. Pipeline

Steps run in order. The first terminal step wins.

```
0. internal paths
   POST /.vexil/verify            → redeem PoW, set clearance cookie
   <labyrinth_prefix>*            → mark client trapped (trap_ttl), serve labyrinth
   GET /robots.txt                → upstream robots.txt + Disallow in every group
1. admin override for client IP   → terminal
2. bypass_paths prefix            → allow (terminal)
3. Web Bot Auth
   no Signature-Input w/ web-bot-auth tag → continue
   keyid unknown                  → +10, continue
   invalid / expired / replay / wrong host → spoofed policy (terminal)
   valid                          → ai_policy.verified[category] (terminal)
4. Search-engine claim in UA
   FCrDNS verified                → ai_policy.search_engines (terminal)
   DNS answered, not the vendor   → spoofed policy (terminal)
   DNS timeout / error            → +40, continue (never proof by itself)
5. Self-declared AI agent in UA   → ai_policy.unverified[category] (terminal)
6. Score
   trapped earlier                → +70
   header consistency             → see §4
   behaviour (60 s window)        → see §5
   clearance cookie               → valid: cleared · shared: revoke, +60
7. Action
   score ≥ labyrinth_threshold    → labyrinth
   cleared                        → allow
   score ≥ challenge_threshold
     or (challenge_all ∧ navigation) → challenge (non-navigations: 403)
   otherwise                      → allow
```

`strict` mode multiplies both thresholds by ⅔ and turns on `challenge_all`. `observe` mode runs the whole pipeline and logs the result, but always allows. Internal paths (step 0) still work in `observe` mode.

## 4. Header-consistency signals

These apply only when the UA claims to be a mainstream browser (Mozilla/… with Chrome, Firefox or Safari).

| Signal | Points | Rationale |
|---|---|---|
| Empty UA | 60 | Browsers always send one |
| HTTP library / automation token | 50 | `curl/`, `python-requests`, `httpx`, `go-http-client`, `headlesschrome`, `playwright` … |
| HTTP/1.0 | 20 | Obsolete for browsers |
| No `Accept-Language` | 20 | Browsers always send it |
| No `Accept-Encoding` | 15 | Browsers always send it |
| Navigation without `text/html` in `Accept` | 15 | |
| Modern browser, secure context, no `Sec-Fetch-Mode` | 25 | Chrome 76+, Firefox 90+, Safari 16.4+ send Fetch Metadata |
| Firefox UA sending `sec-ch-ua` | 30 | Only Chromium sends client hints |
| Chrome UA whose `sec-ch-ua` brand versions do not include the UA major version | 30 | Copied UA, stale hints |
| Chromium ≥ 90, secure context, Fetch Metadata present, no client hints | 10 | Weak signal |
| `headless` in UA | 30 | |

The secure-context checks run only when `public_https = true`, because browsers omit these headers on plain-HTTP origins.

## 5. Behaviour signals

Each client IP has a 60 s sliding window (at most 10 000 entries, collected 5 minutes after the client goes idle).

| Signal | Points |
|---|---|
| requests > `rate_limit_per_min` | 30 |
| ≥ 15 pages with assets < 10 % of pages | 35 |
| > 60 distinct paths | 25 |

A request counts as an asset when `Sec-Fetch-Dest` is something other than `document`/`iframe`, or, without that header, by file extension.

## 6. Proof-of-work

- Token: `base64url(ts|difficulty|prefix|ua_hash|rnd) "." HMAC-SHA256(key, body)`. The key is derived from `server.secret`.
- Work: find a `nonce` such that `SHA-256(token ‖ nonce)` has at least `difficulty` leading zero bits.
- Difficulty: `min(pow_max_difficulty, pow_difficulty + ⌊(score − challenge_threshold) / 15⌋)`.
- Redemption checks: valid MAC, age ≤ 300 s, same network prefix, same UA hash, enough work, token not already used.
- Client: pure-JS SHA-256 in Web Workers, one per core (up to 8). There is no per-hash `crypto.subtle` round-trip.
- Expected cost: 2^d hashes. At d = 16 that is about 65 k hashes, typically well under a second on a laptop.

## 7. Clearance cookie

`vexil_clearance = base64url(id|exp|prefix|ua_hash) "." HMAC`, set with `HttpOnly; SameSite=Lax; Secure` (when `public_https`) and `Max-Age = clearance_ttl_secs`.

When a cookie arrives, Vexil checks the MAC, the expiry and the UA hash. It then adds the client's current network prefix to that cookie id's set of networks. Once the set grows beyond `cookie_max_networks` (default 3), the id is revoked until it expires. This tolerates a phone moving between Wi-Fi and mobile data, but not a cookie copied across a proxy pool.

## 8. Labyrinth

- The seed for each page is `SHA-256(key ‖ path)`, fed into SplitMix64. The same URL always yields the same page, and nothing is stored.
- Each page has 3–6 paragraphs and 5–8 links, all inside `labyrinth_prefix`.
- Every page sends `X-Robots-Tag: noindex, nofollow` and `<meta name="robots" content="noindex,nofollow">`.
- The tarpit streams 64-byte chunks every `labyrinth_tarpit_delay_ms` milliseconds. A semaphore caps concurrent tarpits at `labyrinth_max_concurrent`; when it is full, the page is served immediately.

## 9. Honeypot

- Entrance: `labyrinth_prefix + hex(SHA-256(key ‖ "entrance"))[..12] + "/"`.
- It is injected into HTML responses for navigations (status 200, no `Content-Encoding`) by a streaming lol_html rewriter. Memory use stays bounded, and if rewriting fails the original bytes are passed through.
- The link carries `rel=nofollow`, `aria-hidden=true` and `tabindex=-1` and is positioned off-screen, so humans, keyboard users and screen readers never reach it.
- When `canary_force_identity` is on, navigations ask the upstream for `Accept-Encoding: identity` so the HTML can be rewritten.
- robots.txt gets `Disallow: <labyrinth_prefix>` in **every** user-agent group, because a crawler obeys only the most specific group that matches it. A `*` group is added if none exists.

## 10. Web Bot Auth

- Vexil implements `draft-ietf-webbotauth-httpsig-protocol` on RFC 9421, using the `web-bot-auth` crate.
- Covered components are resolved from the request. `@authority` is taken from `Host`, so a signature made for another host fails.
- `keyid` must be the JWK thumbprint of a key from a configured bot (inline key, JWKS file, or an HTTPS directory fetched at start-up and then every hour).
- Signatures fail closed when `created` is in the future or `expires` has passed. HMAC algorithms are rejected.
- Nonces: `(keyid, nonce)` pairs are kept until `expires`, and a repeat is treated as a replay. A signature without a nonce is rejected when `reject_replayed_nonces = true`.
- Vexil never fetches URLs from `Signature-Agent` headers.

## 11. Upstream contract

Vexil adds these headers to every forwarded request: `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Vexil-Score`, and `X-Vexil-Bot` (verified or declared bot name). Hop-by-hop headers are removed in both directions. WebSocket upgrades are tunnelled.
