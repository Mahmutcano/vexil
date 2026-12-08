# Getting your bot verified by Vexil sites

Vexil sites recognise bots that sign their requests with **Web Bot Auth** (IETF draft, built on RFC 9421 HTTP Message Signatures). Signing is free, takes a few minutes to set up, and is the same mechanism other Web Bot Auth verifiers use.

## 1. Create a key

```bash
vexil keygen --out mybot.key
```

The command prints a JWKS. Publish it at:

```
https://<your-domain>/.well-known/http-message-signatures-directory
Content-Type: application/http-message-signatures-directory+json
```

## 2. Sign every request

Each request carries `Signature-Input` and `Signature` headers (and optionally `Signature-Agent`) with:

- `tag="web-bot-auth"`
- `keyid` = the JWK thumbprint of your key
- `created` and `expires`, kept short (around a minute)
- a fresh random `nonce` for **every** request. Vexil rejects a reused nonce as a replay.
- `@authority` among the covered components

To test against a site:

```bash
vexil sign-request --key mybot.key --authority example.com
# Signature-Input: sig1=("@authority");keyid="…";nonce="…";tag="web-bot-auth";alg="ed25519";created=…;expires=…
# Signature: sig1=:…:
curl https://example.com/ -H 'Signature-Input: …' -H 'Signature: …'
```

Libraries: [`web-bot-auth`](https://crates.io/crates/web-bot-auth) (Rust) and Cloudflare's TypeScript implementation.

## 3. Ask site owners to add you

Site owners decide by category: `ai_training`, `ai_search`, `ai_assistant`, `search`, `monitoring` or `other`. Pick the category that honestly describes the traffic. Training crawlers are denied by default.

```toml
[[bots]]
name = "MyBot"
category = "ai_assistant"
directory = "https://mybot.example/.well-known/http-message-signatures-directory"
```

## Rules of the road

- Respect robots.txt. The labyrinth entrance is `Disallow`ed in it, so a bot that ignores robots.txt traps itself.
- Rotate keys by publishing the new key in the directory before you start using it. Vexil refreshes directories every hour.
