# Changelog

## [0.3.4] - 2026-12-27

### Added
- `resend <session_id>` mails a licence again
- `holds` lists mails that could not be sent

### Changed
- Starts without Stripe; failed webhooks are retried by Stripe
- Webhook endpoint: add `charge.dispute.closed`, `charge.dispute.funds_withdrawn` and `charge.dispute.funds_reinstated`
- The licence page is not cached and loads no analytics

### Fixed
- A won dispute reinstates the licence
- Refunds and disputes with a lost event are found by the daily run
- Open requests finish on shutdown

## [0.3.3] - 2026-12-23

### Added
- The shop reconciles paid sessions at startup and daily
- Card statements name the shop (`SIGNET` suffix)

## [0.3.2] - 2026-12-15

### Security
- lettre 0.11.26 and polymail 0.1.9 (RustSec advisories)

## [0.3.1] - 2026-12-07

### Security
- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650)

## [0.3.0] - 2026-12-07

### Added
- v2 licenses signed with ML-DSA-65 + Ed25519 (RFC 10073); both signatures must verify
- `signetlib`: `Verifier`, `TrustedKey`, `IssuerKey`, `LegacyV1`; no `ed25519-dalek` types in the API
- `signet-issuer reissue` and `allowlist`; `signet-shop reissue` and `allowlist`
- `signet-issuer verify --v1-allowlist` and `--legacy-key` for v1 blobs

### Changed
- Key files are DER (`private.der`, `public.der`, `web-private.der`, `web-public.der`); `keygen` writes these
- The shop signs with `web-private.der`
- v1 (Ed25519) licenses verify only when listed in an embedded allowlist
- `decode_and_verify` and `decode_and_verify_any` removed (breaking for library users)
- Shop database migration `0004`; older shop binaries no longer start against a migrated database

### Security
- Shop outbound TLS uses aws-lc-rs with post-quantum key exchange preferred
- polymail 0.1.8

## [0.2.0] - 2026-12-03

### Changed
- `signetlib` takes `ed25519-dalek` 3 key types (breaking for library users)
- Existing keys and licenses stay valid

### Security
- curve25519-dalek 5.1.0 (RUSTSEC-2026-0620)
- lettre, url and pulldown-cmark updated for RustSec advisories

## [0.1.7] - 2026-10-24

### Changed
- Prices are net in both tax modes; Stripe Tax adds VAT at checkout
- Products carry the downloadable-software tax code

## [0.1.6] - 2026-10-24

### Security
- tokio 1.54.1, rustls-webpki 0.103.16 and ctutils 0.4.5 (RUSTSEC-2026-0381, -0385, -0386)

## [0.1.5] - 2026-10-24

### Added
- `signet-shop dismiss` closes any open hold without issuing a license
- `signet-shop provision-stripe --dry-run` previews changes using Stripe reads only

### Changed
- Revoked licenses are no longer served on the success page or download
- Unsent mail for a revoked license is dropped
- `release` only accepts Checkout Session ids; other holds use `dismiss`
- `stripe-edge` pinned to `v0.1.3`

### Fixed
- Signed webhook events the shop can't process are held instead of rejected
- Session id is read from the slimmed `SessionCompleted` event

## [0.1.4] - 2026-10-22

### Added
- Stripe through the shared `stripe-edge` crate, pinned to `v0.1.0`
- `signet-shop holds`, `release` and `reconcile` operator commands
- Mail outbox with retries instead of send-on-insert
- Refunds and disputes revoke the license; a reversal before fulfilment holds the sale
- The charge is checked before minting, so a refunded or disputed payment is held
- Unresolvable refunds and disputes are held under `charge:<id>` and closed with `release`

### Changed
- Livemode is read from the Stripe account at startup
- Checkout tags sessions with `metadata.service`; other apps' events on a shared account are ignored
- The webhook fulfils the session as read back from Stripe, not the event payload
- Default log filter is `info,stripe=error`

### Fixed
- Underpaid, wrong-currency and wrong-mode payments are held for review instead of failing silently

## [0.1.3] - 2026-08-08

### Added
- Separate revocable web signing keys: `signet-issuer keygen --web` mints `web-{private,public}.bin`; the shop now loads only the web key, so the root key stays offline and a shop compromise is fixed by rotating the web key
- `signetlib`: `decode_and_verify_any` verifies a license against multiple public keys (root + web)
- Weekly scheduled CI run of `cargo deny check advisories` that fails on new advisories

### Changed
- Fulfillment cross-checks the paid amount, currency, and livemode against the catalog SKU before issuing a license
- Buyer-typed company/name fields are sanitized (control characters stripped, capped) before reaching emails and signed claims
- License verification uses strict Ed25519 signature checking and rejects oversized blobs before parsing
- Catalog validation rejects non-positive prices and unreasonable term lengths
- Docker image runs as a non-root user
- Buyer purchase emails retry once on transient failure and log loudly on permanent failure

### Fixed
- `BASE_URL` with a trailing slash no longer breaks the post-payment redirect
- `keygen` no longer leaves a private key with loose permissions when overwriting with `--force`
- Ledger files are created readable only by the owner (0600)
- Stripe webhook payloads (buyer PII) are kept out of logs

## [0.1.2] - 2026-07-09

### Added
- Optional purchase emails: buyer license and operator sale notice (SMTP or Lettermint)

### Changed
- Shop requires an https `BASE_URL` (plain http allowed for localhost)
- `signetlib` reports failures through its own error type instead of `anyhow`

### Fixed
- Unknown or expired checkout sessions show a "not found" page
- Rate limiter prunes stale per-IP state

## [0.1.1] - 2026-07-08

### Changed
- Renamed the library crate `signet-core` to `signetlib`; imports become `signetlib::`

### Added
- `signetlib` published to crates.io on tagged releases (`cargo add signetlib`)

## [0.1.0] - 2026-07-07

### Added
- `signet-core`: signed license claims, codec, and issuing
- `signet-issuer`: CLI to mint and sign licenses
- `signet-shop`: axum storefront selling licenses via Stripe Checkout
- SQLite-backed fulfilment with idempotent, per-session license minting
- TOML-driven product catalog and markdown content pages
- Themeable templates with static asset serving and rate limiting
- Docker image and multi-arch release binaries
