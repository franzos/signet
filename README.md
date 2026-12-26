<div align="center">
  <img src="assets/icon.svg" alt="Signet" width="120" height="120" />

  # Signet

  **Sell software licenses without a licensing service.** Sign offline-verifiable license keys with a hybrid ML-DSA-65 + Ed25519 signature, and run a single-binary web shop that sells them through Stripe Checkout. Your apps ship only the public key and verify locally; nothing phones home.

  [![CI](https://github.com/franzos/signet/actions/workflows/ci.yml/badge.svg)](https://github.com/franzos/signet/actions/workflows/ci.yml)
  [![Release](https://github.com/franzos/signet/actions/workflows/release.yml/badge.svg)](https://github.com/franzos/signet/actions/workflows/release.yml)
  [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
  [![Container](https://img.shields.io/badge/ghcr.io-signet--shop-097aba?logo=docker&logoColor=white)](https://github.com/franzos/signet/pkgs/container/signet)

</div>

I wrote Signet to sell licenses for my own self-hosted apps, then realized the machinery is generic: it doesn't know or care what your product is. A license is a small signed blob carrying who bought it, which product line, which features, and when it expires. The app that consumes it needs a few lines to verify a signature. That's the whole idea, and it turns out that's most of what a small software business needs.

There's no license server to run, no runtime dependency, no per-check network call. You keep a signing key offline, your app bakes in the matching public key, and verification is a local signature check. If you want to sell the licenses too, the shop is a single binary you point at Stripe.

<p align="center">
  <img src="docs/screenshots/01-storefront.png" alt="Storefront listing product lines and plans" width="48%">
  <img src="docs/screenshots/02-category-dark.png" alt="Product-line page with per-plan buy buttons (dark theme)" width="48%">
</p>

## What's in the box

A Cargo workspace with three crates:

| Crate | What it is |
| --- | --- |
| `signetlib` | The shared library: license claims, ML-DSA-65 + Ed25519 composite signing, and the wire format. Depend on it (or copy the decoder into your app) to check licenses. |
| `signet-issuer` | An offline CLI: generate per-product keypairs, issue license blobs, verify/inspect them. Runs on an air-gapped box if you like. |
| `signet-shop` | A single-binary web shop: a storefront, Stripe Checkout, and idempotent license fulfillment, all configured from files. |

Two words for one thing: `signetlib` and the CLI call a product line a **product**; the shop's catalog calls it a **category**. A category id selects the signing key and is stamped into the license as its `product` claim. So a purchase in one product line only ever verifies against that line's public key, never another's.

## Documentation

Full documentation is published at **<https://franzos.github.io/signet/>**: the [operator guide](docs/operator-guide.md) (issuing licenses and running the shop) and the [integration guide](docs/integration-guide.md) (verifying licenses in your app).

## signet-issuer (CLI)

### Onboarding a product

    signet-issuer keygen --product acme
    # copy keys/acme/public.der into your app (e.g. src/commercial/public.der), rebuild

The public half is what you ship in the app; the private half signs licenses and never leaves your keychain.

If you run the shop, generate a second keypair for it:

    signet-issuer keygen --product acme --web
    # copy keys/acme/web-public.der into your app alongside public.der

The shop process loads `web-private.der`; the root `private.der` stays offline. Your app's verifier trusts both public keys (via `Verifier`). If the shop host is ever compromised, rotating the web key stops the shop issuing with the old one, but every build already shipped has the old web public key compiled in and keeps accepting licenses signed with the stolen key until customers move to a build without it. Root-signed licenses are unaffected.

### Issuing a license

    signet-issuer issue \
      --product acme \
      --customer "Acme GmbH" \
      --email admin@acme.example \
      --tier business \
      --expires 2027-07-05 \
      --feature orgs --max-orgs 50 \
      --feature saml

Prints the base64 blob to stdout (paste it into your app's license screen) and appends a row to `ledger/<product>.jsonl`. Omit `--expires` for a lifetime license. Repeat `--feature` once per gated feature your app recognizes; `--feature` names and the optional numeric caps are yours to define.

### Verifying / inspecting a blob

    echo "<blob>" | signet-issuer verify --product acme -

### Moving v1 licenses to v2

Licenses signed before the ML-DSA-65 + Ed25519 format are v1 blobs with a bare Ed25519 signature. Two commands cover the move:

    signet-issuer allowlist --product acme > v1-allowlist.txt   # SHA-256 of every v1 blob in the ledger
    signet-issuer reissue --product acme > reissued.tsv         # v2 blob per v1 license, same claims

`allowlist` rebuilds each v1 blob from its ledger row with the v1 `private.bin` (Ed25519 and the claims encoding are deterministic) and prints `<sha256>  <license_id>` per license. `reissue` signs the same claims again as v2, keeping `license_id`, `issued_at` and `expires_at`, prints `<license_id>\t<email>\t<blob>` so you can send each customer their new key, and then appends a v2 ledger row. The [operator guide](docs/operator-guide.md#moving-to-v2-licenses) has the rollout order.

### Keys and ledger layout

    keys/acme/{private,public}.der        ledger/acme.jsonl
    keys/acme/web-{private,public}.der    (shop signing key, optional)
    keys/acme/{,web-}{private,public}.bin (v1 Ed25519 keys, kept for the move to v2)
    keys/globex/{private,public}.der      ledger/globex.jsonl

Private keys are PKCS#8 DER, public keys SubjectPublicKeyInfo DER, both with the `id-MLDSA65-Ed25519-SHA512` OID from RFC 10073, so `openssl asn1parse -inform DER` can read them.

Back up `keys/` offline. Rotating a product's root key invalidates every license already issued for that product (there's no overlap window), so plan to re-issue if you rotate. The web key is the exception: since verifiers accept both keys, it can be rotated without touching root-signed licenses, though apps already shipped keep trusting the old web public key until they're rebuilt without it.

## signet-shop (web app)

A single binary that serves a storefront, sends buyers to Stripe Checkout, and issues plus tracks licenses. It reuses `signetlib` for signing, so a license bought from the shop is byte-for-byte the same shape as a CLI-issued one.

### Configuration

Everything site-specific lives in files, not the binary, so one build runs any shop:

- `catalog.toml` (per-site, git-ignored; path via `CATALOG_PATH`, default `./catalog.toml`) - shop title, `[[category]]` product lines, `[[sku]]` purchasable plans, `[[page]]`/`[[footer_link]]` footer entries, and optional `[analytics]`. Start from `catalog.example.toml`.
- `content/<slug>.md` (per-site, git-ignored; path via `CONTENT_DIR`, default `./content`) - markdown for Terms, Privacy, and the like, served at `/p/<slug>` and read per request so edits need no restart. Starters in `content.example/`.
- `keys/<category>/web-private.der` - the shop's signing key for each category, from `keygen --web` above (mount it; the root `private.der` stays offline).

Environment for `serve`: `STRIPE_API_KEY`, `STRIPE_WEBHOOK_SECRET`, `DATABASE_URL` (SQLite), `BASE_URL`, and optional `KEYS_DIR`, `CONTENT_DIR`, `CATALOG_PATH`, `BIND_ADDR` (default `127.0.0.1:8080`).

Email on purchase (optional, off by default): configure a provider to email the buyer their license and notify the operator of each sale. Settings live in an `[email]` table in `catalog.toml` (built on [polymail](https://github.com/franzos/polymail-rs)'s `ProviderConfig`); every field is overridable by `SIGNET_EMAIL__<FIELD>` env vars, and env always wins, so keep secrets blank in the file and inject them at runtime. Set `from_address` (and optional `from_name`), `operator_address` (optional `operator_name`) for the sale notice, and one `provider`: `lettermint` with `token`, or `smtp` with `host`/`port`/`tls` (`none`|`start_tls`|`implicit`)/`user`/`pass`. Both providers are compiled in; pick one per instance. Omit the section (and set no `SIGNET_EMAIL__PROVIDER`) or set `enabled = false` to disable. See `catalog.example.toml` for the full shape.

### Provisioning Stripe

Define categories and SKUs in `catalog.toml`, then:

    STRIPE_API_KEY=sk_... signet-shop provision-stripe

It creates (or reuses) a Stripe Product + Price per SKU and writes each resolved `stripe_price_id` back into `catalog.toml` (comments preserved). It's idempotent; changing a SKU's `amount_cents` creates a new price and rewrites the id on the next run. The old price stays active until you archive it in Stripe, after the shop is deployed with the new catalog. `--dry-run` prints what each SKU would get using Stripe reads only, and writes nothing.

### Running

    signet-shop serve

The buy flow: a Buy button POSTs to `/checkout`, which redirects to Stripe's hosted Checkout. Stripe collects the buyer's email and a required "Company name" custom field, both embedded in the issued license. After payment the buyer lands on `/success`, which queries Stripe directly and mints the license, so it works even without a webhook; a `/success/download` link serves the license as a file. The `/webhook` endpoint (verified with `STRIPE_WEBHOOK_SECRET`) is the fallback that fulfills when the buyer never returns, or for delayed payment methods. Fulfillment is idempotent, keyed on the Stripe session id, so a license mints exactly once. Issued licenses are recorded in SQLite for tracking and reissue. When email is configured, the buyer is emailed their license (with expiry) and the operator gets a sale notice, queued in the same transaction as the mint and sent by a background loop that retries with backoff; a mail failure never blocks or reverses license delivery.

A paid session that fails a check (amount, currency or mode mismatch, unknown SKU, missing signing key, unreadable charge) is held instead of minted: the buyer sees that the payment is being checked, and the operator gets a hold notice. Before minting, the shop reads the payment's charge and holds a refunded or disputed payment instead (`refund:` or `dispute:` reason), which `release` refuses. A full refund or a dispute marks the license revoked, after which the success page and the download stop serving it and unsent mail for it is dropped; winning the dispute reinstates it. A refund or dispute whose charge Stripe refuses to look up is held under `charge:<id>` with reason `lookup_failed:permanent` and a hold notice. A signed webhook event the shop can't process (wrong live/test mode for the key, unparseable payload) is answered 200 and held under `event:<event id>`. The default log filter is `info,stripe=error`, since async-stripe logs Checkout session ids at WARN. Five commands cover the operator side:

    signet-shop holds [--all]                 # open holds, dead mail, revoked licenses
    signet-shop release <session_id>          # issue the license for a held or dismissed, paid session
    signet-shop resend <session_id>           # mail the license to its buyer again
    signet-shop dismiss <id>                  # close any open hold without issuing a license
    signet-shop reconcile --since YYYY-MM-DD  # fulfil paid sessions a missed webhook left behind

Two more move shop-sold v1 licenses to v2: `signet-shop reissue` re-signs every unrevoked v1 license in the database with its category's web key, once its v1 signature verifies against the `web-public.bin` beside `web-private.der`, so the success page and download serve the v2 blob from then on, and `signet-shop allowlist <category>` prints the v1 allowlist for that category's unrevoked licenses (the v1 blob is kept in the `legacy_blob` column, so this works before and after `reissue`).

See [docs/operator-guide.md](docs/operator-guide.md) for the webhook endpoint setup (pinned API version, events) and restricted-key permissions.

The UI is self-hosted (strict CSP), with a system/light/dark theme toggle and a configurable footer (content pages, links, and a payment-data notice). A configured `[analytics]` host is added to the CSP automatically.

### Docker

A prebuilt image is published to the GitHub Container Registry on every tag:

    docker run --rm -p 8080:8080 \
      -e STRIPE_API_KEY=sk_... \
      -e STRIPE_WEBHOOK_SECRET=whsec_... \
      -e BASE_URL=https://shop.example \
      -e DATABASE_URL=sqlite:///data/signet.db \
      -v "$PWD/catalog.toml:/app/catalog.toml:ro" \
      -v "$PWD/content:/app/content:ro" \
      -v "$PWD/keys:/app/keys:ro" \
      -v signet-data:/data \
      ghcr.io/franzos/signet serve

The container runs as uid 10001, not root. Bind mounts must be readable by that uid; `keygen` writes private keys 0600 owned by you, so `chown 10001 keys/*/web-private.der` (or copy the web keys into a dir the container user can read) before starting. The `signet-data` volume is owned by the right uid automatically on first use.

## Verifying a license in your app

Your app needs the public key(s) and a signature check. Add the library with `cargo add signetlib`; its `Verifier` does it in one call, and the claims are a plain struct you match on. Embed both the root and web public keys so either signer verifies. The gist:

    let root = TrustedKey::from_spki_der(include_bytes!("keys/acme/public.der"))?;
    let web = TrustedKey::from_spki_der(include_bytes!("keys/acme/web-public.der"))?;
    let claims = Verifier::new(vec![root, web]).verify(&blob)?;
    if claims.expires_at.is_some_and(|exp| now >= exp) { /* grace / lock */ }
    for feature in &claims.features { /* unlock */ }

A v1 (Ed25519-only) blob is rejected unless the app also embeds the v1 public keys and an allowlist of the exact v1 blobs you issued (`Verifier::with_legacy_v1`); the [integration guide](docs/integration-guide.md#accepting-v1-licenses) shows how. Applications already in the field keep trusting Ed25519 until customers install a release built this way.

Unknown feature strings and unknown claim fields are ignored on decode, so a newer issuer can add features an older binary hasn't learned yet without breaking verification. The `product` claim is defense-in-depth: the per-product signing key is the real gate, so a blob signed for one product simply won't verify against another's public key.

## Wire format

Each blob is `base64(OPLB || 0x02 || cbor(SignedBlob))`, where `SignedBlob` carries the algorithm OID, a key id (the first 8 bytes of SHA-256 over the signer's public key file), the canonical CBOR-encoded claims, and an RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite signature over those exact claim bytes with the context `signet-license-v2`. Both the ML-DSA-65 and the Ed25519 half must verify, so a break of either algorithm alone doesn't forge a license. A blob is about 4.8 KB of base64, almost all of it the 3373-byte signature. The verifier takes the algorithm from the trusted key the id selects and rejects a blob whose OID disagrees. The `OPLB` magic and version byte let a verifier reject obvious garbage before spending CBOR-decode work, and keep future format changes detectable. The signature is checked against the observed claim bytes (not a re-serialized copy), so CBOR map-ordering differences across implementations can't break verification.

## Building

Rust stable, standard Cargo:

    cargo build --release            # both binaries
    cargo test --workspace

The shop links a bundled SQLite and aws-lc-rs (both need a C toolchain) and talks to Stripe over rustls (no OpenSSL, no libpq).

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Franz Geffke.
