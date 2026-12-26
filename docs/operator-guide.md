# Operator Guide

Running Signet has two sides: issuing licenses offline with `signet-issuer`, and (optionally) selling them with `signet-shop`. You can use the issuer on its own and hand licenses out however you like; the shop is there when you want Stripe to do the selling and fulfillment for you.

## Keys and the trust model

Each product line gets its own keypair for the RFC 10073 composite signature `id-MLDSA65-Ed25519-SHA512` (ML-DSA-65 and Ed25519, both must verify). There are two keys per product:

- A root key (`keys/<product>/private.der` + `public.der`). Keep the private half offline; it's the ultimate authority for that product. The app that consumes licenses bakes in the public half.
- A web key (`keys/<product>/web-private.der` + `web-public.der`). This is the key the shop signs with, so it can live on the server. Because it's separate from the root key, you can rotate it without touching the root of trust. Rotating stops new issuance with the old web key, but apps already shipped keep trusting the old web public key until they're rebuilt without it, so a stolen web key mints valid licenses for those builds.

Keys and the ledger are written relative to the current working directory, so run the issuer from a consistent location (an operator's laptop or an air-gapped box).

## Issuing licenses (signet-issuer)

`signet-issuer` is an offline CLI with five subcommands: `keygen`, `issue`, `verify`, and, for licenses signed in the v1 format, `allowlist` and `reissue`.

### keygen

Generate a keypair for a product:

    signet-issuer keygen --product acme            # root keypair
    signet-issuer keygen --product acme --web       # the shop's web keypair
    signet-issuer keygen --product acme --force      # overwrite existing keys

- `--product` is required.
- `--web` writes the shop's web keypair (`web-private.der`, `web-public.der`) instead of the root pair.
- `--force` is required to overwrite; without it, keygen refuses to clobber existing keys. Private keys are written `0600`.

The private key is an 83-byte PKCS#8 DER file (`private.der`, `web-private.der`) holding the ML-DSA-65 seed and the Ed25519 private key; the public key is a 2005-byte SubjectPublicKeyInfo DER file (`public.der`, `web-public.der`). Both carry the OID `1.3.6.1.5.5.7.6.48`. v1 key files (`private.bin`, `public.bin` and their `web-` versions, raw 32-byte Ed25519) have different names, so keygen leaves them alone; keep them until the v1 licenses are gone, since `allowlist` needs `private.bin` and applications embed the v1 public keys during the move.

### issue

Sign a license, print the base64 blob to stdout, and append a row to the ledger:

    signet-issuer issue \
      --product acme \
      --customer "Acme GmbH" \
      --email admin@acme.example \
      --tier business \
      --expires 2027-07-05 \
      --feature orgs --max-orgs 50 \
      --feature saml

Required: `--product`, `--customer`, `--email`, `--tier`. Optional: `--expires YYYY-MM-DD` (omit for a lifetime license; the date is taken as end-of-day UTC), `--feature` (repeatable, one per feature flag), `--max-orgs`, `--max-seats` (omit either for unlimited), `--private-key` (defaults to `keys/<product>/private.der`), `--ledger` (defaults to `ledger/<product>.jsonl`), and `--note` (recorded in the ledger only).

The blob is the only thing on stdout; the human-readable summary goes to stderr, so `signet-issuer issue ... > license.txt` captures just the license. `--tier` is a free-form marketing label; what an app actually unlocks is driven by `--feature`, not the tier string.

The ledger (`ledger/<product>.jsonl`) is your record of what was issued: one JSON line per license with the id, customer, email, tier, expiry, features, limits, note, and `blob_version` (`2`; rows without it are v1 licenses).

### verify

Verify a blob against a public key and print its claims as JSON (this doubles as inspect):

    signet-issuer verify --product acme "<blob>"
    echo "<blob>" | signet-issuer verify --product acme -

`--public-key` defaults to `keys/<product>/public.der`. Pass `-` as the blob to read it from stdin. Verification failure exits with an error.

A v1 blob is rejected unless you pass `--v1-allowlist <file>`, and then it must be in that file and verify against `--legacy-key` (repeatable, defaults to `keys/<product>/public.bin`). That is the same check an application makes, so it's how you confirm an allowlist before shipping it:

    signet-issuer verify --product acme --v1-allowlist v1-allowlist.txt \
      --legacy-key keys/acme/public.bin --legacy-key keys/acme/web-public.bin "<v1 blob>"

### allowlist

Print the v1 allowlist for the v1 licenses in the ledger:

    signet-issuer allowlist --product acme > v1-allowlist.txt

One line per license: the hex SHA-256 of the v1 blob, two spaces, and the license id. The ledger doesn't store blobs, so the command rebuilds each one from its row with the v1 `private.bin` (`--legacy-private-key` to point elsewhere); Ed25519 and the claims encoding are deterministic, so the rebuilt blob is byte for byte the one the customer has. A license signed with a different v1 key than this one won't match, and its customer's v1 blob will be rejected. `--ledger` works as for `issue`.

### reissue

Re-sign every v1 license in the ledger as v2:

    signet-issuer reissue --product acme > reissued.tsv

Each license keeps its claims, `license_id`, `issued_at` and `expires_at` included. Per license it prints `<license_id>\t<email>\t<blob>` to stdout and then appends a ledger row with `"blob_version":2`, so a failed append means a duplicate re-issue on the next run, never a lost blob; the count goes to stderr. The ledger is the only input, so it is issuing authority: anyone who can write `ledger/<product>.jsonl` can get licenses of their choosing re-issued, and it needs the same protection as `private.der`. A license that already has a v2 row is skipped, so a second run prints nothing. `--license-id <id>` re-signs just that one, even if it was re-issued before (for a blob that got lost before you sent it). `--private-key` and `--ledger` work as for `issue`. v2 signing is randomized, so two runs over the same license give different blobs; both verify.

## Running the shop (signet-shop)

`signet-shop` is a single binary. It needs the web signing key for every product line in your catalog: at startup it loads `<KEYS_DIR>/<category>/web-private.der` for each category and refuses to start if one is missing, so run `signet-issuer keygen --product <cat> --web` for each first.

### Configuration: environment

The shop reads its runtime configuration from the environment:

Required:

- `STRIPE_API_KEY` — your Stripe secret key, or a restricted key with the permissions listed under [API key](#api-key).
- `STRIPE_WEBHOOK_SECRET` — the signing secret for the webhook endpoint.
- `DATABASE_URL` — SQLite database URL (fulfillment records live here).
- `BASE_URL` — the public URL of the shop. Must be `https://`, except `http://localhost` / `http://127.0.0.1` are allowed for local runs.

Optional (with defaults):

- `KEYS_DIR` (default `./keys`)
- `CONTENT_DIR` (default `./content`)
- `CATALOG_PATH` (default `./catalog.toml`)
- `BIND_ADDR` (default `127.0.0.1:8080`)
- `TRUST_PROXY` (default off) — set to `1`/`true` only when the shop sits behind a trusted reverse proxy, so the rate limiter reads the client IP from `X-Forwarded-For`. Never enable it when the shop is directly exposed, or clients can spoof their IP.

### catalog.toml

The catalog defines what's for sale. Its main sections:

- `[shop]` — `title`, and an optional `payment_notice` shown in the footer.
- `[[category]]` — a product line. `id` (a lowercase slug, unique, and not one of the reserved names `checkout`/`success`/`webhook`/`static`), `name`, optional `description` and `url`. The `id` selects the signing key and becomes the license's `product` claim.
- `[[sku]]` — a purchasable plan. `id`, `category` (matching a `[[category]]` id), `display_name`, `amount_cents` (> 0), `currency` (lowercase ISO, e.g. `eur`), `tier`, and `term` (`lifetime` or `<days>d`). Optional `description`, `url`, `price_label`, `features` (list), `max_orgs`, `max_seats`. `stripe_price_id` is filled in for you by `provision-stripe`.
- `[tax]` — VAT / sales tax handling and the seller identity printed on receipts. See [Tax](#tax) below.
- `[[page]]` — a content page served at `/p/<slug>` from `content/<slug>.md`; set `footer = true` to link it in the footer.
- `[[footer_link]]` — an extra footer link (`title`, `url`).
- `[analytics]` — an optional analytics script (`src` must be `https://`).

See `catalog.example.toml` for a complete, commented example.

### Content

Markdown pages live in `CONTENT_DIR` as `content/<slug>.md` and render per request, so you can edit them without a restart. The starter set (`content.example/`) includes `terms.md` and `privacy.md`, served at `/p/terms` and `/p/privacy`.

### Stripe

Once your SKUs have amounts and currencies, provision them in Stripe:

    signet-shop provision-stripe

This creates or updates the Stripe products and one-time prices for each SKU and writes the resolved `stripe_price_id` back into `catalog.toml` (preserving your comments). Each new id is written to the file at once. It's idempotent: unchanged SKUs are left alone, and a changed amount gets a new price. The old price stays active, because the running shop sells it until it is deployed with the new catalog: the command ends with the list of prices to archive in Stripe after that deploy.

    signet-shop provision-stripe --dry-run

Prints the same table without changing anything: per SKU, `ok` for a price that already matches, `set` for a new price, or `updated` for a new price that replaces the current one, with the product it would go on and whether that product would be created or reactivated. Only reads reach Stripe, and `catalog.toml` is not written.

#### API key

`STRIPE_API_KEY` takes a secret key (`sk_`) or a restricted key (`rk_`). A restricted key needs:

- Checkout Sessions: write
- Products: write
- Prices: write
- Charges and refunds: read
- Disputes: read

The running shop needs only read access to Products and Prices; `provision-stripe` writes them.

Live or test mode comes from the key's prefix (`sk_live_`, `rk_live_`, `sk_test_`, `rk_test_`), and every session's mode is compared against that. The shop refuses to start with any other key, and with a live key when `BASE_URL` is not `https://`. It makes no Stripe call at startup, so it starts and serves sold licenses while Stripe is unreachable. The daily reconcile checks the catalog's prices and logs an archived or unknown one as an error.

#### Webhook endpoint

Create the endpoint through the API or the Stripe CLI, pointing at `BASE_URL/webhook`, with API version `2026-08-26.dahlia`. The Dashboard creates endpoints at the latest API version only, so it can't set this pin. The shop's Stripe types are generated for that version and fail to parse events sent in a newer one, so the endpoint's version has to stay pinned even when the account's default version moves on. Subscribe it to:

- `checkout.session.completed`
- `checkout.session.async_payment_succeeded`
- `checkout.session.async_payment_failed`
- `checkout.session.expired`
- `charge.refunded`
- `charge.dispute.created`
- `charge.dispute.closed`
- `charge.dispute.funds_withdrawn`
- `charge.dispute.funds_reinstated`

Through the API, with a secret key:

    curl https://api.stripe.com/v1/webhook_endpoints \
      -u "$STRIPE_API_KEY:" \
      -d url=https://shop.example/webhook \
      -d api_version=2026-08-26.dahlia \
      -d "enabled_events[]=checkout.session.completed" \
      -d "enabled_events[]=checkout.session.async_payment_succeeded" \
      -d "enabled_events[]=checkout.session.async_payment_failed" \
      -d "enabled_events[]=checkout.session.expired" \
      -d "enabled_events[]=charge.refunded" \
      -d "enabled_events[]=charge.dispute.created" \
      -d "enabled_events[]=charge.dispute.closed" \
      -d "enabled_events[]=charge.dispute.funds_withdrawn" \
      -d "enabled_events[]=charge.dispute.funds_reinstated"

The response's `secret` (`whsec_...`) is `STRIPE_WEBHOOK_SECRET`. The shop refuses to start when it is empty or doesn't start with `whsec_`.

A signed event the shop can't process is answered 200, since Stripe would redeliver it for days and fail the same way, and held under `event:<event id>` (or `event:unknown` when the payload has no id) with reason `event_rejected:<event type>:<error>` and a hold notice. That covers an event whose live/test mode differs from the key's, which means the endpoint and `STRIPE_API_KEY` belong to different modes, and a payload that doesn't parse, usually an endpoint not pinned to the version above. Fix the endpoint, run `reconcile` for any sale it missed, then `dismiss` the hold.

A key Stripe refuses (401 or 403) is not held: the event is answered 500 and Stripe redelivers it, the buyer sees the pending page, and the reconcile stops with an error. The reconcile opens one hold, `stripe:key`, with a notice, and closes it after a run that works. Fix the key or its permissions; the next reconcile applies what was missed.

#### Fulfillment and holds

On a completed checkout the shop mints the license with that category's web key and stores it, keyed on the Stripe session id. The webhook and the success page run the same fulfillment, so a license is issued once whichever arrives first.

Before minting it checks the payment: the session must carry this shop's service tag, its live/test mode must match the key, and it must have paid at least the amount recorded on it at checkout (the SKU's current amount when it has none) in the SKU's currency. The webhook fulfils the session as read back from Stripe, not the event payload; a session Stripe doesn't return is held with reason `lookup_failed:session`. A paid session that fails a check, names an unknown SKU, has no signing key, or whose charge can't be read from Stripe (reason `lookup_failed`) is held instead: a row in the `holds` table, a notice to the operator address when mail is configured, and a "your payment is being checked" page for the buyer. A held session waits for `release` or `dismiss`; only a `lookup_failed` hold is tried again by the reconcile.

Before minting the shop also reads the payment's latest charge. A refunded or disputed payment is held instead of minted, with reason `refund:<charge id>` or `dispute:<charge id>` and no hold notice, and `release` refuses it.

#### Refunds and disputes

Every refund and dispute event, and the reconcile, makes the shop read the charge and move the sale to what Stripe reports:

| Stripe reports | The license |
| --- | --- |
| full refund | revoked, for good |
| partial refund | kept |
| dispute open or lost | revoked |
| dispute won | reinstated, unless it was refunded as well |
| inquiry (the bank asks, no money moved) | kept |

A revocation records its reason (`refund:<charge id>` or `dispute:<charge id>`) and the time. The operator address gets one mail when a license is revoked and one when it is reinstated. The license blob verifies offline, so revocation is a record for you to act on, not a remote switch; the shop itself stops handing it out: the success page shows the "being checked" page instead, the download redirects there, and license mail or a sale notice not yet sent is dropped.

A dispute or inquiry you can still answer is a notice in `holds`, under `dispute:<dispute id>` or `inquiry:<dispute id>`, with one mail. Answer it in the Stripe Dashboard before its deadline. The notice closes on its own when the dispute is decided, and it never comes back.

A refund or dispute on a held session is written onto the hold, and `release` then refuses it. After the dispute is won the hold's reason becomes `dispute_over:<charge id>`, a notice goes out, and `release` accepts it; if the sale also fails another check, the first `release` names it and stops, and a second one goes through. A refund or dispute whose charge Stripe refuses to look up is held under `charge:<charge id>` instead of a session id, with reason `lookup_failed:permanent`, and a hold notice goes to the operator. A refund or dispute of a charge with no Checkout Session is not a sale of this shop and is acknowledged without a hold.

#### Rate limits

`/checkout`, `/success` and `/success/download` allow a client five requests at once and one every two seconds after that. A client is an IPv4 address or an IPv6 /64 network, taken from the proxy's headers when `TRUST_PROXY` is set. Behind that, everything that costs Stripe calls shares one limit of 5 per second with bursts of 20: creating a checkout, and a success page for a session the database doesn't know. Past it a checkout answers 429 and the success page shows the pending page. Pages and downloads of sold licenses never count against it. All three routes send `Cache-Control: no-store`, and the license page loads no analytics script.

#### Mail outbox

License mail, operator sale notices and hold notices are written to the `mail_outbox` table in the same transaction as the license or hold, and the running server sends them in the background every 15 seconds. A failed send retries with a backoff that starts at 30 seconds and doubles up to 6 hours. An attempt is counted before the send, so a mail whose result can't be stored waits out the backoff too. After 20 failed attempts a row is dead: it is no longer sent and is listed in the `holds` output. Mail queued by `release`, `resend` or `reconcile` goes out from the running server.

#### Operator commands

These read the same environment as `serve`, and each one applies pending database migrations when it connects. `holds`, `dismiss` and `allowlist` use only the database; `reissue` and `resend` also load the catalog and keys; `release` and `reconcile` do that and call Stripe. None of them starts the web server or sends mail.

    signet-shop holds [--all]

Lists open holds (with `--all`, resolved ones too) with their age, session id (or `charge:<charge id>`, `event:<event id>`, `dispute:<dispute id>`, `inquiry:<dispute id>`) and reason, every dead mail with its session id, kind and recipient, and every revoked license with its revocation time, session id and reason.

    signet-shop release <session_id>

Issues the license for a held session after you have checked it. The session must have a hold, open or dismissed, that carries no refund or dispute and no license, must be paid according to Stripe, and its latest charge must be neither refunded nor disputed: a refunded or disputed charge is written onto the hold and the release fails. The amount, currency and mode checks are skipped; an unknown SKU or a missing signing key still fails. Minting, resolving the hold and queueing the mail happen in one transaction, and the buyer's success page shows the license from then on. Releasing the same session again fails, since it has a license.

    signet-shop resend <session_id>

Queues the buyer's license mail again, for a buyer who lost it or a license reinstated after a dispute. It fails for a revoked license.

    signet-shop dismiss <id>

Closes any open hold without issuing a license: a session you have refunded or decided not to fulfil, a `charge:` hold, or an `event:` hold. `release` still accepts a session dismissed by mistake. It mints nothing and contacts no one. A `charge:` hold records a refund or dispute that could not be matched to a sale, so before closing it find the charge in Stripe and revoke any matching license by hand. The hold stays in `holds --all` as resolved. A dismissed sale stays closed: a reload of the success page, a redelivered webhook, a refund or `reconcile` changes nothing.

    signet-shop reconcile --since YYYY-MM-DD

Lists the account's paid Checkout Sessions created since midnight UTC of that date and runs each through the webhook's fulfillment, then does the same for every charge refunded in the last 30 days or disputed in the last 120, or since that date if it is earlier. It prints how many sales were fulfilled, already present, held (a revoked license counts as held), how many refunds and disputes were checked, and how many items failed. Only sessions with this shop's tag count, and dismissed sales without a license are left alone. It prints no session ids, and exits non-zero when anything failed or Stripe refused the key. Running it twice is harmless. The server does the same at startup and daily for sessions created in the last 30 days, or an hour later after a failed run, and logs the number of open holds after each run, so run it by hand only after a longer webhook outage.

    signet-shop reissue

Re-signs every unrevoked v1 license in the database as v2 with its category's web key, keeping the claim bytes as they are. Each stored v1 blob must first pass an Ed25519 check against the category's v1 web key, `<KEYS_DIR>/<category>/web-public.bin`, so that file has to be in the keys directory next to `web-private.der`; a row that fails the check, or whose category has no `web-public.bin`, is never signed. The v1 blob moves to the `legacy_blob` column (added by migration `0004_legacy_blob.sql`, which the first `signet-shop` command of this version against the database applies), and the success page and download serve the v2 blob from then on. After that migration an older `signet-shop` binary no longer starts against the database, since it finds a migration it doesn't know. Revoked licenses stay v1, and a license whose category is no longer in the catalog is skipped and counted. Every row that isn't re-signed is listed with its session, license id and reason, for example `Not re-signed: session cs_live_a1b2, licence 9f3c...: decode license blob: license signature did not verify`, the run carries on with the remaining rows, and the command exits non-zero at the end. It sends no mail; running it twice is harmless.

    signet-shop allowlist <category>

Prints the v1 allowlist for the category's unrevoked licenses, in the same format as `signet-issuer allowlist`, from `legacy_blob` once re-signed and from `blob` before. A refunded or disputed license is left out, so applications built with this list reject its v1 blob.

#### Sharing a Stripe account

Several apps can share one Stripe account. Each tags its Checkout Sessions with `metadata.service` (`signet` for this shop) and ignores session events and sessions tagged for another service; the success page treats such a session as not found, and `reconcile` never lists them. A Checkout charge inherits the tag, so refunds of another app's Checkout sale are ignored. Disputes carry no tag and are matched to a session through the charge's payment intent: a dispute on another app's tagged session records nothing here and is acknowledged. A refund or dispute of a charge with no Checkout Session, such as a subscription invoice charge, is acknowledged and records nothing.

#### Logging

`RUST_LOG` sets the log filter; the default is `info,stripe=error`. async-stripe logs each failed request's path, Checkout session ids included, at WARN, so its logs below error are off unless `RUST_LOG` turns them on.

#### Idempotency

There is no `webhook_events` table. Every effect is idempotent on its own unique key: a license on its session id, a hold on its session id (or `charge:`/`event:` id), and a revocation on the `revoked_at IS NULL` guard, which keeps the first reason. A dispute that is won clears its own revocation, never a refund's. A replayed or duplicated event finds the effect already in place and changes nothing. A session that already has a license gets no hold: a refund or dispute revokes the license instead, and any other failure is skipped.

### Tax

Who works out VAT is a per-site choice, made in `[tax]`.

**`mode = "none"`** (the default, and what you get by omitting the section) charges the catalog amount and says nothing about tax. That is the right setting if you sell in one country and account for whatever VAT is due in your own books.

**`mode = "stripe"`** turns on Stripe Tax. The checkout session then asks Stripe to compute the destination rate, requires a billing address (EU rules want two non-contradictory pieces of location evidence, and this is the one the buyer types), and collects a VAT ID — which is what turns an intra-EU B2B sale into a reverse charge, since Stripe validates the number against VIES before zero-rating it.

Two things to get right before the first live sale:

- **Prices are net.** `provision-stripe` creates every price with `tax_behavior = exclusive` and every product with the Stripe Tax code for downloadable business software (`txcd_10202003`). The catalog amount is what a business pays; Stripe adds the buyer's VAT at checkout, or none when a validated EU VAT ID makes it a reverse charge, so the total of a reverse-charged sale equals the catalog amount and passes the payment cross-check. A price's tax behaviour can't be changed once set, so a price with another behaviour is replaced and the old one archived. Make sure the storefront and your terms say that prices exclude VAT.
- **Register where you have an obligation.** Stripe Tax calculates and collects; it does not register you and, on the no-subscription tier, does not file. It charges 0.5% per taxed transaction with no monthly fee, and it monitors thresholds so you find out before you cross one.

The seller fields are printed on the receipt:

```toml
[tax]
mode = "stripe"
seller_name = "Example Lda"          # required when mode = "stripe"
seller_address = "Rua Example 1, 1000-001 Lisboa, Portugal"
seller_vat_id = "PT999999990"
receipt_note = "This is a payment receipt, not a fiscal invoice."
```

### Receipts, and why they are not invoices

When `seller_name` is set, the buyer's license email carries a payment receipt: seller identity and VAT number, the net/VAT/total split, the buyer's country and VAT ID, and the reverse-charge statement where one applies. The same figures are added to the operator sale notice, since that is the mail that gets forwarded to a bookkeeper. Every sale's amounts are also stored on its row in the database, so the shop's own records can answer a VAT return without going back to Stripe.

It is deliberately a receipt and not an invoice. Portugal, among others, requires invoices to be issued by software certified by the tax authority, carrying a controlled sequential number, a hash and a QR code, with monthly SAF-T reporting — and the obligation attaches to using invoicing software at all, not just to a turnover threshold. Signet does not try to be that software. Issue the fiscal document from whatever system you already file with, and use `receipt_note` to say what this document is in your jurisdiction.

### Email (optional)

If you want buyers emailed their license (and yourself notified of sales), add an `[email]` table to `catalog.toml` or set `SIGNET_EMAIL__*` environment variables (env wins). It supports a `lettermint` provider (a `token`) or `smtp` (`host`/`port`/`tls`/`user`/`pass`), plus the sender and operator addresses. With no provider configured, email is simply off. Mail goes through the [outbox](#mail-outbox), so a send failure is retried and never blocks license delivery.

### Running and deployment

`signet-shop` with no argument (or `serve`) starts the server on `BIND_ADDR`. A prebuilt container is published at `ghcr.io/franzos/signet`: mount your catalog, content, and keys, set the environment above, and put it behind a reverse proxy that terminates TLS (and set `TRUST_PROXY=1` there).

## Moving to v2 licenses

A v1 license carries only an Ed25519 signature, which anyone who can forge Ed25519 from the public key can fake. v2 adds ML-DSA-65 next to it. Applications in the field don't learn about v2 on their own: a release built before v2 rejects v2 blobs by its exact version check, and keeps accepting a forged Ed25519 signature until the customer installs a newer release. So the order matters:

1. Generate the composite keys: `signet-issuer keygen --product <p>` and `--web`. The v1 `.bin` files stay where they are.
2. Build the v1 allowlist: `signet-issuer allowlist --product <p>` for the ledger and `signet-shop allowlist <p>` for shop sales, concatenated into one file. Check it with `signet-issuer verify --v1-allowlist`. `signet-shop allowlist` applies migration `0004` to the database it reads, after which the older shop binary won't start against it, so point it at a copy of the database file if the older shop has to keep running until step 4.
3. Ship an application release that trusts the v2 public keys, plus the v1 public keys and the allowlist (see the [integration guide](./integration-guide.md#accepting-v1-licenses)). From this release on, a v1 blob that isn't on the list is rejected.
4. Mount the `web-private.der` keys, with the v1 `web-public.bin` beside them for `signet-shop reissue`, and restart the shop on this version: new sales are v2.
5. Re-issue: `signet-issuer reissue --product <p>` and send each customer the new blob; `signet-shop reissue` switches what the success page and download serve.
6. Once customers run the new release and have their v2 blobs, ship a release without the v1 keys and allowlist.

The shop switches after the release ships so new buyers on the old release still get a blob their application accepts. A sale between step 2 and step 4 is a v1 license that isn't on the shipped list: its buyer gets the v2 blob from `signet-shop reissue`, and a rebuilt allowlist covers it in the next release.
