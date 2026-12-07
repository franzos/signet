# Integration Guide

For developers adding license checks to an app that Signet issues licenses for. Your app ships the public key and verifies licenses locally: no license server, no runtime dependency on Signet, no network call. This guide covers verifying a license blob and reading its claims. For issuing licenses and running the shop, see the [operator guide](./operator-guide.md).

## How it fits together

A license is a base64 blob of about 4.8 KB carrying signed claims (who it's for, which product line, which features, when it expires). Each product line has its own keypair for the RFC 10073 composite signature `id-MLDSA65-Ed25519-SHA512`: an ML-DSA-65 signature and an Ed25519 signature over the same message, and both have to verify. You bake the public half into your app; verification is a local signature check against that key.

The key is the real gate. Because each product signs with a distinct key, a license for one product will not verify against another product's key. The `product` claim inside the license is defense in depth, not the boundary, so your app only ever holds and checks its own product's key.

## Adding signetlib

Depend on `signetlib`. It brings its own key types, so you don't need a crypto crate of your own; the verifier is pure Rust (RustCrypto `ml-dsa` and `ed25519-dalek`).

```toml
[dependencies]
signetlib = { git = "https://github.com/franzos/signet" }  # or a path / published version
```

If you'd rather not take the dependency, the wire format is small enough to reimplement (see the end of this guide), but `signetlib` is the supported path.

## Getting the public key into your app

`signet-issuer keygen` writes the public key as a 2005-byte DER SubjectPublicKeyInfo carrying the `id-MLDSA65-Ed25519-SHA512` OID. The simplest thing is to embed it at compile time:

```rust
use signetlib::TrustedKey;

// keys/acme/public.der from `signet-issuer keygen --product acme`
const PUBLIC_KEY: &[u8] = include_bytes!("../keys/acme/public.der");

fn trusted_key() -> TrustedKey {
    TrustedKey::from_spki_der(PUBLIC_KEY).expect("valid public key")
}
```

If you'd rather load it from a file at runtime, `TrustedKey::load(path)` reads the same file. Handing it a raw 32-byte v1 `public.bin` fails with an error that says so.

## Verifying a blob

A `Verifier` holds the keys you trust; `verify` checks the signature and returns the claims:

```rust
use signetlib::claims::Claims;
use signetlib::{DecodeError, Verifier};

fn verify(blob: &str) -> Result<Claims, DecodeError> {
    Verifier::new(vec![trusted_key()]).verify(blob.trim())
}
```

Build the `Verifier` once at startup and keep it; parsing the ML-DSA key is the expensive part. Every `DecodeError` case means "don't trust this license": `Malformed(..)` (not a valid blob: bad base64, wrong format, unknown version, corrupt), `BadSignature` (well-formed, but the signature doesn't verify), `UnknownKey` (signed by a key you don't trust), `AlgorithmMismatch` (the blob names a different algorithm than the trusted key it points at), and `NotAllowlisted` (a v1 blob, see [Accepting v1 licenses](#accepting-v1-licenses)). Trim the input; whitespace around a pasted blob is common.

The claims you get back:

```rust
pub struct Claims {
    pub v: u8,                       // schema version
    pub license_id: String,          // correlates with the issuer's ledger
    pub customer: String,
    pub email: String,
    pub tier: String,                // free-form marketing label
    pub product: String,             // product line id
    pub issued_at: i64,              // Unix seconds
    pub expires_at: Option<i64>,     // Unix seconds; None = lifetime
    pub features: Vec<String>,       // the flags to gate on
    pub max_orgs: Option<u32>,       // None = unlimited
    pub max_seats: Option<u32>,      // None = unlimited
    pub note: String,                // ledger-only
}
```

## Checking expiry and features

`signetlib` verifies the signature; deciding what a valid license grants is up to you. `Claims` is plain data with no helper methods, so check the fields directly:

```rust
fn now_unix() -> i64 { /* your clock, in seconds */ }

let claims = verify(blob)?;

// Expiry: None means lifetime.
let expired = claims.expires_at.is_some_and(|exp| now_unix() >= exp);

// Gate on features and limits.
let has_orgs = claims.features.iter().any(|f| f == "orgs");
let seat_cap = claims.max_seats;  // None = unlimited
```

Gate on `features` (and `max_orgs` / `max_seats`), not on `tier`: the tier string is a label, while the features are what the issuer actually granted.

## Key rotation

The two-key setup (an offline root key, a server-side web key the shop signs with) lets you rotate the web key without reissuing root-signed licenses. Embed both public keys and accept a match from either. The web public key is compiled into your app, so after a rotation your shipped builds keep trusting the old web key until you ship one without it:

```rust
use signetlib::{TrustedKey, Verifier};

const ROOT_PUB: &[u8] = include_bytes!("../keys/acme/public.der");
const WEB_PUB:  &[u8] = include_bytes!("../keys/acme/web-public.der");

let verifier = Verifier::new(vec![
    TrustedKey::from_spki_der(ROOT_PUB).expect("valid key"),
    TrustedKey::from_spki_der(WEB_PUB).expect("valid key"),
]);
let claims = verifier.verify(blob.trim())?;
```

Each blob names the key that signed it (a short id derived from the public key), so the verifier checks one key, not each in turn.

Note there's no revocation: a signed license is valid until it expires. Rotating the signing key and reissuing only cuts old licenses off in builds that no longer embed the old public key, so plan expiries accordingly.

## Accepting v1 licenses

Licenses from before the composite signature are v1 blobs: a bare Ed25519 signature. Ed25519 alone is no longer something I'd let a license stand on, so a v1 blob passes only if its exact bytes are on an allowlist you embed, and its Ed25519 signature still verifies against one of the v1 public keys. With no allowlist, or an empty one, every v1 blob is rejected. There's no way to accept a v1 blob on its signature alone: the v1 keys only exist inside `LegacyV1`, which always carries the allowlist.

The operator produces the allowlist with `signet-issuer allowlist` (licenses from the ledger) and `signet-shop allowlist <category>` (licenses sold through the shop); concatenate both into one file. Each line is a hex SHA-256 of a v1 blob, two spaces, and the license id. Embed it next to the v1 public keys, which are the raw 32-byte `public.bin` and `web-public.bin` you shipped before:

```rust
use signetlib::{LegacyV1, TrustedKey, Verifier};

const ROOT_PUB: &[u8] = include_bytes!("../keys/acme/public.der");
const WEB_PUB: &[u8] = include_bytes!("../keys/acme/web-public.der");
const ROOT_V1: &[u8; 32] = include_bytes!("../keys/acme/public.bin");
const WEB_V1: &[u8; 32] = include_bytes!("../keys/acme/web-public.bin");
const V1_ALLOWLIST: &str = include_str!("../keys/acme/v1-allowlist.txt");

fn verifier() -> Verifier {
    Verifier::new(vec![
        TrustedKey::from_spki_der(ROOT_PUB).expect("valid key"),
        TrustedKey::from_spki_der(WEB_PUB).expect("valid key"),
    ])
    .with_legacy_v1(LegacyV1::new(&[*ROOT_V1, *WEB_V1], V1_ALLOWLIST).expect("valid v1 keys and allowlist"))
}
```

A v1 license you leave off the list stops working in this release, which also makes the allowlist the one place you can revoke a v1 license offline.

The order that keeps every paying customer working:

1. Generate the composite keys (`signet-issuer keygen`, with and without `--web`) and ship a release that trusts them plus the v1 keys and the allowlist above.
2. Re-issue: `signet-issuer reissue` re-signs every v1 license in the ledger and `signet-shop reissue` every unrevoked one in the shop database as v2 with the same claims, and customers swap in the new blob.
3. A later release drops `with_legacy_v1`, the v1 keys and the allowlist, and accepts v2 only.

A release built against signetlib before v2 rejects v2 blobs (its version check is an exact match), and keeps trusting a bare Ed25519 signature for as long as customers run it. Only the new release closes that gap, so customers have to upgrade the application, not just the license.

## Wire format (if you're not using signetlib)

You don't need this if you use `signetlib`, but for a reimplementation in another language: a blob is `base64_standard( "OPLB" + version_byte(2) + CBOR(envelope) )`, where the envelope is `{ a: <algorithm OID as text, "1.3.6.1.5.5.7.6.48">, k: <8 bytes: SHA-256 of the signer's public.der, truncated>, c: <CBOR of the claims>, s: <3373-byte signature> }`. The signature is RFC 10073 `id-MLDSA65-Ed25519-SHA512` over the exact CBOR claim bytes as they appear in the blob, with the application context `signet-license-v2`: `M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512" || 0x11 || "signet-license-v2" || SHA-512(c)`, and `s` is a 3309-byte ML-DSA-65 signature over `M'` with the label as ML-DSA context, followed by a 64-byte Ed25519 signature over `M'`. Both must verify. Pick the trusted key by `k`, take the algorithm from that key, and reject the blob if `a` differs. Reject an envelope with any field besides these four, and any bytes after the envelope or after the claims in `c`. Map ordering can't break verification, since the signature is over the bytes in `c`, and unknown claim fields are ignored for forward compatibility. Verify the signature first, then decode the claims.

A v1 blob is `base64_standard( "OPLB" + version_byte(1) + CBOR({ c, s: <64-byte Ed25519 signature over c> }) )`; its allowlist entry is SHA-256 over the base64-decoded bytes.
