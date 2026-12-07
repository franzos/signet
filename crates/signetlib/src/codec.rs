//! Encode / decode the on-wire license blob and verify it against the keys an
//! application trusts.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::claims::{Claims, SignedBlob, BLOB_MAGIC, BLOB_VERSION, LEGACY_BLOB_VERSION};
use crate::keys::{IssuerKey, KeyError, TrustedKey, SIGNATURE_LEN};

/// RFC 10073 application context bound into every v2 signature.
pub const CONTEXT: &[u8] = b"signet-license-v2";

/// Failure modes for encoding, issuing, and key loading. Decoding has its
/// own [`DecodeError`].
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("read {}", path.display())]
    ReadKey {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("key file {}", path.display())]
    KeyFile {
        path: PathBuf,
        #[source]
        source: KeyError,
    },
    #[error("key at {} is {len} bytes, expected 32", path.display())]
    KeyLength { path: PathBuf, len: usize },
    #[error("invalid key")]
    Key(#[from] KeyError),
    /// `index` is the key's position in the list passed in (0 for a single key).
    #[error("v1 public key {index} is not a valid Ed25519 public key")]
    LegacyKey { index: usize },
    #[error("v1 allowlist line {line}: expected a 64-character hex SHA-256")]
    Allowlist { line: usize },
    #[error("read randomness from the OS")]
    Rng,
    #[error("ML-DSA signing failed")]
    Sign,
    #[error("decode license blob")]
    Decode(#[source] DecodeError),
    #[error("encode claims")]
    EncodeClaims(#[source] ciborium::ser::Error<std::io::Error>),
    #[error("encode envelope")]
    EncodeEnvelope(#[source] ciborium::ser::Error<std::io::Error>),
}

/// Why a blob was not accepted. Every variant means "don't trust this license".
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    /// Not base64, wrong magic, unknown version, or CBOR parse failure.
    #[error("malformed license blob: {0}")]
    Malformed(String),
    /// Parses, but the signature doesn't verify: tampered or wrong key.
    #[error("license signature did not verify")]
    BadSignature,
    /// No trusted key has the blob's key id.
    #[error("license was signed by a key this application does not trust")]
    UnknownKey,
    /// The blob's algorithm differs from the trusted key's.
    #[error("license algorithm does not match the trusted key")]
    AlgorithmMismatch,
    /// A v1 blob whose hash is not in the embedded allowlist.
    #[error("v1 license is not in this application's allowlist")]
    NotAllowlisted,
}

/// Upper bound on accepted input, enforced before any decode work.
/// A v2 blob is about 5 KB, almost all of it the 3373-byte signature.
const MAX_BLOB_B64_LEN: usize = 16 * 1024;

const HEADER_LEN: usize = BLOB_MAGIC.len() + 1;

/// Encode a signed license into the wire blob. Signs the canonical CBOR
/// encoding of `claims` and wraps it in the envelope.
///
/// # Errors
/// CBOR encoding fails or the OS has no randomness for hedged signing.
pub fn encode(claims: &Claims, key: &IssuerKey) -> Result<String, Error> {
    let mut claims_cbor = Vec::new();
    ciborium::into_writer(claims, &mut claims_cbor).map_err(Error::EncodeClaims)?;
    encode_cbor(claims_cbor, key)
}

fn encode_cbor(claims_cbor: Vec<u8>, key: &IssuerKey) -> Result<String, Error> {
    let signature = key.sign(&claims_cbor, CONTEXT)?;
    let trusted = key.trusted_key();
    let blob = SignedBlob {
        algorithm: trusted.algorithm().oid().to_owned(),
        key_id: trusted.key_id().to_vec(),
        claims_cbor,
        signature,
    };
    Ok(B64.encode(envelope(BLOB_VERSION, &blob)?))
}

fn envelope<T: Serialize>(version: u8, blob: &T) -> Result<Vec<u8>, Error> {
    let mut env = Vec::with_capacity(HEADER_LEN + SIGNATURE_LEN + 512);
    env.extend_from_slice(BLOB_MAGIC);
    env.push(version);
    ciborium::into_writer(blob, &mut env).map_err(Error::EncodeEnvelope)?;
    Ok(env)
}

/// Re-sign a v1 blob's claim bytes, unchanged, as a v2 blob, once its Ed25519
/// signature verifies against `legacy_public_key` (the raw 32-byte v1 key).
///
/// # Errors
/// The input is not a v1 blob, its signature doesn't verify, or signing fails.
pub fn reissue_v1(
    b64: &str,
    legacy_public_key: &[u8; 32],
    key: &IssuerKey,
) -> Result<String, Error> {
    let legacy = ed25519_dalek::VerifyingKey::from_bytes(legacy_public_key)
        .map_err(|_| Error::LegacyKey { index: 0 })?;
    let bytes = open(b64).map_err(Error::Decode)?;
    if bytes[BLOB_MAGIC.len()] != LEGACY_BLOB_VERSION {
        return Err(Error::Decode(DecodeError::Malformed(
            "not a v1 blob".into(),
        )));
    }
    let blob: SignedBlobV1 = parse(&bytes[HEADER_LEN..]).map_err(Error::Decode)?;
    verify_v1_signature(&blob, std::slice::from_ref(&legacy)).map_err(Error::Decode)?;
    encode_cbor(blob.claims_cbor, key)
}

fn verify_v1_signature(
    blob: &SignedBlobV1,
    keys: &[ed25519_dalek::VerifyingKey],
) -> Result<(), DecodeError> {
    let signature = ed25519_dalek::Signature::from_slice(&blob.signature).map_err(|_| {
        DecodeError::Malformed(format!(
            "signature length {}, expected 64",
            blob.signature.len()
        ))
    })?;
    if keys
        .iter()
        .any(|k| k.verify_strict(&blob.claims_cbor, &signature).is_ok())
    {
        Ok(())
    } else {
        Err(DecodeError::BadSignature)
    }
}

/// The envelope version byte of a blob, without verifying anything.
///
/// # Errors
/// The input is not base64 or lacks the magic.
pub fn blob_version(b64: &str) -> Result<u8, DecodeError> {
    Ok(open(b64)?[BLOB_MAGIC.len()])
}

/// SHA-256 over the decoded bytes of a v1 blob: its allowlist entry.
///
/// # Errors
/// The input is not a v1 blob.
pub fn v1_blob_hash(b64: &str) -> Result<[u8; 32], DecodeError> {
    let bytes = open(b64)?;
    if bytes[BLOB_MAGIC.len()] != LEGACY_BLOB_VERSION {
        return Err(DecodeError::Malformed("not a v1 blob".into()));
    }
    Ok(Sha256::digest(&bytes).into())
}

/// Allowlist entry of the v1 blob the issuer produced for `claims` with
/// `legacy_private_key`. Ed25519 and the claims CBOR are deterministic, so
/// this reproduces the exact blob from a ledger row.
///
/// # Errors
/// CBOR encoding fails.
pub fn legacy_v1_hash(claims: &Claims, legacy_private_key: &[u8; 32]) -> Result<[u8; 32], Error> {
    let key = ed25519_dalek::SigningKey::from_bytes(legacy_private_key);
    Ok(Sha256::digest(v1_envelope(claims, &key)?).into())
}

/// One allowlist line: hex SHA-256, two spaces, license id.
#[must_use]
pub fn allowlist_line(hash: &[u8; 32], license_id: &str) -> String {
    format!("{}  {license_id}", hex::encode(hash))
}

fn v1_envelope(claims: &Claims, key: &ed25519_dalek::SigningKey) -> Result<Vec<u8>, Error> {
    use ed25519_dalek::Signer as _;
    let mut claims_cbor = Vec::new();
    ciborium::into_writer(claims, &mut claims_cbor).map_err(Error::EncodeClaims)?;
    let signature = key.sign(&claims_cbor).to_bytes().to_vec();
    envelope(
        LEGACY_BLOB_VERSION,
        &SignedBlobV1 {
            claims_cbor,
            signature,
        },
    )
}

/// Read a raw 32-byte v1 Ed25519 key file (`private.bin` / `public.bin`).
///
/// # Errors
/// The file can't be read or is not 32 bytes.
pub fn read_legacy_key(path: &Path) -> Result<[u8; 32], Error> {
    let bytes = std::fs::read(path).map_err(|source| Error::ReadKey {
        path: path.to_path_buf(),
        source,
    })?;
    bytes.as_slice().try_into().map_err(|_| Error::KeyLength {
        path: path.to_path_buf(),
        len: bytes.len(),
    })
}

#[derive(Serialize, Deserialize)]
struct SignedBlobV1 {
    #[serde(rename = "c", with = "serde_bytes")]
    claims_cbor: Vec<u8>,
    #[serde(rename = "s", with = "serde_bytes")]
    signature: Vec<u8>,
}

/// Base64-decode and check the magic; the result is at least `HEADER_LEN` long.
fn open(b64: &str) -> Result<Vec<u8>, DecodeError> {
    let b64 = b64.trim();
    if b64.len() > MAX_BLOB_B64_LEN {
        return Err(DecodeError::Malformed("blob too large".into()));
    }
    let bytes = B64
        .decode(b64)
        .map_err(|e| DecodeError::Malformed(format!("base64: {e}")))?;
    if bytes.len() < HEADER_LEN {
        return Err(DecodeError::Malformed("blob too short".into()));
    }
    if &bytes[..BLOB_MAGIC.len()] != BLOB_MAGIC {
        return Err(DecodeError::Malformed("magic mismatch".into()));
    }
    Ok(bytes)
}

fn parse<T: serde::de::DeserializeOwned>(cbor: &[u8]) -> Result<T, DecodeError> {
    ciborium::from_reader(cbor).map_err(|e| DecodeError::Malformed(format!("envelope cbor: {e}")))
}

/// Like [`parse`], but the CBOR item must use up `cbor` exactly.
fn parse_exact<T: serde::de::DeserializeOwned>(cbor: &[u8], what: &str) -> Result<T, DecodeError> {
    let mut rest = cbor;
    let value = ciborium::from_reader(&mut rest)
        .map_err(|e| DecodeError::Malformed(format!("{what} cbor: {e}")))?;
    if !rest.is_empty() {
        return Err(DecodeError::Malformed(format!(
            "{} trailing bytes after the {what}",
            rest.len()
        )));
    }
    Ok(value)
}

/// Accepts v2 blobs signed by a trusted key and, with [`LegacyV1`] attached,
/// allowlisted v1 blobs. The only way to read claims out of a blob.
#[derive(Debug, Clone)]
pub struct Verifier {
    keys: Vec<TrustedKey>,
    legacy: Option<LegacyV1>,
}

impl Verifier {
    /// Trust v2 blobs signed by any of `keys` (typically root + web). v1
    /// blobs are rejected until [`Verifier::with_legacy_v1`] is called.
    #[must_use]
    pub fn new(keys: Vec<TrustedKey>) -> Self {
        Self { keys, legacy: None }
    }

    /// Also accept v1 blobs on the terms of `legacy`.
    #[must_use]
    pub fn with_legacy_v1(mut self, legacy: LegacyV1) -> Self {
        self.legacy = Some(legacy);
        self
    }

    /// Decode a base64 blob and verify it. Returns the claims on success.
    ///
    /// # Errors
    /// A [`DecodeError`] for any blob that is not to be trusted.
    pub fn verify(&self, b64: &str) -> Result<Claims, DecodeError> {
        let bytes = open(b64)?;
        match bytes[BLOB_MAGIC.len()] {
            BLOB_VERSION => parse_exact(&self.verify_v2(&bytes[HEADER_LEN..])?, "claims"),
            // v1 decoding stays as lenient as it was: the allowlist pins the exact bytes.
            LEGACY_BLOB_VERSION => match &self.legacy {
                Some(legacy) => ciborium::from_reader(legacy.verify(&bytes)?.as_slice())
                    .map_err(|e| DecodeError::Malformed(format!("claims cbor: {e}"))),
                None => Err(DecodeError::NotAllowlisted),
            },
            version => Err(DecodeError::Malformed(format!(
                "unsupported version {version}, expected {BLOB_VERSION}"
            ))),
        }
    }

    fn verify_v2(&self, cbor: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let blob: SignedBlob = parse_exact(cbor, "envelope")?;
        if blob.signature.len() != SIGNATURE_LEN {
            return Err(DecodeError::Malformed(format!(
                "signature length {}, expected {SIGNATURE_LEN}",
                blob.signature.len()
            )));
        }
        let mut selected = false;
        for key in self
            .keys
            .iter()
            .filter(|k| k.key_id()[..] == blob.key_id[..])
        {
            selected = true;
            if blob.algorithm != key.algorithm().oid() {
                return Err(DecodeError::AlgorithmMismatch);
            }
            if key.verify(&blob.claims_cbor, &blob.signature, CONTEXT) {
                return Ok(blob.claims_cbor);
            }
        }
        Err(if selected {
            DecodeError::BadSignature
        } else {
            DecodeError::UnknownKey
        })
    }
}

/// Terms for v1 (Ed25519-only) blobs: the exact blob must be allowlisted
/// *and* its signature must verify against one of the legacy keys.
#[derive(Debug, Clone)]
pub struct LegacyV1 {
    keys: Vec<ed25519_dalek::VerifyingKey>,
    allowlist: HashSet<[u8; 32]>,
}

impl LegacyV1 {
    /// `public_keys` are the raw 32-byte v1 `public.bin` / `web-public.bin`;
    /// `allowlist` is the text from `signet-issuer allowlist` /
    /// `signet-shop allowlist`: per line a hex SHA-256, optionally followed
    /// by whitespace and a label. Blank lines are skipped; an empty allowlist
    /// rejects every v1 blob.
    ///
    /// # Errors
    /// A key is not a valid Ed25519 point, or a line has no valid hash.
    pub fn new(public_keys: &[[u8; 32]], allowlist: &str) -> Result<Self, Error> {
        let keys = public_keys
            .iter()
            .enumerate()
            .map(|(index, k)| {
                ed25519_dalek::VerifyingKey::from_bytes(k).map_err(|_| Error::LegacyKey { index })
            })
            .collect::<Result<_, _>>()?;
        let mut hashes = HashSet::new();
        for (i, line) in allowlist.lines().enumerate() {
            let Some(token) = line.split_whitespace().next() else {
                continue;
            };
            let mut hash = [0u8; 32];
            hex::decode_to_slice(token, &mut hash).map_err(|_| Error::Allowlist { line: i + 1 })?;
            hashes.insert(hash);
        }
        Ok(Self {
            keys,
            allowlist: hashes,
        })
    }

    fn verify(&self, envelope: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let hash: [u8; 32] = Sha256::digest(envelope).into();
        if !self.allowlist.contains(&hash) {
            return Err(DecodeError::NotAllowlisted);
        }
        let blob: SignedBlobV1 = parse(&envelope[HEADER_LEN..])?;
        verify_v1_signature(&blob, &self.keys)?;
        Ok(blob.claims_cbor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claims::CLAIMS_VERSION;
    use crate::keys::tests::vector_issuer_key;

    fn test_claims() -> Claims {
        Claims {
            v: CLAIMS_VERSION,
            license_id: "abc123".into(),
            customer: "Acme GmbH".into(),
            email: "admin@acme.example".into(),
            tier: "business".into(),
            product: "acme".into(),
            issued_at: 1_700_000_000,
            expires_at: None,
            features: vec![],
            max_orgs: None,
            max_seats: None,
            note: String::new(),
        }
    }

    fn verifier(keys: &[&IssuerKey]) -> Verifier {
        Verifier::new(keys.iter().map(|k| k.trusted_key().clone()).collect())
    }

    /// Hand-build a v2 envelope so tests can inject malformed pieces.
    fn v2_envelope(blob: &SignedBlob) -> String {
        B64.encode(envelope(BLOB_VERSION, blob).unwrap())
    }

    fn decode_v2(b64: &str) -> SignedBlob {
        ciborium::from_reader(&B64.decode(b64).unwrap()[HEADER_LEN..]).unwrap()
    }

    #[test]
    fn verify_any_accepts_second_key() {
        let signer = IssuerKey::generate().unwrap();
        let other = IssuerKey::generate().unwrap();
        let blob = encode(&test_claims(), &signer).unwrap();

        let claims = verifier(&[&other, &signer]).verify(&blob).unwrap();
        assert_eq!(claims.customer, "Acme GmbH");
    }

    #[test]
    fn wrong_or_missing_key_is_unknown_key() {
        let signer = IssuerKey::generate().unwrap();
        let other = IssuerKey::generate().unwrap();
        let blob = encode(&test_claims(), &signer).unwrap();

        assert!(matches!(
            verifier(&[&other]).verify(&blob),
            Err(DecodeError::UnknownKey)
        ));
        assert!(matches!(
            Verifier::new(vec![]).verify(&blob),
            Err(DecodeError::UnknownKey)
        ));
    }

    #[test]
    fn key_id_pointing_at_another_trusted_key_is_bad_signature() {
        let signer = IssuerKey::generate().unwrap();
        let other = IssuerKey::generate().unwrap();
        let mut blob = decode_v2(&encode(&test_claims(), &signer).unwrap());
        blob.key_id = other.trusted_key().key_id().to_vec();
        assert!(matches!(
            verifier(&[&other]).verify(&v2_envelope(&blob)),
            Err(DecodeError::BadSignature)
        ));
    }

    #[test]
    fn tampered_claims_are_bad_signature() {
        let signer = IssuerKey::generate().unwrap();
        let mut blob = decode_v2(&encode(&test_claims(), &signer).unwrap());
        let mut tampered = test_claims();
        tampered.customer = "Mallory".into();
        blob.claims_cbor.clear();
        ciborium::into_writer(&tampered, &mut blob.claims_cbor).unwrap();
        assert!(matches!(
            verifier(&[&signer]).verify(&v2_envelope(&blob)),
            Err(DecodeError::BadSignature)
        ));
    }

    #[test]
    fn each_corrupted_component_signature_is_rejected() {
        let signer = IssuerKey::generate().unwrap();
        let blob = decode_v2(&encode(&test_claims(), &signer).unwrap());
        let v = verifier(&[&signer]);
        assert!(v.verify(&v2_envelope(&blob)).is_ok());

        for at in [0, 3309 - 1, 3309, SIGNATURE_LEN - 1] {
            let mut bad = blob.clone();
            bad.signature[at] ^= 0x01;
            assert!(
                matches!(v.verify(&v2_envelope(&bad)), Err(DecodeError::BadSignature)),
                "flipped byte {at}"
            );
        }
    }

    #[test]
    fn algorithm_field_mismatch_is_rejected() {
        let signer = IssuerKey::generate().unwrap();
        let mut blob = decode_v2(&encode(&test_claims(), &signer).unwrap());
        blob.algorithm = "1.3.101.112".into(); // id-Ed25519
        assert!(matches!(
            verifier(&[&signer]).verify(&v2_envelope(&blob)),
            Err(DecodeError::AlgorithmMismatch)
        ));
    }

    #[test]
    fn oversized_input_rejected_before_decoding() {
        // Valid base64 over the cap: without the cap this fails later, on the magic.
        let huge = "AAAA".repeat(MAX_BLOB_B64_LEN / 4 + 1);
        assert!(B64.decode(&huge).is_ok());
        assert!(matches!(
            Verifier::new(vec![]).verify(&huge),
            Err(DecodeError::Malformed(m)) if m == "blob too large"
        ));
    }

    #[test]
    fn v2_trailing_bytes_after_the_envelope_are_rejected() {
        let signer = vector_issuer_key();
        let blob = encode(&test_claims(), &signer).unwrap();
        assert!(verifier(&[&signer]).verify(&blob).is_ok());
        let mut bytes = B64.decode(&blob).unwrap();
        bytes.push(0x00);
        assert!(matches!(
            verifier(&[&signer]).verify(&B64.encode(bytes)),
            Err(DecodeError::Malformed(m)) if m.contains("trailing bytes after the envelope")
        ));
    }

    #[test]
    fn v2_unknown_envelope_field_is_rejected() {
        #[derive(serde::Serialize)]
        struct Extended {
            #[serde(flatten)]
            blob: SignedBlob,
            x: u8,
        }
        let signer = vector_issuer_key();
        let blob = decode_v2(&encode(&test_claims(), &signer).unwrap());
        let b64 = B64.encode(envelope(BLOB_VERSION, &Extended { blob, x: 1 }).unwrap());
        assert!(matches!(
            verifier(&[&signer]).verify(&b64),
            Err(DecodeError::Malformed(m)) if m.contains("envelope cbor")
        ));
    }

    #[test]
    fn v2_trailing_bytes_after_the_claims_are_rejected() {
        let signer = vector_issuer_key();
        let mut claims_cbor = Vec::new();
        ciborium::into_writer(&test_claims(), &mut claims_cbor).unwrap();
        claims_cbor.push(0x00);
        let b64 = encode_cbor(claims_cbor, &signer).unwrap();
        assert!(matches!(
            verifier(&[&signer]).verify(&b64),
            Err(DecodeError::Malformed(m)) if m.contains("trailing bytes after the claims")
        ));
    }

    #[test]
    fn v1_still_accepts_its_exact_bytes() {
        // The golden v1 blob must keep verifying byte for byte under the stricter v2 parsing.
        let legacy = LegacyV1::new(&[golden_public()], &golden_allowlist()).unwrap();
        let claims = Verifier::new(vec![])
            .with_legacy_v1(legacy)
            .verify(GOLDEN_BLOB)
            .unwrap();
        assert_eq!(claims.note, "golden");
    }

    #[test]
    fn v2_blob_fits_the_size_cap() {
        let mut claims = test_claims();
        claims.features = (0..20).map(|i| format!("feature-{i}")).collect();
        claims.note = "n".repeat(200);
        let blob = encode(&claims, &vector_issuer_key()).unwrap();
        assert!(blob.len() < MAX_BLOB_B64_LEN / 2, "{}", blob.len());
    }

    #[test]
    fn wrong_magic_is_malformed() {
        let signer = vector_issuer_key();
        let mut bytes = B64
            .decode(encode(&test_claims(), &signer).unwrap())
            .unwrap();
        bytes[0] = b'X';
        assert!(matches!(
            verifier(&[&signer]).verify(&B64.encode(bytes)),
            Err(DecodeError::Malformed(_))
        ));
    }

    #[test]
    fn unsupported_version_is_malformed() {
        let signer = vector_issuer_key();
        let mut bytes = B64
            .decode(encode(&test_claims(), &signer).unwrap())
            .unwrap();
        bytes[BLOB_MAGIC.len()] = 99;
        assert!(matches!(
            verifier(&[&signer]).verify(&B64.encode(bytes)),
            Err(DecodeError::Malformed(m)) if m.contains("version")
        ));
    }

    #[test]
    fn truncated_blob_is_malformed() {
        assert!(matches!(
            Verifier::new(vec![]).verify(&B64.encode(b"OPL")),
            Err(DecodeError::Malformed(_))
        ));
    }

    #[test]
    fn non_base64_is_malformed() {
        assert!(matches!(
            Verifier::new(vec![]).verify("!!! not base64 !!!"),
            Err(DecodeError::Malformed(_))
        ));
    }

    #[test]
    fn wrong_signature_length_is_malformed() {
        let signer = vector_issuer_key();
        let mut blob = decode_v2(&encode(&test_claims(), &signer).unwrap());
        blob.signature.truncate(64);
        assert!(matches!(
            verifier(&[&signer]).verify(&v2_envelope(&blob)),
            Err(DecodeError::Malformed(m)) if m.contains("signature length")
        ));
    }

    #[test]
    fn unknown_claim_field_is_ignored() {
        // A newer issuer adds a field an older app doesn't know about.
        #[derive(serde::Serialize)]
        struct ExtraClaims {
            #[serde(flatten)]
            claims: Claims,
            x: u8,
        }
        let c = test_claims();
        let mut claims_cbor = Vec::new();
        ciborium::into_writer(
            &ExtraClaims {
                claims: c.clone(),
                x: 7,
            },
            &mut claims_cbor,
        )
        .unwrap();

        let signer = vector_issuer_key();
        let b64 = encode_cbor(claims_cbor, &signer).unwrap();
        let claims = verifier(&[&signer]).verify(&b64).unwrap();
        assert_eq!(claims.license_id, c.license_id);
        assert_eq!(claims.customer, c.customer);
    }

    const GOLDEN_SEED: [u8; 32] = [0x42; 32];
    const GOLDEN_PUBLIC_HEX: &str =
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    /// A v1 blob from the Ed25519-only issuer.
    const GOLDEN_BLOB: &str = "T1BMQgGiYWNYzaxhdgFqbGljZW5zZV9pZHggMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmZoY3VzdG9tZXJpQWNtZSBHbWJIZWVtYWlscmFkbWluQGFjbWUuZXhhbXBsZWR0aWVyaGJ1c2luZXNzZ3Byb2R1Y3RkYWNtZWlpc3N1ZWRfYXQaZVPxAGpleHBpcmVzX2F0GmtJ0gBoZmVhdHVyZXOCZG9yZ3Nkc2FtbGhtYXhfb3JncxgyaW1heF9zZWF0cwpkbm90ZWZnb2xkZW5hc1hA2ySaM1DgrE/24bQsgCSbul9aJdFJZyxSl8Ff/smZ4LvcxB/j0cjkq1sLuAe1y/FXXm8buXUsOubMFAgNgJ2JDQ==";
    /// A v2 blob of `golden_claims()` signed with the RFC 10073 test key.
    const GOLDEN_V2_BLOB: &str = include_str!("testdata/golden-v2.txt");

    fn golden_claims() -> Claims {
        Claims {
            v: CLAIMS_VERSION,
            license_id: "00112233445566778899aabbccddeeff".into(),
            customer: "Acme GmbH".into(),
            email: "admin@acme.example".into(),
            tier: "business".into(),
            product: "acme".into(),
            issued_at: 1_700_000_000,
            expires_at: Some(1_800_000_000),
            features: vec!["orgs".into(), "saml".into()],
            max_orgs: Some(50),
            max_seats: Some(10),
            note: "golden".into(),
        }
    }

    fn golden_public() -> [u8; 32] {
        hex::decode(GOLDEN_PUBLIC_HEX).unwrap().try_into().unwrap()
    }

    fn golden_allowlist() -> String {
        allowlist_line(&v1_blob_hash(GOLDEN_BLOB).unwrap(), "golden")
    }

    #[test]
    fn golden_v2_blob_still_verifies() {
        let key = vector_issuer_key();
        let claims = verifier(&[&key]).verify(GOLDEN_V2_BLOB.trim()).unwrap();
        assert_eq!(claims.license_id, "00112233445566778899aabbccddeeff");
        assert_eq!(claims.note, "golden");
        let blob = decode_v2(GOLDEN_V2_BLOB.trim());
        assert_eq!(blob.algorithm, "1.3.6.1.5.5.7.6.48");
        assert_eq!(blob.key_id, key.trusted_key().key_id());
    }

    #[test]
    fn legacy_encoder_reproduces_the_golden_v1_blob() {
        let key = ed25519_dalek::SigningKey::from_bytes(&GOLDEN_SEED);
        let env = v1_envelope(&golden_claims(), &key).unwrap();
        assert_eq!(B64.encode(&env), GOLDEN_BLOB);
        assert_eq!(
            legacy_v1_hash(&golden_claims(), &GOLDEN_SEED).unwrap(),
            v1_blob_hash(GOLDEN_BLOB).unwrap()
        );
        assert_eq!(
            hex::encode(key.verifying_key().as_bytes()),
            GOLDEN_PUBLIC_HEX
        );
    }

    #[test]
    fn v1_is_accepted_only_when_allowlisted() {
        let v2_key = vector_issuer_key();
        let legacy = LegacyV1::new(&[golden_public()], &golden_allowlist()).unwrap();
        let v = verifier(&[&v2_key]).with_legacy_v1(legacy);
        let claims = v.verify(GOLDEN_BLOB).unwrap();
        assert_eq!(claims.license_id, "00112233445566778899aabbccddeeff");

        let other = LegacyV1::new(&[golden_public()], &format!("{}\n", "ab".repeat(32))).unwrap();
        assert!(matches!(
            verifier(&[&v2_key])
                .with_legacy_v1(other)
                .verify(GOLDEN_BLOB),
            Err(DecodeError::NotAllowlisted)
        ));
    }

    #[test]
    fn v1_is_rejected_with_an_empty_allowlist_or_none() {
        let empty = LegacyV1::new(&[golden_public()], "").unwrap();
        assert!(matches!(
            Verifier::new(vec![])
                .with_legacy_v1(empty)
                .verify(GOLDEN_BLOB),
            Err(DecodeError::NotAllowlisted)
        ));
        assert!(matches!(
            Verifier::new(vec![]).verify(GOLDEN_BLOB),
            Err(DecodeError::NotAllowlisted)
        ));
    }

    #[test]
    fn allowlisted_v1_still_needs_a_trusted_legacy_key() {
        let stranger = *ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
            .verifying_key()
            .as_bytes();
        let legacy = LegacyV1::new(&[stranger], &golden_allowlist()).unwrap();
        assert!(matches!(
            Verifier::new(vec![])
                .with_legacy_v1(legacy)
                .verify(GOLDEN_BLOB),
            Err(DecodeError::BadSignature)
        ));
        let none = LegacyV1::new(&[], &golden_allowlist()).unwrap();
        assert!(matches!(
            Verifier::new(vec![])
                .with_legacy_v1(none)
                .verify(GOLDEN_BLOB),
            Err(DecodeError::BadSignature)
        ));
    }

    #[test]
    fn tampered_v1_falls_out_of_the_allowlist() {
        let mut bytes = B64.decode(GOLDEN_BLOB).unwrap();
        *bytes.last_mut().unwrap() ^= 0x01;
        let legacy = LegacyV1::new(&[golden_public()], &golden_allowlist()).unwrap();
        assert!(matches!(
            Verifier::new(vec![])
                .with_legacy_v1(legacy)
                .verify(&B64.encode(bytes)),
            Err(DecodeError::NotAllowlisted)
        ));
    }

    #[test]
    fn allowlist_parsing() {
        let hash = "ab".repeat(32);
        let text = format!("\n{hash}  lic-1\n   \n{}\n", "cd".repeat(32));
        assert_eq!(LegacyV1::new(&[], &text).unwrap().allowlist.len(), 2);
        assert!(matches!(
            LegacyV1::new(&[], &format!("{hash}\nnot-a-hash lic-2\n")),
            Err(Error::Allowlist { line: 2 })
        ));
        assert!(matches!(
            LegacyV1::new(&[], &hash[..62]),
            Err(Error::Allowlist { line: 1 })
        ));
    }

    #[test]
    fn reissue_keeps_the_v1_claim_bytes() {
        let key = vector_issuer_key();
        let v2 = reissue_v1(GOLDEN_BLOB, &golden_public(), &key).unwrap();
        assert_eq!(blob_version(&v2).unwrap(), BLOB_VERSION);
        let v1: SignedBlobV1 = parse(&B64.decode(GOLDEN_BLOB).unwrap()[HEADER_LEN..]).unwrap();
        assert_eq!(decode_v2(&v2).claims_cbor, v1.claims_cbor);
        let claims = verifier(&[&key]).verify(&v2).unwrap();
        assert_eq!(claims.issued_at, 1_700_000_000);
        assert_eq!(claims.expires_at, Some(1_800_000_000));

        assert!(matches!(
            reissue_v1(&v2, &golden_public(), &key),
            Err(Error::Decode(DecodeError::Malformed(_)))
        ));
        assert!(v1_blob_hash(&v2).is_err());
    }

    #[test]
    fn reissue_refuses_a_v1_blob_its_legacy_key_did_not_sign() {
        let key = vector_issuer_key();
        let mut forged_claims = golden_claims();
        forged_claims.max_seats = None;
        let mut claims_cbor = Vec::new();
        ciborium::into_writer(&forged_claims, &mut claims_cbor).unwrap();
        let forged = B64.encode(
            envelope(
                LEGACY_BLOB_VERSION,
                &SignedBlobV1 {
                    claims_cbor,
                    signature: vec![0x5a; 64],
                },
            )
            .unwrap(),
        );
        assert!(matches!(
            reissue_v1(&forged, &golden_public(), &key),
            Err(Error::Decode(DecodeError::BadSignature))
        ));

        let stranger = *ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
            .verifying_key()
            .as_bytes();
        assert!(matches!(
            reissue_v1(GOLDEN_BLOB, &stranger, &key),
            Err(Error::Decode(DecodeError::BadSignature))
        ));
    }

    #[test]
    fn legacy_key_files_load_raw_32_bytes() {
        let dir = std::env::temp_dir().join(format!("signetlib-legacy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("public.bin");
        let bad = dir.join("short.bin");
        std::fs::write(&good, golden_public()).unwrap();
        std::fs::write(&bad, [0u8; 31]).unwrap();
        let loaded = read_legacy_key(&good);
        let short = read_legacy_key(&bad);
        let composite = TrustedKey::load(&good);
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(loaded.unwrap(), golden_public());
        assert!(matches!(short, Err(Error::KeyLength { len: 31, .. })));
        assert!(matches!(
            composite,
            Err(Error::KeyFile {
                source: KeyError::LegacyEd25519,
                ..
            })
        ));
    }

    #[test]
    fn full_roundtrip_all_fields() {
        let signer = vector_issuer_key();
        let v = verifier(&[&signer]);
        let claims = Claims {
            v: CLAIMS_VERSION,
            license_id: "lic-9".into(),
            customer: "Globex".into(),
            email: "ops@globex.example".into(),
            tier: "enterprise".into(),
            product: "globex".into(),
            issued_at: 1_700_000_000,
            expires_at: Some(1_900_000_000),
            features: vec!["sso".into(), "audit".into(), "export".into()],
            max_orgs: Some(5),
            max_seats: Some(250),
            note: "renewal, net-30".into(),
        };
        let got = v.verify(&encode(&claims, &signer).unwrap()).unwrap();
        assert_eq!(got.v, claims.v);
        assert_eq!(got.license_id, claims.license_id);
        assert_eq!(got.customer, claims.customer);
        assert_eq!(got.email, claims.email);
        assert_eq!(got.tier, claims.tier);
        assert_eq!(got.product, claims.product);
        assert_eq!(got.issued_at, claims.issued_at);
        assert_eq!(got.expires_at, claims.expires_at);
        assert_eq!(got.features, claims.features);
        assert_eq!(got.max_orgs, claims.max_orgs);
        assert_eq!(got.max_seats, claims.max_seats);
        assert_eq!(got.note, claims.note);

        let lifetime = Claims {
            expires_at: None,
            ..claims
        };
        let got = v.verify(&encode(&lifetime, &signer).unwrap()).unwrap();
        assert_eq!(got.expires_at, None);
        assert_eq!(got.features, lifetime.features);
    }
}
