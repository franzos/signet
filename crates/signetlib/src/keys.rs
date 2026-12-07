//! RFC 10073 `id-MLDSA65-Ed25519-SHA512` keys (SPKI / PKCS#8 DER) and signatures.

use std::path::Path;

use ed25519_dalek::Signer as _;
use ml_dsa::{ExpandedSigningKey, MlDsa65, Signature as MlDsaSignature, B32};
use rand::rngs::SysRng;
use rand::TryRng as _;
use sha2::{Digest, Sha256, Sha512};

use crate::codec::Error;

/// Signature algorithms a signet key can carry. Closed on purpose: the
/// algorithm comes from the trusted key, never from configuration or a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// `id-MLDSA65-Ed25519-SHA512` (RFC 10073): both component signatures must verify.
    MlDsa65Ed25519,
}

impl Algorithm {
    /// Dotted registered OID, as carried in the blob's `a` field.
    #[must_use]
    pub const fn oid(self) -> &'static str {
        match self {
            Self::MlDsa65Ed25519 => "1.3.6.1.5.5.7.6.48",
        }
    }
}

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

const MLDSA_PUBLIC_LEN: usize = 1952;
const MLDSA_SIGNATURE_LEN: usize = 3309;
const SEED_LEN: usize = 32;

/// Raw composite public key: ML-DSA-65 public key || Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = MLDSA_PUBLIC_LEN + 32;
/// Composite signature: ML-DSA-65 signature || Ed25519 signature.
pub const SIGNATURE_LEN: usize = MLDSA_SIGNATURE_LEN + 64;
const PRIVATE_KEY_LEN: usize = SEED_LEN + 32;

/// Bytes of the blob's `k` field: a truncated SHA-256 of the SPKI DER.
pub const KEY_ID_LEN: usize = 8;

const SPKI_HEADER: [u8; 21] = [
    0x30, 0x82, 0x07, 0xd1, // SEQUENCE, 2001 bytes
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06,
    0x30, // AlgorithmIdentifier
    0x03, 0x82, 0x07, 0xc1, 0x00, // BIT STRING, 1985 bytes, no unused bits
];
const PKCS8_HEADER: [u8; 19] = [
    0x30, 0x51, // SEQUENCE, 81 bytes
    0x02, 0x01, 0x00, // version v1(0)
    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06,
    0x30, // AlgorithmIdentifier
    0x04, 0x40, // OCTET STRING, 64 bytes
];
/// Size of a public key file (`public.der`).
pub const SPKI_LEN: usize = SPKI_HEADER.len() + PUBLIC_KEY_LEN;
const PKCS8_LEN: usize = PKCS8_HEADER.len() + PRIVATE_KEY_LEN;

/// Why a key's bytes were rejected.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error(
        "this is a raw 32-byte Ed25519 key from the v1 format; \
         generate an ML-DSA-65 + Ed25519 key with `signet-issuer keygen`"
    )]
    LegacyEd25519,
    #[error("{found} bytes, expected {expected}")]
    Length { expected: usize, found: usize },
    #[error("not an id-MLDSA65-Ed25519-SHA512 key (DER header or OID mismatch)")]
    NotComposite,
    #[error("invalid Ed25519 public key component")]
    Ed25519,
}

fn strip_header<'a>(der: &'a [u8], header: &[u8], len: usize) -> Result<&'a [u8], KeyError> {
    if der.len() == 32 {
        return Err(KeyError::LegacyEd25519);
    }
    if der.len() != len {
        return Err(KeyError::Length {
            expected: len,
            found: der.len(),
        });
    }
    der.strip_prefix(header).ok_or(KeyError::NotComposite)
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::ReadKey {
        path: path.to_path_buf(),
        source,
    })
}

fn in_file(path: &Path) -> impl FnOnce(KeyError) -> Error + '_ {
    move |source| Error::KeyFile {
        path: path.to_path_buf(),
        source,
    }
}

/// A public key a verifier trusts.
#[derive(Clone)]
pub struct TrustedKey {
    mldsa: ml_dsa::VerifyingKey<MlDsa65>,
    ed25519: ed25519_dalek::VerifyingKey,
    key_id: [u8; KEY_ID_LEN],
}

impl TrustedKey {
    /// Parse a DER `SubjectPublicKeyInfo`, the format of `public.der` and
    /// `web-public.der`. Works on `include_bytes!` output.
    ///
    /// # Errors
    /// [`KeyError`] when the bytes are not an `id-MLDSA65-Ed25519-SHA512` key.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, KeyError> {
        let raw = strip_header(der, &SPKI_HEADER, SPKI_LEN)?;
        let (mldsa, ed) = raw.split_at(MLDSA_PUBLIC_LEN);
        let mldsa = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(mldsa)
            .map_err(|_| KeyError::NotComposite)?;
        let ed: [u8; 32] = ed.try_into().map_err(|_| KeyError::NotComposite)?;
        Ok(Self {
            mldsa: ml_dsa::VerifyingKey::decode(&mldsa),
            ed25519: ed25519_dalek::VerifyingKey::from_bytes(&ed).map_err(|_| KeyError::Ed25519)?,
            key_id: key_id(der),
        })
    }

    /// Load a public key file written by `signet-issuer keygen`.
    ///
    /// # Errors
    /// The file can't be read or doesn't hold a composite public key.
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::from_spki_der(&read(path)?).map_err(in_file(path))
    }

    #[must_use]
    pub fn to_spki_der(&self) -> Vec<u8> {
        let mut der = Vec::with_capacity(SPKI_LEN);
        der.extend_from_slice(&SPKI_HEADER);
        der.extend_from_slice(&self.mldsa.encode());
        der.extend_from_slice(self.ed25519.as_bytes());
        der
    }

    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa65Ed25519
    }

    #[must_use]
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.key_id
    }

    /// RFC 10073 Composite-ML-DSA.Verify: true only if both components verify.
    pub(crate) fn verify(&self, msg: &[u8], signature: &[u8], ctx: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LEN {
            return false;
        }
        let Some(mp) = message_representative(msg, ctx) else {
            return false;
        };
        let (mldsa_sig, ed_sig) = signature.split_at(MLDSA_SIGNATURE_LEN);
        let Ok(mldsa_sig) = MlDsaSignature::<MlDsa65>::try_from(mldsa_sig) else {
            return false;
        };
        let Ok(ed_sig) = ed25519_dalek::Signature::from_slice(ed_sig) else {
            return false;
        };
        let mldsa_ok = self.mldsa.verify_with_context(&mp, LABEL, &mldsa_sig);
        let ed_ok = self.ed25519.verify_strict(&mp, &ed_sig).is_ok();
        mldsa_ok && ed_ok
    }
}

impl std::fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustedKey")
            .field("algorithm", &self.algorithm())
            .field("key_id", &hex::encode(self.key_id))
            .finish_non_exhaustive()
    }
}

/// A private key that signs licenses.
#[derive(Clone)]
pub struct IssuerKey {
    seed: ml_dsa::SigningKey<MlDsa65>,
    mldsa: ExpandedSigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
    trusted: TrustedKey,
}

impl IssuerKey {
    /// Fresh key from the OS CSPRNG; both components are new.
    ///
    /// # Errors
    /// [`Error::Rng`] when the OS has no randomness to give.
    pub fn generate() -> Result<Self, Error> {
        let mut raw = [0u8; PRIVATE_KEY_LEN];
        SysRng.try_fill_bytes(&mut raw).map_err(|_| Error::Rng)?;
        Ok(Self::from_raw(&raw))
    }

    /// Parse a DER PKCS#8 private key, the format of `private.der` and
    /// `web-private.der`.
    ///
    /// # Errors
    /// [`KeyError`] when the bytes are not an `id-MLDSA65-Ed25519-SHA512` key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, KeyError> {
        let raw = strip_header(der, &PKCS8_HEADER, PKCS8_LEN)?;
        let raw: &[u8; PRIVATE_KEY_LEN] = raw.try_into().map_err(|_| KeyError::NotComposite)?;
        Ok(Self::from_raw(raw))
    }

    /// Load a private key file written by `signet-issuer keygen`.
    ///
    /// # Errors
    /// The file can't be read or doesn't hold a composite private key.
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::from_pkcs8_der(&read(path)?).map_err(in_file(path))
    }

    /// RFC 10073 private key: ML-DSA seed || Ed25519 private key.
    fn from_raw(raw: &[u8; PRIVATE_KEY_LEN]) -> Self {
        let (seed, ed) = raw.split_at(SEED_LEN);
        let seed = B32::try_from(seed).expect("split at the seed length");
        let ed: &[u8; 32] = ed.try_into().expect("split leaves 32 bytes");
        let seed = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed);
        let mldsa = ExpandedSigningKey::from_seed(seed.as_seed());
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed);
        let mut spki = Vec::with_capacity(SPKI_LEN);
        spki.extend_from_slice(&SPKI_HEADER);
        spki.extend_from_slice(&mldsa.verifying_key().encode());
        spki.extend_from_slice(ed25519.verifying_key().as_bytes());
        let trusted = TrustedKey::from_spki_der(&spki).expect("well-formed SPKI from own key");
        Self {
            seed,
            mldsa,
            ed25519,
            trusted,
        }
    }

    #[must_use]
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        let mut der = Vec::with_capacity(PKCS8_LEN);
        der.extend_from_slice(&PKCS8_HEADER);
        der.extend_from_slice(self.seed.as_seed());
        der.extend_from_slice(self.ed25519.as_bytes());
        der
    }

    /// The matching public key.
    #[must_use]
    pub fn trusted_key(&self) -> &TrustedKey {
        &self.trusted
    }

    /// RFC 10073 Composite-ML-DSA.Sign with hedged ML-DSA signing.
    pub(crate) fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        let mp = message_representative(msg, ctx).ok_or(Error::Sign)?;
        let mldsa = self
            .mldsa
            .sign_randomized(&mp, LABEL, &mut SysRng)
            .map_err(|_| Error::Sign)?;
        let ed = self.ed25519.sign(&mp);
        let mut sig = Vec::with_capacity(SIGNATURE_LEN);
        sig.extend_from_slice(&mldsa.encode());
        sig.extend_from_slice(&ed.to_bytes());
        Ok(sig)
    }
}

impl std::fmt::Debug for IssuerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerKey")
            .field("trusted", &self.trusted)
            .finish_non_exhaustive()
    }
}

/// M' = Prefix || Label || len(ctx) || ctx || SHA-512(M); `None` when ctx exceeds 255 bytes.
fn message_representative(msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let mut mp = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    mp.extend_from_slice(PREFIX);
    mp.extend_from_slice(LABEL);
    mp.push(ctx_len);
    mp.extend_from_slice(ctx);
    mp.extend_from_slice(&Sha512::digest(msg));
    Some(mp)
}

fn key_id(spki: &[u8]) -> [u8; KEY_ID_LEN] {
    let digest = Sha256::digest(spki);
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&digest[..KEY_ID_LEN]);
    id
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    use super::*;

    /// RFC 10073 Appendix E, `id-MLDSA65-Ed25519-SHA512`, identical to the
    /// lamps-wg/draft-composite-sigs testvectors.json at commit f0627ab.
    const VECTOR: &str = include_str!("testdata/rfc10073-mldsa65-ed25519.json");

    struct Vector {
        m: Vec<u8>,
        ctx: Vec<u8>,
        pk: Vec<u8>,
        sk: Vec<u8>,
        sk_pkcs8: Vec<u8>,
        s: Vec<u8>,
        s_with_context: Vec<u8>,
        x5c: Vec<u8>,
    }

    fn vector() -> Vector {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        let b = |s: &serde_json::Value| B64.decode(s.as_str().unwrap()).unwrap();
        let t = &v["test"];
        assert_eq!(t["tcId"], "id-MLDSA65-Ed25519-SHA512");
        Vector {
            m: b(&v["m"]),
            ctx: b(&v["ctx"]),
            pk: b(&t["pk"]),
            sk: b(&t["sk"]),
            sk_pkcs8: b(&t["sk_pkcs8"]),
            s: b(&t["s"]),
            s_with_context: b(&t["sWithContext"]),
            x5c: b(&t["x5c"]),
        }
    }

    fn spki(raw: &[u8]) -> Vec<u8> {
        [&SPKI_HEADER[..], raw].concat()
    }

    /// A fixed composite key for tests that need stable bytes.
    pub(crate) fn vector_issuer_key() -> IssuerKey {
        IssuerKey::from_pkcs8_der(&vector().sk_pkcs8).unwrap()
    }

    #[test]
    fn rfc_vector_signatures_verify() {
        let v = vector();
        assert_eq!(v.pk.len(), PUBLIC_KEY_LEN);
        assert_eq!(v.s.len(), SIGNATURE_LEN);
        let key = TrustedKey::from_spki_der(&spki(&v.pk)).unwrap();
        assert!(key.verify(&v.m, &v.s, b""));
        assert!(key.verify(&v.m, &v.s_with_context, &v.ctx));
        assert!(!key.verify(&v.m, &v.s, &v.ctx));
        assert!(!key.verify(&v.m, &v.s_with_context, b""));
        assert!(!key.verify(b"other message", &v.s, b""));
    }

    #[test]
    fn rfc_vector_private_key_derives_public_key_and_signs() {
        let v = vector();
        let key = IssuerKey::from_pkcs8_der(&v.sk_pkcs8).unwrap();
        assert_eq!(key.to_pkcs8_der(), v.sk_pkcs8);
        assert_eq!(&key.to_pkcs8_der()[PKCS8_HEADER.len()..], &v.sk[..]);
        assert_eq!(key.trusted_key().to_spki_der(), spki(&v.pk));

        let sig = key.sign(&v.m, &v.ctx).unwrap();
        let public = TrustedKey::from_spki_der(&spki(&v.pk)).unwrap();
        assert!(public.verify(&v.m, &sig, &v.ctx));
    }

    #[test]
    fn rfc_vector_certificate_carries_the_same_spki() {
        let v = vector();
        let at = v
            .x5c
            .windows(SPKI_HEADER.len())
            .position(|w| w == SPKI_HEADER)
            .expect("SPKI in certificate");
        let der = &v.x5c[at..at + SPKI_LEN];
        assert_eq!(der, spki(&v.pk));
        assert!(TrustedKey::from_spki_der(der).is_ok());
    }

    #[test]
    fn each_corrupted_component_fails() {
        let key = IssuerKey::generate().unwrap();
        let sig = key.sign(b"msg", b"ctx").unwrap();
        let public = key.trusted_key();
        assert!(public.verify(b"msg", &sig, b"ctx"));

        let mut mldsa_bad = sig.clone();
        mldsa_bad[10] ^= 0x01;
        assert!(!public.verify(b"msg", &mldsa_bad, b"ctx"));

        let mut ed_bad = sig.clone();
        ed_bad[MLDSA_SIGNATURE_LEN + 10] ^= 0x01;
        assert!(!public.verify(b"msg", &ed_bad, b"ctx"));

        assert!(!public.verify(b"msg", &sig[..SIGNATURE_LEN - 1], b"ctx"));
        assert!(!public.verify(b"msg", &sig, &[0u8; 256]));
    }

    #[test]
    fn one_valid_component_is_not_enough() {
        let a = IssuerKey::generate().unwrap();
        let b = IssuerKey::generate().unwrap();
        let sig_a = a.sign(b"msg", b"").unwrap();
        let sig_b = b.sign(b"msg", b"").unwrap();
        // A's ML-DSA half with B's Ed25519 half: each half is a real signature.
        let mixed = [&sig_a[..MLDSA_SIGNATURE_LEN], &sig_b[MLDSA_SIGNATURE_LEN..]].concat();
        assert!(!a.trusted_key().verify(b"msg", &mixed, b""));
        assert!(!b.trusted_key().verify(b"msg", &mixed, b""));
    }

    #[test]
    fn key_files_reject_wrong_shapes() {
        let key = IssuerKey::generate().unwrap();
        let public = key.trusted_key().to_spki_der();
        let private = key.to_pkcs8_der();
        assert_eq!(public.len(), SPKI_LEN);
        assert_eq!(private.len(), PKCS8_LEN);

        let back = TrustedKey::from_spki_der(&public).unwrap();
        assert_eq!(back.key_id(), key.trusted_key().key_id());
        assert_eq!(
            IssuerKey::from_pkcs8_der(&private).unwrap().to_pkcs8_der(),
            private
        );

        assert!(matches!(
            TrustedKey::from_spki_der(&public[..public.len() - 1]),
            Err(KeyError::Length { .. })
        ));
        assert!(matches!(
            IssuerKey::from_pkcs8_der(&private[..40]),
            Err(KeyError::Length { .. })
        ));
        assert!(matches!(
            TrustedKey::from_spki_der(&[7u8; 32]),
            Err(KeyError::LegacyEd25519)
        ));
        assert!(matches!(
            IssuerKey::from_pkcs8_der(&[7u8; 32]),
            Err(KeyError::LegacyEd25519)
        ));

        // id-MLDSA44-Ed25519-SHA512 (…6.39) in place of …6.48.
        let mut wrong_oid = public.clone();
        wrong_oid[15] = 0x27;
        assert!(matches!(
            TrustedKey::from_spki_der(&wrong_oid),
            Err(KeyError::NotComposite)
        ));
        let mut wrong_oid = private.clone();
        wrong_oid[16] = 0x27;
        assert!(matches!(
            IssuerKey::from_pkcs8_der(&wrong_oid),
            Err(KeyError::NotComposite)
        ));
        // A private key where a public key is expected.
        assert!(matches!(
            TrustedKey::from_spki_der(&private),
            Err(KeyError::Length { .. })
        ));
    }

    #[test]
    fn debug_output_has_no_key_material() {
        let key = vector_issuer_key();
        let debug = format!("{key:?}");
        assert!(debug.contains("key_id"));
        assert!(!debug.contains(&hex::encode(&key.to_pkcs8_der()[PKCS8_HEADER.len()..])));
    }
}
