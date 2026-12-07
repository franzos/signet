//! Offline per-product license signing: claims shape, wire codec, keys, and
//! the shared `issue()` entry point used by both the CLI and the web shop.

pub mod claims;
pub mod codec;
mod issue;
mod keys;

pub use codec::{DecodeError, Error, LegacyV1, Verifier};
pub use issue::{issue, IssueParams, Issued};
pub use keys::{Algorithm, IssuerKey, KeyError, TrustedKey, SPKI_LEN};
