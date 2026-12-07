//! `signet-issuer`: offline issuer + verifier for per-product licenses.
//!
//! Holds a per-product private signing key on disk (`keys/<product>/`); the
//! app only ever sees the matching public key (baked in at build time from
//! `public.der`). Every issued license is appended to `ledger/<product>.jsonl`
//! so future-you can reconstruct what was sold, to whom, and when, even if the
//! customer lost the blob.
//!
//! See the project README for the overall design.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, TimeZone, Utc};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use signetlib::claims::{Claims, BLOB_VERSION, CLAIMS_VERSION, LEGACY_BLOB_VERSION};
use signetlib::codec;
use signetlib::{IssuerKey, LegacyV1, TrustedKey, Verifier};

#[derive(Parser, Debug)]
#[command(
    name = "signet-issuer",
    about = "Offline per-product license issuer",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Generate a fresh ML-DSA-65 + Ed25519 composite keypair. Writes the
    /// private key as PKCS#8 DER and the public key as SubjectPublicKeyInfo
    /// DER. The public key file(s) are what get baked into your
    /// application's license verifier.
    Keygen {
        /// Product this keypair belongs to (e.g. "acme", "globex").
        /// Keys are written to `keys/<product>/{private,public}.der`
        /// (with `--web`: `web-{private,public}.der`).
        #[arg(long)]
        product: String,
        /// Generate the shop's web keypair instead of the offline root
        /// one. The web private key is the one the shop process loads;
        /// verifiers should accept both public keys (root + web) so the
        /// web key can be rotated without invalidating root-signed
        /// licenses.
        #[arg(long)]
        web: bool,
        /// Overwrite existing key files. Without this, keygen refuses to
        /// clobber to prevent accidental key loss.
        #[arg(long)]
        force: bool,
    },
    /// Issue a license. Signs the claim set, prints the base64 blob to
    /// stdout, and appends a JSONL ledger row to `ledger/<product>.jsonl`.
    Issue {
        /// Product this license is for (e.g. "acme", "globex"). Selects
        /// the signing key + ledger and is stamped into the claims.
        #[arg(long)]
        product: String,
        /// Path to the private key. Defaults to `keys/<product>/private.der`.
        #[arg(long)]
        private_key: Option<PathBuf>,
        /// Ledger file. Defaults to `ledger/<product>.jsonl`. Created if
        /// absent; appended to otherwise.
        #[arg(long)]
        ledger: Option<PathBuf>,
        #[arg(long)]
        customer: String,
        #[arg(long)]
        email: String,
        /// Marketed tier name (e.g. "business"). Free-form on the wire:
        /// the app carries it as a label only and gates features off
        /// the `--feature` set, not the tier. Pick whatever you want
        /// surfaced on the activation page.
        #[arg(long)]
        tier: String,
        /// Expiry date as `YYYY-MM-DD`. Omit for a lifetime license.
        #[arg(long)]
        expires: Option<String>,
        /// Repeatable. Feature flag(s) this license unlocks (e.g.
        /// `--feature orgs --feature saml`).
        #[arg(long = "feature")]
        features: Vec<String>,
        /// Max number of orgs. Omit for unlimited.
        #[arg(long)]
        max_orgs: Option<u32>,
        /// Max number of seats. Omit for unlimited.
        #[arg(long)]
        max_seats: Option<u32>,
        /// Free-form note appended to the ledger row.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Verify a license blob against a public key. Useful when a customer
    /// reports activation failure: confirms the blob is well-formed and
    /// signed by the key the app expects.
    Verify {
        /// Product to verify against (e.g. "acme", "globex"). Selects
        /// the public key.
        #[arg(long)]
        product: String,
        /// Path to the public key. Defaults to `keys/<product>/public.der`.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Accept v1 blobs listed in this allowlist (from `allowlist`).
        /// Without it, v1 blobs are rejected.
        #[arg(long)]
        v1_allowlist: Option<PathBuf>,
        /// Repeatable. Raw 32-byte v1 public key that allowlisted v1 blobs
        /// must verify against. Defaults to `keys/<product>/public.bin`.
        #[arg(long = "legacy-key")]
        legacy_keys: Vec<PathBuf>,
        /// The base64 blob. Pass `-` to read from stdin.
        blob: String,
    },
    /// Print the v1 allowlist for the v1 licenses in a ledger: one
    /// `<sha256>  <license_id>` line per license, for applications to embed.
    /// Rebuilds each v1 blob from its ledger row with the v1 private key.
    Allowlist {
        #[arg(long)]
        product: String,
        /// Raw 32-byte v1 private key. Defaults to `keys/<product>/private.bin`.
        #[arg(long)]
        legacy_private_key: Option<PathBuf>,
        /// Defaults to `ledger/<product>.jsonl`.
        #[arg(long)]
        ledger: Option<PathBuf>,
    },
    /// Re-sign the v1 licenses in a ledger as v2, keeping every claim.
    /// Prints `<license_id>\t<email>\t<blob>` per license and appends a v2
    /// ledger row for each. Licenses that already have a v2 row are skipped.
    Reissue {
        #[arg(long)]
        product: String,
        /// Path to the private key. Defaults to `keys/<product>/private.der`.
        #[arg(long)]
        private_key: Option<PathBuf>,
        /// Defaults to `ledger/<product>.jsonl`.
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Re-sign only this license, even if it already has a v2 row.
        #[arg(long)]
        license_id: Option<String>,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen {
            product,
            web,
            force,
        } => cmd_keygen(&product, web, force),
        Cmd::Issue {
            product,
            private_key,
            ledger,
            customer,
            email,
            tier,
            expires,
            features,
            max_orgs,
            max_seats,
            note,
        } => cmd_issue(
            product,
            private_key,
            ledger,
            customer,
            email,
            tier,
            expires,
            features,
            max_orgs,
            max_seats,
            note,
        ),
        Cmd::Verify {
            product,
            public_key,
            v1_allowlist,
            legacy_keys,
            blob,
        } => cmd_verify(&product, public_key, v1_allowlist, legacy_keys, &blob),
        Cmd::Allowlist {
            product,
            legacy_private_key,
            ledger,
        } => cmd_allowlist(&product, legacy_private_key, ledger),
        Cmd::Reissue {
            product,
            private_key,
            ledger,
            license_id,
        } => cmd_reissue(&product, private_key, ledger, license_id.as_deref()),
    }
}

fn key_path(product: &str, name: &str) -> PathBuf {
    Path::new("keys").join(product).join(name)
}

fn ledger_path(product: &str, ledger: Option<PathBuf>) -> PathBuf {
    ledger.unwrap_or_else(|| Path::new("ledger").join(format!("{product}.jsonl")))
}

fn cmd_keygen(product: &str, web: bool, force: bool) -> anyhow::Result<()> {
    let out_dir = Path::new("keys").join(product);
    std::fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let (priv_name, pub_name) = if web {
        ("web-private.der", "web-public.der")
    } else {
        ("private.der", "public.der")
    };
    let priv_path = out_dir.join(priv_name);
    let pub_path = out_dir.join(pub_name);
    if pub_path.exists() && !force {
        bail!(
            "{} already exists; pass --force to overwrite (DANGEROUS — invalidates every license signed with the old key)",
            pub_path.display()
        );
    }

    let key = IssuerKey::generate()?;
    write_restricted(&priv_path, &key.to_pkcs8_der(), force)?;
    std::fs::write(&pub_path, key.trusted_key().to_spki_der())
        .with_context(|| format!("write {}", pub_path.display()))?;

    println!("Wrote private key: {}", priv_path.display());
    println!("Wrote public key:  {}", pub_path.display());
    println!();
    if web {
        println!(
            "Mount {} into the shop process; it is the key the shop loads for signing.",
            priv_path.display()
        );
        println!(
            "Keep {} offline. Your application verifier should trust BOTH public keys (root + web).",
            out_dir.join("private.der").display()
        );
    } else {
        println!(
            "Embed {} in your application's license verifier (include_bytes!) and rebuild.",
            pub_path.display()
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_issue(
    product: String,
    private_key: Option<PathBuf>,
    ledger: Option<PathBuf>,
    customer: String,
    email: String,
    tier: String,
    expires: Option<String>,
    features: Vec<String>,
    max_orgs: Option<u32>,
    max_seats: Option<u32>,
    note: String,
) -> anyhow::Result<()> {
    let private_key = private_key.unwrap_or_else(|| key_path(&product, "private.der"));
    let ledger = ledger_path(&product, ledger);
    let signing = IssuerKey::load(&private_key)?;

    let now = Utc::now();
    let expires_at = match expires {
        None => None,
        Some(s) => {
            let date = chrono::NaiveDate::parse_from_str(&s, "%Y-%m-%d")
                .with_context(|| format!("parse --expires {s} (want YYYY-MM-DD)"))?;
            // End of day in UTC to give the customer the full final day.
            let dt = date
                .and_hms_opt(23, 59, 59)
                .ok_or_else(|| anyhow!("invalid expiry date"))?;
            Some(Utc.from_utc_datetime(&dt).timestamp())
        }
    };

    let issued = signetlib::issue(
        signetlib::IssueParams {
            product: product.clone(),
            customer: customer.clone(),
            email: email.clone(),
            tier: tier.clone(),
            expires_at,
            features: features.clone(),
            max_orgs,
            max_seats,
            note: note.clone(),
        },
        now.timestamp(),
        &signing,
    )?;
    let claims = issued.claims;
    let blob = issued.blob;

    append_ledger(&ledger, &LedgerRow::from(&claims))?;

    println!("{blob}");
    eprintln!();
    eprintln!(
        "Issued license {} for {} <{}>",
        claims.license_id, customer, email
    );
    eprintln!("  product:    {product}");
    eprintln!("  tier:       {tier}");
    eprintln!(
        "  expires:    {}",
        match expires_at {
            Some(ts) => Utc
                .timestamp_opt(ts, 0)
                .single()
                .map(|d| d.to_rfc3339())
                .unwrap_or_else(|| ts.to_string()),
            None => "lifetime".to_string(),
        }
    );
    eprintln!("  features:   {}", features.join(", "));
    eprintln!(
        "  max_orgs:   {}",
        max_orgs
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unlimited".into())
    );
    eprintln!(
        "  max_seats:  {}",
        max_seats
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unlimited".into())
    );
    eprintln!("  ledger:     {}", ledger.display());
    Ok(())
}

fn cmd_verify(
    product: &str,
    public_key: Option<PathBuf>,
    v1_allowlist: Option<PathBuf>,
    legacy_keys: Vec<PathBuf>,
    blob: &str,
) -> anyhow::Result<()> {
    let public_key = public_key.unwrap_or_else(|| key_path(product, "public.der"));
    let mut verifier = Verifier::new(vec![TrustedKey::load(&public_key)?]);
    if let Some(path) = v1_allowlist {
        let allowlist = std::fs::read_to_string(&path)
            .with_context(|| format!("read v1 allowlist {}", path.display()))?;
        let legacy_keys = if legacy_keys.is_empty() {
            vec![key_path(product, "public.bin")]
        } else {
            legacy_keys
        };
        let keys = legacy_keys
            .iter()
            .map(|p| codec::read_legacy_key(p))
            .collect::<Result<Vec<_>, _>>()?;
        verifier = verifier.with_legacy_v1(LegacyV1::new(&keys, &allowlist)?);
    }
    let raw = if blob == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
        buf
    } else {
        blob.to_string()
    };
    let claims = verifier
        .verify(raw.trim())
        .map_err(|e| anyhow!("verification failed: {e}"))?;
    println!("{}", serde_json::to_string_pretty(&claims)?);
    Ok(())
}

fn cmd_allowlist(
    product: &str,
    legacy_private_key: Option<PathBuf>,
    ledger: Option<PathBuf>,
) -> anyhow::Result<()> {
    let key_file = legacy_private_key.unwrap_or_else(|| key_path(product, "private.bin"));
    let key = codec::read_legacy_key(&key_file)?;
    let ledger = ledger_path(product, ledger);
    let mut seen = HashSet::new();
    for row in read_ledger(&ledger)?
        .iter()
        .filter(|r| r.blob_version == LEGACY_BLOB_VERSION)
    {
        let hash = codec::legacy_v1_hash(&row.claims()?, &key)?;
        if seen.insert(hash) {
            println!("{}", codec::allowlist_line(&hash, &row.license_id));
        }
    }
    eprintln!("{} v1 license(s) from {}", seen.len(), ledger.display());
    Ok(())
}

fn cmd_reissue(
    product: &str,
    private_key: Option<PathBuf>,
    ledger: Option<PathBuf>,
    license_id: Option<&str>,
) -> anyhow::Result<()> {
    let private_key = private_key.unwrap_or_else(|| key_path(product, "private.der"));
    let signing = IssuerKey::load(&private_key)?;
    let ledger = ledger_path(product, ledger);
    let rows = read_ledger(&ledger)?;

    let pending: Vec<&LedgerRow> = match license_id {
        Some(id) => vec![rows
            .iter()
            .rfind(|r| r.license_id == id)
            .ok_or_else(|| anyhow!("no license {id} in {}", ledger.display()))?],
        None => {
            let mut done: HashSet<&str> = rows
                .iter()
                .filter(|r| r.blob_version != LEGACY_BLOB_VERSION)
                .map(|r| r.license_id.as_str())
                .collect();
            rows.iter()
                .filter(|r| r.blob_version == LEGACY_BLOB_VERSION)
                .filter(|r| done.insert(r.license_id.as_str()))
                .collect()
        }
    };

    use std::io::Write;
    let mut out = std::io::stdout().lock();
    for row in &pending {
        let blob = codec::encode(&row.claims()?, &signing)?;
        // Print before recording: a failed append costs a duplicate re-issue, never a lost blob.
        writeln!(out, "{}\t{}\t{blob}", row.license_id, row.email)
            .and_then(|()| out.flush())
            .context("write re-issued license to stdout")?;
        append_ledger(
            &ledger,
            &LedgerRow {
                blob_version: BLOB_VERSION,
                ..(*row).clone()
            },
        )?;
    }
    eprintln!(
        "Re-issued {} license(s) as v2; ledger: {}",
        pending.len(),
        ledger.display()
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerRow {
    issued_at: String,
    license_id: String,
    customer: String,
    email: String,
    product: String,
    tier: String,
    expires_at: Option<String>,
    features: Vec<String>,
    max_orgs: Option<u32>,
    max_seats: Option<u32>,
    note: String,
    /// Envelope version of the blob this row was signed as; rows without it are v1.
    #[serde(default = "legacy_blob_version")]
    blob_version: u8,
}

fn legacy_blob_version() -> u8 {
    LEGACY_BLOB_VERSION
}

fn rfc3339(ts: i64) -> Option<String> {
    Utc.timestamp_opt(ts, 0).single().map(|d| d.to_rfc3339())
}

fn unix(s: &str) -> anyhow::Result<i64> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.timestamp())
        .or_else(|_| s.parse())
        .with_context(|| format!("ledger timestamp {s}"))
}

impl From<&Claims> for LedgerRow {
    fn from(c: &Claims) -> Self {
        Self {
            issued_at: rfc3339(c.issued_at).unwrap_or_else(|| c.issued_at.to_string()),
            license_id: c.license_id.clone(),
            customer: c.customer.clone(),
            email: c.email.clone(),
            product: c.product.clone(),
            tier: c.tier.clone(),
            expires_at: c.expires_at.and_then(rfc3339),
            features: c.features.clone(),
            max_orgs: c.max_orgs,
            max_seats: c.max_seats,
            note: c.note.clone(),
            blob_version: BLOB_VERSION,
        }
    }
}

impl LedgerRow {
    fn claims(&self) -> anyhow::Result<Claims> {
        Ok(Claims {
            v: CLAIMS_VERSION,
            license_id: self.license_id.clone(),
            customer: self.customer.clone(),
            email: self.email.clone(),
            tier: self.tier.clone(),
            product: self.product.clone(),
            issued_at: unix(&self.issued_at)?,
            expires_at: self.expires_at.as_deref().map(unix).transpose()?,
            features: self.features.clone(),
            max_orgs: self.max_orgs,
            max_seats: self.max_seats,
            note: self.note.clone(),
        })
    }
}

fn read_ledger(path: &Path) -> anyhow::Result<Vec<LedgerRow>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("read ledger {}", path.display()))?;
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(i, line)| {
            serde_json::from_str(line)
                .with_context(|| format!("ledger {} line {}", path.display(), i + 1))
        })
        .collect()
}

fn append_ledger(path: &Path, row: &LedgerRow) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
    }
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("open ledger {}", path.display()))?;
    // Rows carry customer PII; tighten pre-existing looser files too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod ledger {}", path.display()))?;
    }
    let line = serde_json::to_string(row)?;
    writeln!(f, "{line}")?;
    Ok(())
}

/// Write a file with 0o600 perms on Unix (private key hygiene). Without
/// `force`, refuses to overwrite (create_new avoids the check-then-create
/// race); with `force`, removes the old file first so the fresh key is
/// always created 0600. On other platforms falls back to a plain write.
fn write_restricted(path: &Path, contents: &[u8], force: bool) -> anyhow::Result<()> {
    use std::io::Write;
    if force {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("remove {}", path.display())),
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(
            "{} already exists; pass --force to overwrite (DANGEROUS — invalidates every license signed with the old key)",
            path.display()
        ),
        Err(e) => return Err(e).with_context(|| format!("open {} for write", path.display())),
    };
    f.write_all(contents)?;
    Ok(())
}
