//! CLI integration tests. Each runs in a fresh tempdir because the binary
//! writes `keys/` and `ledger/` relative to the current working directory.

use std::path::Path;

use assert_cmd::Command;
use tempfile::{tempdir, TempDir};

fn issuer() -> Command {
    Command::cargo_bin("signet-issuer").unwrap()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn keygen(dir: &TempDir, product: &str) {
    issuer()
        .current_dir(dir.path())
        .args(["keygen", "--product", product])
        .assert()
        .success();
}

/// Issue a license in `dir` and return the base64 blob printed to stdout.
fn issue_blob(dir: &TempDir, extra: &[&str]) -> String {
    let mut args = vec![
        "issue",
        "--product",
        "acme",
        "--customer",
        "Acme GmbH",
        "--email",
        "a@acme.example",
        "--tier",
        "business",
    ];
    args.extend_from_slice(extra);
    let out = issuer()
        .current_dir(dir.path())
        .args(&args)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(out).unwrap().trim().to_string()
}

fn stderr_of_failure(dir: &TempDir, args: &[&str]) -> String {
    let out = issuer()
        .current_dir(dir.path())
        .args(args)
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();
    String::from_utf8(out).unwrap()
}

/// A v1 blob from the Ed25519-only issuer, its v1 key, and its ledger row.
const GOLDEN_V1_BLOB: &str = "T1BMQgGiYWNYzaxhdgFqbGljZW5zZV9pZHggMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmZoY3VzdG9tZXJpQWNtZSBHbWJIZWVtYWlscmFkbWluQGFjbWUuZXhhbXBsZWR0aWVyaGJ1c2luZXNzZ3Byb2R1Y3RkYWNtZWlpc3N1ZWRfYXQaZVPxAGpleHBpcmVzX2F0GmtJ0gBoZmVhdHVyZXOCZG9yZ3Nkc2FtbGhtYXhfb3JncxgyaW1heF9zZWF0cwpkbm90ZWZnb2xkZW5hc1hA2ySaM1DgrE/24bQsgCSbul9aJdFJZyxSl8Ff/smZ4LvcxB/j0cjkq1sLuAe1y/FXXm8buXUsOubMFAgNgJ2JDQ==";
const GOLDEN_V1_SEED: [u8; 32] = [0x42; 32];
const GOLDEN_V1_PUBLIC_HEX: &str =
    "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
const GOLDEN_V1_ROW: &str = r#"{"issued_at":"2023-11-14T22:13:20+00:00","license_id":"00112233445566778899aabbccddeeff","customer":"Acme GmbH","email":"admin@acme.example","product":"acme","tier":"business","expires_at":"2027-01-15T08:00:00+00:00","features":["orgs","saml"],"max_orgs":50,"max_seats":10,"note":"golden"}"#;
const GOLDEN_V1_ALLOWLIST: &str = "32ff5cf62bb978d35edde1a97c09caee3160c5adf7a8466b04bdf41b8120c0b4  00112233445566778899aabbccddeeff\n";

/// Lay down the v1 key pair and a ledger holding the golden v1 row.
fn v1_fixture(dir: &TempDir) {
    let keys = dir.path().join("keys/acme");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("private.bin"), GOLDEN_V1_SEED).unwrap();
    std::fs::write(
        keys.join("public.bin"),
        (0..32)
            .map(|i| u8::from_str_radix(&GOLDEN_V1_PUBLIC_HEX[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<u8>>(),
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("ledger")).unwrap();
    std::fs::write(
        dir.path().join("ledger/acme.jsonl"),
        format!("{GOLDEN_V1_ROW}\n"),
    )
    .unwrap();
}

#[test]
fn keygen_writes_keypair_with_restricted_private() {
    let dir = tempdir().unwrap();
    keygen(&dir, "acme");

    let priv_path = dir.path().join("keys/acme/private.der");
    let pub_path = dir.path().join("keys/acme/public.der");
    #[cfg(unix)]
    assert_eq!(mode(&priv_path), 0o600);
    assert_eq!(std::fs::metadata(&priv_path).unwrap().len(), 83);
    assert_eq!(
        std::fs::metadata(&pub_path).unwrap().len(),
        signetlib::SPKI_LEN as u64
    );
    assert!(signetlib::TrustedKey::load(&pub_path).is_ok());
    assert!(signetlib::IssuerKey::load(&priv_path).is_ok());
}

#[test]
fn keygen_leaves_v1_key_files_alone() {
    let dir = tempdir().unwrap();
    v1_fixture(&dir);
    keygen(&dir, "acme");
    assert_eq!(
        std::fs::read(dir.path().join("keys/acme/private.bin")).unwrap(),
        GOLDEN_V1_SEED
    );
}

#[test]
fn v1_raw_key_files_get_a_clear_error() {
    let dir = tempdir().unwrap();
    v1_fixture(&dir);
    let err = stderr_of_failure(
        &dir,
        &[
            "verify",
            "--product",
            "acme",
            "--public-key",
            "keys/acme/public.bin",
            GOLDEN_V1_BLOB,
        ],
    );
    assert!(err.contains("raw 32-byte Ed25519 key"), "{err}");
    let err = stderr_of_failure(
        &dir,
        &[
            "issue",
            "--product",
            "acme",
            "--private-key",
            "keys/acme/private.bin",
            "--customer",
            "A",
            "--email",
            "a@acme.example",
            "--tier",
            "business",
        ],
    );
    assert!(err.contains("raw 32-byte Ed25519 key"), "{err}");
}

#[test]
fn keygen_refuses_overwrite_without_force() {
    let dir = tempdir().unwrap();
    keygen(&dir, "acme");

    let out = issuer()
        .current_dir(dir.path())
        .args(["keygen", "--product", "acme"])
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();
    assert!(String::from_utf8_lossy(&out).contains("already exists"));

    issuer()
        .current_dir(dir.path())
        .args(["keygen", "--product", "acme", "--force"])
        .assert()
        .success();
}

#[test]
fn keygen_web_writes_web_named_keys() {
    let dir = tempdir().unwrap();
    issuer()
        .current_dir(dir.path())
        .args(["keygen", "--product", "acme", "--web"])
        .assert()
        .success();
    assert!(dir.path().join("keys/acme/web-private.der").exists());
    assert!(dir.path().join("keys/acme/web-public.der").exists());
}

#[test]
fn issue_prints_blob_and_appends_ledger() {
    let dir = tempdir().unwrap();
    keygen(&dir, "acme");

    let out = issuer()
        .current_dir(dir.path())
        .args([
            "issue",
            "--product",
            "acme",
            "--customer",
            "Acme GmbH",
            "--email",
            "a@acme.example",
            "--tier",
            "business",
            "--feature",
            "orgs",
            "--expires",
            "2027-07-05",
        ])
        .assert()
        .success()
        .get_output()
        .clone();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.trim().lines().collect();
    assert_eq!(lines.len(), 1);
    assert!(!lines[0].is_empty());

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Issued license"));
    assert!(!stdout.contains("Issued license"));

    let ledger = dir.path().join("ledger/acme.jsonl");
    let contents = std::fs::read_to_string(&ledger).unwrap();
    assert_eq!(contents.lines().count(), 1);
    assert!(contents.contains(r#""blob_version":2"#), "{contents}");
    #[cfg(unix)]
    assert_eq!(mode(&ledger), 0o600);
}

#[test]
fn issue_lifetime_when_no_expiry() {
    let dir = tempdir().unwrap();
    keygen(&dir, "acme");

    let out = issuer()
        .current_dir(dir.path())
        .args([
            "issue",
            "--product",
            "acme",
            "--customer",
            "Acme GmbH",
            "--email",
            "a@acme.example",
            "--tier",
            "business",
        ])
        .assert()
        .success()
        .get_output()
        .stderr
        .clone();
    assert!(String::from_utf8_lossy(&out).contains("lifetime"));
}

#[test]
fn issue_rejects_bad_expiry() {
    let dir = tempdir().unwrap();
    keygen(&dir, "acme");

    let out = issuer()
        .current_dir(dir.path())
        .args([
            "issue",
            "--product",
            "acme",
            "--customer",
            "Acme GmbH",
            "--email",
            "a@acme.example",
            "--tier",
            "business",
            "--expires",
            "not-a-date",
        ])
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();
    assert!(String::from_utf8_lossy(&out).contains("date"));
}

#[test]
fn verify_roundtrips_issued_blob() {
    let dir = tempdir().unwrap();
    keygen(&dir, "acme");
    let blob = issue_blob(&dir, &["--feature", "orgs"]);

    let out = issuer()
        .current_dir(dir.path())
        .args(["verify", "--product", "acme", &blob])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json = String::from_utf8(out).unwrap();
    assert!(json.contains("Acme GmbH"));
    assert!(json.contains("acme"));

    let out = issuer()
        .current_dir(dir.path())
        .args(["verify", "--product", "acme", "-"])
        .write_stdin(blob)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert!(String::from_utf8_lossy(&out).contains("Acme GmbH"));
}

#[test]
fn verify_rejects_tampered_blob() {
    let dir = tempdir().unwrap();
    keygen(&dir, "acme");
    let blob = issue_blob(&dir, &[]);

    let mut bytes = blob.into_bytes();
    let mid = bytes.len() / 2;
    bytes[mid] = if bytes[mid] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();

    let out = issuer()
        .current_dir(dir.path())
        .args(["verify", "--product", "acme", &tampered])
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();
    assert!(String::from_utf8_lossy(&out).contains("verification failed"));
}

#[test]
fn allowlist_reproduces_v1_blob_hashes_from_the_ledger() {
    let dir = tempdir().unwrap();
    v1_fixture(&dir);
    keygen(&dir, "acme");
    // A v2 row must not end up in the allowlist.
    issue_blob(&dir, &[]);

    let out = issuer()
        .current_dir(dir.path())
        .args(["allowlist", "--product", "acme"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(String::from_utf8(out).unwrap(), GOLDEN_V1_ALLOWLIST);
}

#[test]
fn verify_accepts_v1_only_with_the_allowlist() {
    let dir = tempdir().unwrap();
    v1_fixture(&dir);
    keygen(&dir, "acme");

    let err = stderr_of_failure(&dir, &["verify", "--product", "acme", GOLDEN_V1_BLOB]);
    assert!(err.contains("not in this application's allowlist"), "{err}");

    std::fs::write(dir.path().join("empty.txt"), "").unwrap();
    let err = stderr_of_failure(
        &dir,
        &[
            "verify",
            "--product",
            "acme",
            "--v1-allowlist",
            "empty.txt",
            GOLDEN_V1_BLOB,
        ],
    );
    assert!(err.contains("not in this application's allowlist"), "{err}");

    std::fs::write(dir.path().join("allow.txt"), GOLDEN_V1_ALLOWLIST).unwrap();
    let out = issuer()
        .current_dir(dir.path())
        .args([
            "verify",
            "--product",
            "acme",
            "--v1-allowlist",
            "allow.txt",
            GOLDEN_V1_BLOB,
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert!(String::from_utf8_lossy(&out).contains("00112233445566778899aabbccddeeff"));
}

#[test]
fn reissue_signs_v1_rows_as_v2_once() {
    let dir = tempdir().unwrap();
    v1_fixture(&dir);
    keygen(&dir, "acme");

    let reissue = |extra: &[&str]| {
        let mut args = vec!["reissue", "--product", "acme"];
        args.extend_from_slice(extra);
        let out = issuer()
            .current_dir(dir.path())
            .args(&args)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(out).unwrap()
    };

    let out = reissue(&[]);
    let fields: Vec<&str> = out.trim().split('\t').collect();
    assert_eq!(fields.len(), 3, "{out}");
    assert_eq!(fields[0], "00112233445566778899aabbccddeeff");
    assert_eq!(fields[1], "admin@acme.example");

    let json = issuer()
        .current_dir(dir.path())
        .args(["verify", "--product", "acme", fields[2]])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let claims: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(claims["license_id"], "00112233445566778899aabbccddeeff");
    assert_eq!(claims["issued_at"], 1_700_000_000);
    assert_eq!(claims["expires_at"], 1_800_000_000);
    assert_eq!(claims["features"], serde_json::json!(["orgs", "saml"]));
    assert_eq!(claims["max_seats"], 10);
    assert_eq!(claims["note"], "golden");

    let ledger = dir.path().join("ledger/acme.jsonl");
    let rows = std::fs::read_to_string(&ledger).unwrap();
    let lines: Vec<&str> = rows.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[1],
        GOLDEN_V1_ROW.replace(r#""golden"}"#, r#""golden","blob_version":2}"#)
    );
    #[cfg(unix)]
    assert_eq!(mode(&ledger), 0o600);

    assert_eq!(reissue(&[]), "");
    assert_eq!(std::fs::read_to_string(&ledger).unwrap().lines().count(), 2);

    let again = reissue(&["--license-id", "00112233445566778899aabbccddeeff"]);
    assert_eq!(again.lines().count(), 1);
    assert_eq!(std::fs::read_to_string(&ledger).unwrap().lines().count(), 3);

    let err = stderr_of_failure(
        &dir,
        &["reissue", "--product", "acme", "--license-id", "nope"],
    );
    assert!(err.contains("no license nope"), "{err}");
}
