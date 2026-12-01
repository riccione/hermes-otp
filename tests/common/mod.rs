#![allow(dead_code)]

use assert_cmd::cargo::cargo_bin_cmd;
use tempfile::NamedTempFile;

pub const CODE: &str = "BQZH47HMIUUQOQVAXO3MCRUP3OGR3OIL";
pub const ALIAS: &str = "test_simple";
pub const PASSWORD: &str = "password";

/// helper fn hermes pointing to a temp file
pub fn hermes(path: &std::path::Path) -> assert_cmd::Command {
    let mut cmd = cargo_bin_cmd!("hermes-otp");
    cmd.arg("--path").arg(path);
    cmd
}

pub fn export_json(
    path: &std::path::Path,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = NamedTempFile::new()?;

    hermes(path)
        .arg("export")
        .arg("-o")
        .arg(out.path())
        .assert()
        .success();

    let content = std::fs::read_to_string(out.path())?;
    Ok(serde_json::from_str(&content)?)
}

/// A v1 record as written by hermes-otp <= 0.7.x. Its magic-crypt payload is
/// no longer decryptable.
pub fn legacy_record(alias: &str, created_at: u64) -> serde_json::Value {
    serde_json::json!({
        "alias": alias,
        "secret": "3q2+7w==",
        "is_unencrypted": false,
        "algorithm": "sha1",
        "digits": 6,
        "period": 30,
        "created_at": created_at
    })
}

/// A real v3 vault with one extra malformed line appended.
pub fn codex_with_bad_line(bad_line: &str) -> Result<NamedTempFile, Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["seed", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let mut content = std::fs::read_to_string(path)?;
    content.push_str(bad_line);
    content.push('\n');
    std::fs::write(path, content)?;

    // add() backed up the empty file; drop it so tests can assert on backups.
    let _ = std::fs::remove_file(path.with_extension("bak"));

    Ok(file)
}

/// A plaintext record, as found in pre-v3 vaults or array imports.
pub fn plaintext_record(alias: &str, secret: &str, created_at: u64) -> serde_json::Value {
    serde_json::json!({
        "alias": alias,
        "secret": secret,
        "is_unencrypted": true,
        "algorithm": "sha1",
        "digits": 6,
        "period": 30,
        "created_at": created_at
    })
}

/// Imports plaintext records through the array import path.
pub fn import_plaintext(
    path: &std::path::Path,
    records: serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    std::fs::write(file.path(), serde_json::to_string(&records)?)?;

    hermes(path)
        .arg("import")
        .arg(file.path())
        .assert()
        .success();

    Ok(())
}
