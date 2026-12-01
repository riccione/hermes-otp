mod common;

use common::*;
use predicates::prelude::*;
use tempfile::NamedTempFile;

/// Builds a v2 ciphertext with the frozen Argon2id parameters, for migration
/// tests.
fn v2_ciphertext(secret: &str, password: &str) -> String {
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};

    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).unwrap();

    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).unwrap();

    let params = Params::new(19_456, 2, 1, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), &salt, &mut key)
        .unwrap();

    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let ciphertext = cipher
        .encrypt(&XNonce::from(nonce), secret.as_bytes())
        .unwrap();

    format!(
        "v2${}${}${}",
        STANDARD.encode(salt),
        STANDARD.encode(nonce),
        STANDARD.encode(ciphertext)
    )
}

fn v2_record(alias: &str, secret: &str, created_at: u64) -> serde_json::Value {
    serde_json::json!({
        "alias": alias,
        "secret": secret,
        "is_unencrypted": false,
        "algorithm": "sha1",
        "digits": 6,
        "period": 30,
        "created_at": created_at
    })
}

#[test]
fn passwd_rotates_the_master_password() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", "old-pass"])
        .assert()
        .success();

    let before = std::fs::read_to_string(path)?;
    let record_line = before.lines().last().unwrap().to_string();

    // add() takes its own backup; drop it so we only observe passwd's
    let _ = std::fs::remove_file(path.with_extension("bak"));

    hermes(path)
        .arg("passwd")
        .args(["--password", "old-pass", "--new-password", "new-pass"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Master password updated."));

    // the new password works
    hermes(path)
        .arg("ls")
        .args(["secure", "-q", "--password", "new-pass"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    // the old password no longer does
    hermes(path)
        .arg("ls")
        .args(["secure", "-q", "--password", "old-pass"])
        .assert()
        .failure();

    // only the wrapper changed; the record ciphertext is untouched
    let after = std::fs::read_to_string(path)?;
    assert_eq!(after.lines().last().unwrap(), record_line);

    assert!(
        path.with_extension("bak").exists(),
        "routine backup should exist"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "codex must stay owner-only");
    }

    Ok(())
}

#[test]
fn passwd_rejects_wrong_current_password() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", "old-pass"])
        .assert()
        .success();
    let before = std::fs::read_to_string(path)?;
    let _ = std::fs::remove_file(path.with_extension("bak"));

    hermes(path)
        .arg("passwd")
        .args(["--password", "wrong", "--new-password", "new-pass"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password. Nothing was changed.",
        ));

    assert_eq!(
        std::fs::read_to_string(path)?,
        before,
        "a failed rotation must not modify the codex"
    );
    assert!(!path.with_extension("bak").exists());

    Ok(())
}

#[test]
fn passwd_rejects_unencrypted_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["plain", "-c", CODE, "-u"])
        .assert()
        .success();
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("passwd")
        .args(["--password", "a", "--new-password", "b"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "No encrypted records in this vault.",
        ));

    assert_eq!(std::fs::read_to_string(path)?, before);

    Ok(())
}

#[test]
fn passwd_rejects_legacy_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let record = legacy_record("legacy", 1);
    std::fs::write(path, format!("{}\n", serde_json::to_string(&record)?))?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("passwd")
        .args(["--password", "old-pass", "--new-password", "new-pass"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "legacy v1 format is no longer supported",
        ));

    assert_eq!(
        std::fs::read_to_string(path)?,
        before,
        "a rejected legacy record must not be rewritten"
    );

    Ok(())
}

#[test]
fn passwd_rejects_a_positional_alias() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("passwd")
        .args(["secure", "--password", "a", "--new-password", "b"])
        .assert()
        .failure()
        .code(2);

    Ok(())
}

#[test]
fn v2_vault_migrates_to_v3() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let record = v2_record("legacy", &v2_ciphertext(CODE, PASSWORD), 1);
    std::fs::write(path, format!("{}\n", serde_json::to_string(&record)?))?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("ls")
        .args(["legacy", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    let after = std::fs::read_to_string(path)?;
    assert!(after.starts_with("{\"version\":3"));
    assert!(after.contains("\"v3$"));

    let backup = path.with_extension("pre-v3.bak");
    assert!(backup.exists(), "pre-v3 backup should exist");
    assert_eq!(
        std::fs::read_to_string(&backup)?,
        before,
        "pre-v3 backup must hold the original vault"
    );

    // a second read is stable
    hermes(path)
        .arg("ls")
        .args(["legacy", "-q", "--password", PASSWORD])
        .assert()
        .success();
    assert_eq!(std::fs::read_to_string(path)?, after);

    Ok(())
}

#[test]
fn v2_migration_aborts_on_mixed_passwords() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let record_a = v2_record("a", &v2_ciphertext(CODE, "pw-a"), 1);
    let record_b = v2_record("b", &v2_ciphertext(CODE, "pw-b"), 2);
    std::fs::write(
        path,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&record_a)?,
            serde_json::to_string(&record_b)?
        ),
    )?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("ls")
        .args(["--password", "pw-a"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("could not decrypt record(s)"))
        .stderr(predicate::str::contains("b"));

    assert_eq!(
        std::fs::read_to_string(path)?,
        before,
        "a failed migration must not modify the codex"
    );
    assert!(!path.with_extension("pre-v3.bak").exists());

    Ok(())
}
