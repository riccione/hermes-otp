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

/// Unwraps a v3 vault key header independently of the binary under test.
fn v3_key(wrapper: &str, password: &str) -> [u8; 32] {
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use chacha20poly1305::{
        KeyInit, XChaCha20Poly1305, XNonce,
        aead::{Aead, Payload},
    };

    let rest = wrapper.strip_prefix("v3w$").expect("v3w$ prefix");
    let parts: Vec<&str> = rest.split('$').collect();
    assert_eq!(parts.len(), 3);

    let salt = STANDARD.decode(parts[0]).unwrap();
    let nonce = STANDARD.decode(parts[1]).unwrap();
    let ciphertext = STANDARD.decode(parts[2]).unwrap();

    let params = Params::new(19_456, 2, 1, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), &salt, &mut kek)
        .unwrap();

    let cipher = XChaCha20Poly1305::new_from_slice(&kek).unwrap();
    let nonce: [u8; 24] = nonce.try_into().unwrap();
    let plaintext = cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: b"hermes-otp:v3:vault-key",
            },
        )
        .unwrap();
    plaintext.try_into().unwrap()
}

/// Decrypts a v3 record independently of the binary under test.
fn v3_decrypt_record(secret: &str, key: &[u8; 32], alias: &str) -> Result<String, ()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use chacha20poly1305::{
        KeyInit, XChaCha20Poly1305, XNonce,
        aead::{Aead, Payload},
    };

    let rest = secret.strip_prefix("v3$").ok_or(())?;
    let parts: Vec<&str> = rest.split('$').collect();
    if parts.len() != 2 {
        return Err(());
    }
    let nonce: [u8; 24] = STANDARD
        .decode(parts[0])
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())?;
    let ciphertext = STANDARD.decode(parts[1]).map_err(|_| ())?;

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| ())?;
    let plaintext = cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: alias.as_bytes(),
            },
        )
        .map_err(|_| ())?;
    String::from_utf8(plaintext).map_err(|_| ())
}

fn vault_header_and_record(content: &str, alias: &str) -> (String, String) {
    let header: serde_json::Value = serde_json::from_str(content.lines().next().unwrap()).unwrap();
    let wrapper = header["vault"].as_str().unwrap().to_string();

    let secret = content
        .lines()
        .skip(1)
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|record| record["alias"] == alias)
        .and_then(|record| record["secret"].as_str().map(str::to_string))
        .unwrap();

    (wrapper, secret)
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
    let (old_wrapper, old_secret) = vault_header_and_record(&before, "secure");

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

    let after = std::fs::read_to_string(path)?;
    let (new_wrapper, new_secret) = vault_header_and_record(&after, "secure");
    assert_ne!(new_wrapper, old_wrapper, "vault key wrapper must change");
    assert_ne!(new_secret, old_secret, "record must be re-encrypted");

    // The old key cannot decrypt the new ciphertext, proving a fresh key was
    // generated rather than merely re-wrapping the old one.
    let old_key = v3_key(&old_wrapper, "old-pass");
    assert!(
        v3_decrypt_record(&new_secret, &old_key, "secure").is_err(),
        "old vault key must not decrypt rotated records"
    );
    let new_key = v3_key(&new_wrapper, "new-pass");
    assert_eq!(
        v3_decrypt_record(&new_secret, &new_key, "secure").unwrap(),
        CODE
    );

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

    import_plaintext(
        path,
        serde_json::json!([plaintext_record("plain", CODE, 1)]),
    )?;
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

#[test]
fn passwd_leaves_codex_unchanged_when_a_record_cannot_be_decrypted()
-> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    for alias in ["keep", "broken"] {
        hermes(path)
            .arg("add")
            .args([alias, "-c", CODE, "--password", "old-pass"])
            .assert()
            .success();
    }

    let content = std::fs::read_to_string(path)?;
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let broken = lines
        .iter_mut()
        .skip(1)
        .find(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .ok()
                .is_some_and(|record| record["alias"] == "broken")
        })
        .unwrap();
    let mut record: serde_json::Value = serde_json::from_str(broken)?;
    let secret = record["secret"].as_str().unwrap();
    let mut tampered = secret.to_string();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    record["secret"] = serde_json::Value::String(tampered);
    *broken = serde_json::to_string(&record)?;

    std::fs::write(path, lines.join("\n") + "\n")?;
    let before = std::fs::read_to_string(path)?;
    let _ = std::fs::remove_file(path.with_extension("bak"));

    hermes(path)
        .arg("passwd")
        .args(["--password", "old-pass", "--new-password", "new-pass"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Could not decrypt record 'broken'",
        ))
        .stderr(predicate::str::contains("Nothing was changed."));

    assert_eq!(std::fs::read_to_string(path)?, before);
    assert!(
        !path.with_extension("bak").exists(),
        "failed rotation must not create a backup"
    );

    // The untouched record still decrypts with the old password.
    hermes(path)
        .arg("ls")
        .args(["keep", "-q", "--password", "old-pass"])
        .assert()
        .success();

    Ok(())
}

#[test]
fn passwd_rotation_preserves_plaintext_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    import_plaintext(
        path,
        serde_json::json!([plaintext_record("plain", CODE, 1)]),
    )?;
    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", "old-pass"])
        .assert()
        .success();

    hermes(path)
        .arg("passwd")
        .args(["--password", "old-pass", "--new-password", "new-pass"])
        .assert()
        .success();

    let content = std::fs::read_to_string(path)?;
    let plain: serde_json::Value = content
        .lines()
        .skip(1)
        .filter_map(|line| serde_json::from_str(line).ok())
        .find(|record: &serde_json::Value| record["alias"] == "plain")
        .unwrap();
    assert_eq!(plain["is_unencrypted"], true);
    assert_eq!(plain["secret"], CODE);

    hermes(path)
        .arg("ls")
        .args(["plain", "-q"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);
    hermes(path)
        .arg("ls")
        .args(["secure", "-q", "--password", "new-pass"])
        .assert()
        .success();
    hermes(path)
        .arg("ls")
        .args(["secure", "-q", "--password", "old-pass"])
        .assert()
        .failure();

    Ok(())
}

#[test]
fn passwd_rotation_preserves_hotp_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args([
            "bank",
            "-c",
            CODE,
            "--hotp",
            "--counter",
            "7",
            "--password",
            "old-pass",
        ])
        .assert()
        .success();

    hermes(path)
        .arg("passwd")
        .args(["--password", "old-pass", "--new-password", "new-pass"])
        .assert()
        .success();

    let json = export_json(path)?;
    let record = &json["records"][0];
    assert_eq!(record["type"], "hotp");
    assert_eq!(record["counter"], 7);

    let output = hermes(path)
        .arg("hotp")
        .args(["bank", "-f", "json", "--password", "new-pass"])
        .output()?;
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["counter"], 7);
    assert_eq!(result["next_counter"], 8);

    Ok(())
}

#[test]
fn passwd_migrates_v2_and_rotates_the_key() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let record = v2_record("legacy", &v2_ciphertext(CODE, PASSWORD), 1);
    std::fs::write(path, format!("{}\n", serde_json::to_string(&record)?))?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("passwd")
        .args(["--password", PASSWORD, "--new-password", "new-pass"])
        .assert()
        .success();

    let pre_v3 = path.with_extension("pre-v3.bak");
    assert!(pre_v3.exists());
    assert_eq!(std::fs::read_to_string(&pre_v3)?, before);

    hermes(path)
        .arg("ls")
        .args(["legacy", "-q", "--password", "new-pass"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);
    hermes(path)
        .arg("ls")
        .args(["legacy", "-q", "--password", PASSWORD])
        .assert()
        .failure();

    Ok(())
}

#[test]
fn passwd_same_password_still_rotates_the_key() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let before = std::fs::read_to_string(path)?;
    let (old_wrapper, old_secret) = vault_header_and_record(&before, "secure");

    hermes(path)
        .arg("passwd")
        .args(["--password", PASSWORD, "--new-password", PASSWORD])
        .assert()
        .success();

    let after = std::fs::read_to_string(path)?;
    let (new_wrapper, new_secret) = vault_header_and_record(&after, "secure");
    assert_ne!(new_wrapper, old_wrapper);
    assert_ne!(new_secret, old_secret);

    let old_key = v3_key(&old_wrapper, PASSWORD);
    assert!(v3_decrypt_record(&new_secret, &old_key, "secure").is_err());

    hermes(path)
        .arg("ls")
        .args(["secure", "-q", "--password", PASSWORD])
        .assert()
        .success();

    Ok(())
}

#[test]
fn encrypt_upgrades_a_plaintext_only_vault() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    import_plaintext(
        path,
        serde_json::json!([
            plaintext_record("plain", CODE, 1),
            plaintext_record("other", "GEZDGNBVGY3TQOJQ", 2)
        ]),
    )?;
    let before = std::fs::read_to_string(path)?;
    let _ = std::fs::remove_file(path.with_extension("bak"));

    hermes(path)
        .arg("encrypt")
        .args(["--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::contains("Encrypted 2 plaintext record(s)."));

    let after = std::fs::read_to_string(path)?;
    assert!(after.starts_with("{\"version\":3"), "{after}");
    assert!(after.contains("\"is_unencrypted\":false"));
    assert!(!after.contains("\"is_unencrypted\":true"));
    assert!(after.contains("\"secret\":\"v3$"));
    assert!(!after.contains(CODE), "plaintext secret must be gone");

    let backup = path.with_extension("bak");
    assert!(backup.exists());
    assert_eq!(std::fs::read_to_string(&backup)?, before);

    hermes(path)
        .arg("ls")
        .args(["plain", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);
    hermes(path)
        .arg("ls")
        .args(["plain", "-q", "--password", "wrong-pass"])
        .assert()
        .failure()
        .code(1);

    let exported = export_json(path)?;
    assert_eq!(exported["version"], 3);
    assert!(
        exported["records"][0]["secret"]
            .as_str()
            .unwrap()
            .starts_with("v3$")
    );
    assert_eq!(exported["records"][0]["is_unencrypted"], false);

    Ok(())
}

#[test]
fn encrypt_upgrades_only_plaintext_records_in_a_mixed_vault()
-> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    import_plaintext(
        path,
        serde_json::json!([plaintext_record("plain", CODE, 1)]),
    )?;
    hermes(path)
        .arg("add")
        .args(["secure", "-c", "GEZDGNBVGY3TQOJQ", "--password", PASSWORD])
        .assert()
        .success();

    let before = std::fs::read_to_string(path)?;
    let (wrapper_before, secure_secret_before) = vault_header_and_record(&before, "secure");
    let (_, plain_secret_before) = vault_header_and_record(&before, "plain");
    assert!(plain_secret_before.starts_with(CODE));
    let _ = std::fs::remove_file(path.with_extension("bak"));

    hermes(path)
        .arg("encrypt")
        .args(["--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::contains("Encrypted 1 plaintext record(s)."));

    let after = std::fs::read_to_string(path)?;
    let (wrapper_after, secure_secret_after) = vault_header_and_record(&after, "secure");
    let (_, plain_secret_after) = vault_header_and_record(&after, "plain");
    assert_eq!(wrapper_after, wrapper_before);
    assert_eq!(secure_secret_after, secure_secret_before);
    assert!(plain_secret_after.starts_with("v3$"));
    assert!(!after.contains("\"is_unencrypted\":true"));

    for alias in ["plain", "secure"] {
        hermes(path)
            .arg("ls")
            .args([alias, "-q", "--password", PASSWORD])
            .assert()
            .success();
    }

    assert_eq!(std::fs::read_to_string(path.with_extension("bak"))?, before);

    Ok(())
}

#[test]
fn encrypt_preserves_plaintext_hotp_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let mut record = plaintext_record("bank", CODE, 1);
    record["type"] = serde_json::json!("hotp");
    record["counter"] = serde_json::json!(5);
    import_plaintext(path, serde_json::json!([record]))?;

    hermes(path)
        .arg("encrypt")
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let content = std::fs::read_to_string(path)?;
    assert!(content.starts_with("{\"version\":4"), "{content}");
    assert!(content.contains("\"type\":\"hotp\""));
    assert!(content.contains("\"counter\":5"));

    let output = hermes(path)
        .arg("hotp")
        .args(["bank", "-f", "json", "--password", PASSWORD])
        .output()?;
    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(result["counter"], 5);
    assert_eq!(result["next_counter"], 6);

    Ok(())
}

#[test]
fn encrypt_is_a_noop_when_everything_is_encrypted() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();
    let before = std::fs::read_to_string(path)?;
    let _ = std::fs::remove_file(path.with_extension("bak"));

    hermes(path)
        .arg("encrypt")
        .args(["--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::contains("No plaintext records to encrypt."));

    assert_eq!(std::fs::read_to_string(path)?, before);
    assert!(!path.with_extension("bak").exists());

    Ok(())
}

#[test]
fn encrypt_rejects_invalid_plaintext_records_atomically() -> Result<(), Box<dyn std::error::Error>>
{
    let cases = [
        (
            plaintext_record("bad", "not-base32!", 2),
            "Invalid Base32 code",
        ),
        (
            {
                let mut record = plaintext_record("bad", CODE, 2);
                record["digits"] = serde_json::json!(9);
                record
            },
            "digits=9",
        ),
    ];

    for (bad_record, expected) in cases {
        let file = NamedTempFile::new()?;
        let path = file.path();
        let good = plaintext_record("good", CODE, 1);
        std::fs::write(
            path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&good)?,
                serde_json::to_string(&bad_record)?
            ),
        )?;
        let before = std::fs::read_to_string(path)?;

        hermes(path)
            .arg("encrypt")
            .args(["--password", PASSWORD])
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains("Invalid plaintext record 'bad'"))
            .stderr(predicate::str::contains(expected));

        assert_eq!(std::fs::read_to_string(path)?, before);
        assert!(!path.with_extension("bak").exists());
    }

    Ok(())
}

#[test]
fn encrypt_rejects_wrong_password_and_missing_codex() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    import_plaintext(
        path,
        serde_json::json!([plaintext_record("plain", CODE, 1)]),
    )?;
    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();
    let before = std::fs::read_to_string(path)?;
    let _ = std::fs::remove_file(path.with_extension("bak"));

    hermes(path)
        .arg("encrypt")
        .args(["--password", "wrong-pass"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password. Nothing was changed.",
        ));
    assert_eq!(std::fs::read_to_string(path)?, before);
    assert!(!path.with_extension("bak").exists());

    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing");
    hermes(&missing)
        .arg("encrypt")
        .args(["--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Codex not found."));
    assert!(!missing.exists());

    Ok(())
}

#[test]
fn encrypt_migrates_v2_and_encrypts_plaintext_atomically() -> Result<(), Box<dyn std::error::Error>>
{
    let file = NamedTempFile::new()?;
    let path = file.path();

    let legacy = v2_record("legacy", &v2_ciphertext(CODE, PASSWORD), 1);
    let plain = plaintext_record("plain", CODE, 2);
    std::fs::write(
        path,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&legacy)?,
            serde_json::to_string(&plain)?
        ),
    )?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("encrypt")
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let after = std::fs::read_to_string(path)?;
    assert!(after.starts_with("{\"version\":3"), "{after}");
    assert!(!after.contains("\"is_unencrypted\":true"));
    assert!(after.contains("\"secret\":\"v3$"));

    let pre_v3 = path.with_extension("pre-v3.bak");
    assert!(pre_v3.exists());
    assert_eq!(std::fs::read_to_string(&pre_v3)?, before);

    for alias in ["legacy", "plain"] {
        hermes(path)
            .arg("ls")
            .args([alias, "-q", "--password", PASSWORD])
            .assert()
            .success();
    }

    Ok(())
}

#[test]
fn encrypt_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    import_plaintext(
        path,
        serde_json::json!([plaintext_record("plain", CODE, 1)]),
    )?;

    let mut command = hermes_process(path);
    command.args(["encrypt", "--password", PASSWORD]);

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    let after = std::fs::read_to_string(path)?;
    assert!(!after.contains("\"is_unencrypted\":true"));
    assert!(after.contains("\"secret\":\"v3$"));

    Ok(())
}
