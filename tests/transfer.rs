mod common;

use common::*;
use predicates::prelude::*;
use tempfile::NamedTempFile;

#[test]
fn export_creates_valid_json() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let export_file = NamedTempFile::new()?;
    let export_path = export_file.path().to_path_buf();

    hermes(codex.path())
        .arg("add")
        .args(["alpha", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(codex.path())
        .arg("add")
        .args(["beta", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(codex.path())
        .arg("export")
        .arg("-o")
        .arg(&export_path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Exported 2 records"));

    let content = std::fs::read_to_string(&export_path)?;
    let json: serde_json::Value = serde_json::from_str(&content)?;

    // a vault is exported as an envelope carrying the wrapped key
    assert_eq!(json["version"], 3);
    assert!(json["vault"].as_str().unwrap().starts_with("v3w$"));
    assert_eq!(json["records"].as_array().unwrap().len(), 2);

    Ok(())
}

#[test]
fn import_from_json_file() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let json_file = NamedTempFile::new()?;

    let records = serde_json::json!([
        {
            "alias": "imported_one",
            "secret": CODE,
            "is_unencrypted": true,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 1000000
        },
        {
            "alias": "imported_two",
            "secret": CODE,
            "is_unencrypted": true,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 1000001
        }
    ]);
    std::fs::write(json_file.path(), serde_json::to_string_pretty(&records)?)?;

    hermes(codex.path())
        .arg("import")
        .arg(json_file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("2 records"));

    hermes(codex.path())
        .arg("ls")
        .arg("imported_one")
        .arg("-q")
        .assert()
        .success();

    hermes(codex.path())
        .arg("ls")
        .arg("imported_two")
        .arg("-q")
        .assert()
        .success();

    Ok(())
}

#[test]
fn import_rejects_duplicate_alias() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let json_file = NamedTempFile::new()?;

    hermes(codex.path())
        .arg("add")
        .args(["existing", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let records = serde_json::json!([{
        "alias": "existing",
        "secret": CODE,
        "is_unencrypted": true,
        "algorithm": "sha1",
        "digits": 6,
        "period": 30,
        "created_at": 1000000
    }]);
    std::fs::write(json_file.path(), serde_json::to_string_pretty(&records)?)?;

    hermes(codex.path())
        .arg("import")
        .arg(json_file.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));

    Ok(())
}

#[test]
fn import_rejects_duplicate_aliases_in_file() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let json_file = NamedTempFile::new()?;

    let records = serde_json::json!([
        {
            "alias": "dup",
            "secret": CODE,
            "is_unencrypted": true,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 1000000
        },
        {
            "alias": "other",
            "secret": CODE,
            "is_unencrypted": true,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 1000001
        },
        {
            "alias": "dup",
            "secret": CODE,
            "is_unencrypted": true,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 1000002
        }
    ]);
    std::fs::write(json_file.path(), serde_json::to_string_pretty(&records)?)?;

    hermes(codex.path())
        .arg("import")
        .arg(json_file.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Duplicate aliases in import file: dup",
        ));

    assert!(std::fs::read_to_string(codex.path())?.is_empty());

    Ok(())
}

#[test]
fn import_rejects_invalid_json() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let json_file = NamedTempFile::new()?;

    std::fs::write(json_file.path(), "not valid json {{{")?;

    hermes(codex.path())
        .arg("import")
        .arg(json_file.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("Invalid JSON"));

    Ok(())
}

#[test]
fn import_honors_sha256_8_digits_60s() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("--otpauth")
        .arg(
            "otpauth://totp/Enterprise:alice?secret=JBSWY3DPEHPK3PXP&issuer=Enterprise\
             &algorithm=SHA256&digits=8&period=60",
        )
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let output = hermes(path)
        .arg("ls")
        .args([
            "Enterprise:alice",
            "--password",
            PASSWORD,
            "--format",
            "json",
        ])
        .output()?;

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;

    assert!(json.is_object(), "single alias must be a JSON object");
    assert_eq!(json["alias"], "Enterprise:alice");

    // digits=8 must be honored, not hardcoded to 6
    let otp = json["otp"].as_str().expect("otp is a string");
    assert_eq!(otp.len(), 8, "expected an 8 digit code, got {otp}");

    // period=60 must be honored, not hardcoded to 30
    let remaining = json["remaining_secs"].as_u64().expect("remaining_secs");
    assert!(
        (1..=60).contains(&remaining),
        "remaining_secs should be within the 60s period, got {remaining}"
    );

    Ok(())
}

#[test]
fn add_otpauth_rejects_invalid_digits() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("--otpauth")
        .arg("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&digits=9")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Unsupported OTP parameter"))
        .stderr(predicate::str::contains("digits=9"))
        .stderr(predicate::str::contains("Only 6 to 8 digits"));

    Ok(())
}

#[test]
fn add_otpauth_rejects_invalid_period() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("--otpauth")
        .arg("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&period=0")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("period=0"))
        .stderr(predicate::str::contains("between 1 and 300 seconds"));

    Ok(())
}

#[test]
fn add_otpauth_rejects_invalid_algorithm() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("--otpauth")
        .arg("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&algorithm=md5")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("algorithm=md5"))
        .stderr(predicate::str::contains(
            "Only sha1, sha256 and sha512 are supported",
        ));

    Ok(())
}

#[test]
fn export_import_v3_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let source = NamedTempFile::new()?;
    let destination = NamedTempFile::new()?;
    let export_file = NamedTempFile::new()?;

    hermes(source.path())
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(source.path())
        .arg("export")
        .arg("-o")
        .arg(export_file.path())
        .assert()
        .success();

    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(export_file.path())?)?;
    assert_eq!(json["version"], 3);
    assert!(json["vault"].as_str().unwrap().starts_with("v3w$"));

    hermes(destination.path())
        .arg("import")
        .arg(export_file.path())
        .args(["--password", PASSWORD])
        .assert()
        .success();

    hermes(destination.path())
        .arg("ls")
        .args(["secure", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    // the record was re-encrypted under the destination vault key
    let source_secret = std::fs::read_to_string(source.path())?
        .lines()
        .nth(1)
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .and_then(|record| record["secret"].as_str().map(str::to_string))
        .unwrap();
    let destination_secret = std::fs::read_to_string(destination.path())?
        .lines()
        .nth(1)
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .and_then(|record| record["secret"].as_str().map(str::to_string))
        .unwrap();
    assert_ne!(source_secret, destination_secret);

    Ok(())
}

#[test]
fn import_rejects_wrong_master_password() -> Result<(), Box<dyn std::error::Error>> {
    let source = NamedTempFile::new()?;
    let destination = NamedTempFile::new()?;
    let export_file = NamedTempFile::new()?;

    hermes(source.path())
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(source.path())
        .arg("export")
        .arg("-o")
        .arg(export_file.path())
        .assert()
        .success();

    hermes(destination.path())
        .arg("import")
        .arg(export_file.path())
        .args(["--password", "wrong-password"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password for the imported vault.",
        ));

    Ok(())
}

#[test]
fn export_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let export_file = NamedTempFile::new()?;

    hermes(codex.path())
        .arg("add")
        .args(["closed-export", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let mut command = hermes_process(codex.path());
    command.arg("export").arg("-o").arg(export_file.path());

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(export_file.path())?)?;
    assert_eq!(json["records"][0]["alias"], "closed-export");

    Ok(())
}

#[test]
fn import_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let json_file = NamedTempFile::new()?;

    let records = serde_json::json!([{
        "alias": "closed-import",
        "secret": CODE,
        "is_unencrypted": true,
        "algorithm": "sha1",
        "digits": 6,
        "period": 30,
        "created_at": 1000000
    }]);
    std::fs::write(json_file.path(), serde_json::to_string_pretty(&records)?)?;

    let mut command = hermes_process(codex.path());
    command.arg("import").arg(json_file.path());

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    hermes(codex.path())
        .arg("ls")
        .args(["closed-import", "-q"])
        .assert()
        .success();

    Ok(())
}

#[test]
fn import_rejects_foreign_ciphertext_in_array() -> Result<(), Box<dyn std::error::Error>> {
    let source = NamedTempFile::new()?;
    let destination = NamedTempFile::new()?;
    let export_file = NamedTempFile::new()?;
    let array_file = NamedTempFile::new()?;

    hermes(source.path())
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(source.path())
        .arg("export")
        .arg("-o")
        .arg(export_file.path())
        .assert()
        .success();

    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(export_file.path())?)?;
    let records = envelope["records"].clone();
    std::fs::write(array_file.path(), serde_json::to_string_pretty(&records)?)?;

    hermes(destination.path())
        .arg("import")
        .arg(array_file.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Encrypted records cannot be imported from a JSON array: secure. \
             Export the source vault as a vault envelope instead.",
        ));

    assert!(std::fs::read_to_string(destination.path())?.is_empty());

    Ok(())
}

#[test]
fn import_rejects_mixed_encrypted_array_atomically() -> Result<(), Box<dyn std::error::Error>> {
    let source = NamedTempFile::new()?;
    let destination = NamedTempFile::new()?;
    let export_file = NamedTempFile::new()?;
    let array_file = NamedTempFile::new()?;

    hermes(source.path())
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(source.path())
        .arg("export")
        .arg("-o")
        .arg(export_file.path())
        .assert()
        .success();

    hermes(destination.path())
        .arg("add")
        .args(["existing", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let before = std::fs::read(destination.path())?;

    let envelope: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(export_file.path())?)?;
    let records = serde_json::json!([plaintext_record("plain", CODE, 1), envelope["records"][0],]);
    std::fs::write(array_file.path(), serde_json::to_string_pretty(&records)?)?;

    hermes(destination.path())
        .arg("import")
        .arg(array_file.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Encrypted records cannot be imported from a JSON array: secure",
        ));

    assert_eq!(std::fs::read(destination.path())?, before);

    Ok(())
}

#[test]
fn import_rejects_legacy_and_disguised_ciphertext_in_array()
-> Result<(), Box<dyn std::error::Error>> {
    let destination = NamedTempFile::new()?;
    let array_file = NamedTempFile::new()?;

    let records = serde_json::json!([
        {
            "alias": "legacy",
            "secret": "3q2+7w==",
            "is_unencrypted": false,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 1
        },
        {
            "alias": "v2",
            "secret": "v2$abc",
            "is_unencrypted": false,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 2
        },
        {
            "alias": "disguised",
            "secret": "v3$abc",
            "is_unencrypted": true,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 3
        },
        plaintext_record("plain", CODE, 4),
    ]);
    std::fs::write(array_file.path(), serde_json::to_string_pretty(&records)?)?;

    hermes(destination.path())
        .arg("import")
        .arg(array_file.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Encrypted records cannot be imported from a JSON array: \
             legacy, v2, disguised.",
        ));

    assert!(std::fs::read_to_string(destination.path())?.is_empty());

    Ok(())
}

fn file_with(contents: &str) -> Result<NamedTempFile, Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    std::fs::write(file.path(), contents)?;
    Ok(file)
}

fn exported_envelope(
    alias: &str,
    password: &str,
) -> Result<NamedTempFile, Box<dyn std::error::Error>> {
    let source = NamedTempFile::new()?;
    let export = NamedTempFile::new()?;

    hermes(source.path())
        .arg("add")
        .args([alias, "-c", CODE, "--password", password])
        .assert()
        .success();
    hermes(source.path())
        .arg("export")
        .arg("-o")
        .arg(export.path())
        .assert()
        .success();

    Ok(export)
}

#[test]
fn import_accepts_a_different_destination_password() -> Result<(), Box<dyn std::error::Error>> {
    let envelope = exported_envelope("from-source", "old-pass")?;
    let destination = NamedTempFile::new()?;

    hermes(destination.path())
        .arg("add")
        .args(["existing", "-c", CODE, "--password", "new-pass"])
        .assert()
        .success();

    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .args([
            "--password",
            "old-pass",
            "--destination-password",
            "new-pass",
        ])
        .assert()
        .success();

    for alias in ["existing", "from-source"] {
        hermes(destination.path())
            .arg("ls")
            .args([alias, "-q", "--password", "new-pass"])
            .assert()
            .success()
            .stdout(predicate::str::is_match("^[0-9]{6}")?);
    }

    hermes(destination.path())
        .arg("ls")
        .args(["from-source", "-q", "--password", "old-pass"])
        .assert()
        .failure()
        .code(1);

    Ok(())
}

#[test]
fn import_creates_a_new_vault_with_the_destination_password()
-> Result<(), Box<dyn std::error::Error>> {
    let envelope = exported_envelope("restored", "old-pass")?;
    let destination = NamedTempFile::new()?;

    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .args([
            "--password",
            "old-pass",
            "--destination-password",
            "new-pass",
        ])
        .assert()
        .success();

    hermes(destination.path())
        .arg("ls")
        .args(["restored", "-q", "--password", "new-pass"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    hermes(destination.path())
        .arg("ls")
        .args(["restored", "-q", "--password", "old-pass"])
        .assert()
        .failure()
        .code(1);

    Ok(())
}

#[test]
fn import_reads_distinct_passwords_from_files_and_stdin() -> Result<(), Box<dyn std::error::Error>>
{
    let envelope = exported_envelope("restored", "old-pass")?;
    let old_file = file_with("old-pass\n")?;
    let new_file = file_with("new-pass\n")?;

    let destination_files = NamedTempFile::new()?;
    hermes(destination_files.path())
        .arg("import")
        .arg(envelope.path())
        .arg("--password-file")
        .arg(old_file.path())
        .arg("--destination-password-file")
        .arg(new_file.path())
        .assert()
        .success();

    let destination_source_stdin = NamedTempFile::new()?;
    hermes(destination_source_stdin.path())
        .arg("import")
        .arg(envelope.path())
        .arg("--password-stdin")
        .arg("--destination-password-file")
        .arg(new_file.path())
        .write_stdin("old-pass\n")
        .assert()
        .success();

    let destination_dest_stdin = NamedTempFile::new()?;
    hermes(destination_dest_stdin.path())
        .arg("import")
        .arg(envelope.path())
        .arg("--password-file")
        .arg(old_file.path())
        .arg("--destination-password-stdin")
        .write_stdin("new-pass\n")
        .assert()
        .success();

    for destination in [
        &destination_files,
        &destination_source_stdin,
        &destination_dest_stdin,
    ] {
        hermes(destination.path())
            .arg("ls")
            .args(["restored", "-q", "--password", "new-pass"])
            .assert()
            .success();
    }

    Ok(())
}

#[test]
fn import_reuses_the_source_password_when_destination_is_omitted()
-> Result<(), Box<dyn std::error::Error>> {
    let envelope = exported_envelope("from-source", PASSWORD)?;
    let destination = NamedTempFile::new()?;

    hermes(destination.path())
        .arg("add")
        .args(["existing", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .args(["--password", PASSWORD])
        .assert()
        .success();

    for alias in ["existing", "from-source"] {
        hermes(destination.path())
            .arg("ls")
            .args([alias, "-q", "--password", PASSWORD])
            .assert()
            .success();
    }

    Ok(())
}

#[test]
fn import_destination_password_failures_leave_vault_unchanged()
-> Result<(), Box<dyn std::error::Error>> {
    let envelope = exported_envelope("restored", "old-pass")?;
    let destination = NamedTempFile::new()?;

    hermes(destination.path())
        .arg("add")
        .args(["existing", "-c", CODE, "--password", "new-pass"])
        .assert()
        .success();
    let before = std::fs::read(destination.path())?;
    let _ = std::fs::remove_file(destination.path().with_extension("bak"));

    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .args([
            "--password",
            "old-pass",
            "--destination-password",
            "wrong-destination",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password for the destination vault. Nothing was changed.",
        ));
    assert_eq!(std::fs::read(destination.path())?, before);
    assert!(!destination.path().with_extension("bak").exists());

    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .args([
            "--password",
            "wrong-source",
            "--destination-password",
            "new-pass",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password for the imported vault.",
        ));
    assert_eq!(std::fs::read(destination.path())?, before);
    assert!(!destination.path().with_extension("bak").exists());

    // Fallback destination password is the source password, so a mismatched
    // destination still reports a destination-specific error.
    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .args(["--password", "old-pass"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password for the destination vault. Nothing was changed.",
        ));
    assert_eq!(std::fs::read(destination.path())?, before);

    // A corrupt source ciphertext fails before touching the destination.
    let content = std::fs::read_to_string(envelope.path())?;
    let mut json: serde_json::Value = serde_json::from_str(&content)?;
    let secret = json["records"][0]["secret"].as_str().unwrap().to_string();
    let mut tampered = secret;
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    json["records"][0]["secret"] = serde_json::Value::String(tampered);
    std::fs::write(envelope.path(), serde_json::to_string_pretty(&json)?)?;

    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .args([
            "--password",
            "old-pass",
            "--destination-password",
            "new-pass",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Could not decrypt imported record 'restored'.",
        ));
    assert_eq!(std::fs::read(destination.path())?, before);
    assert!(!destination.path().with_extension("bak").exists());

    Ok(())
}

#[test]
fn import_destination_password_flags_conflict() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let password_file = file_with("pass\n")?;

    for args in [
        vec![
            "--destination-password".to_string(),
            "one".to_string(),
            "--destination-password-file".to_string(),
            password_file.path().display().to_string(),
        ],
        vec![
            "--destination-password".to_string(),
            "one".to_string(),
            "--destination-password-stdin".to_string(),
        ],
        vec![
            "--destination-password-file".to_string(),
            password_file.path().display().to_string(),
            "--destination-password-stdin".to_string(),
        ],
        vec![
            "--password-stdin".to_string(),
            "--destination-password-stdin".to_string(),
        ],
    ] {
        let mut command = hermes(codex.path());
        command.args(["import", "backup.json"]);
        command.args(args);
        command.assert().failure().code(2);
    }

    Ok(())
}

#[test]
fn import_rejects_invalid_record_parameters() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (
            serde_json::json!([{
                "alias": "bad",
                "secret": CODE,
                "is_unencrypted": true,
                "algorithm": "sha1",
                "digits": 9,
                "period": 30,
                "created_at": 1
            }]),
            "digits=9",
        ),
        (
            serde_json::json!([{
                "alias": "bad",
                "secret": CODE,
                "is_unencrypted": true,
                "algorithm": "sha1",
                "digits": 6,
                "period": 0,
                "created_at": 1
            }]),
            "period=0",
        ),
        (
            serde_json::json!([{
                "alias": "bad",
                "secret": CODE,
                "is_unencrypted": true,
                "algorithm": "md5",
                "digits": 6,
                "period": 30,
                "created_at": 1
            }]),
            "algorithm=md5",
        ),
        (
            serde_json::json!([{
                "alias": "bad",
                "secret": "not-base32!",
                "is_unencrypted": true,
                "algorithm": "sha1",
                "digits": 6,
                "period": 30,
                "created_at": 1
            }]),
            "Invalid Base32 code",
        ),
        (
            serde_json::json!([{
                "alias": "bad",
                "secret": CODE,
                "is_unencrypted": true,
                "algorithm": "sha1",
                "digits": 6,
                "period": 30,
                "type": "hotp",
                "counter": 1,
                "created_at": 1
            }, {
                "alias": "bad2",
                "secret": CODE,
                "is_unencrypted": true,
                "algorithm": "sha1",
                "digits": 9,
                "period": 30,
                "type": "hotp",
                "counter": 1,
                "created_at": 2
            }]),
            "digits=9",
        ),
    ];

    for (records, expected) in cases {
        let destination = NamedTempFile::new()?;
        let input_file = NamedTempFile::new()?;
        std::fs::write(input_file.path(), serde_json::to_string_pretty(&records)?)?;

        hermes(destination.path())
            .arg("import")
            .arg(input_file.path())
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains("Invalid imported record 'bad"))
            .stderr(predicate::str::contains(expected));

        assert!(
            std::fs::read_to_string(destination.path())?.is_empty(),
            "invalid import must not write records"
        );
        assert!(!destination.path().with_extension("bak").exists());
    }

    Ok(())
}

#[test]
fn import_normalizes_plaintext_secrets_and_algorithm_case() -> Result<(), Box<dyn std::error::Error>>
{
    let destination = NamedTempFile::new()?;
    let input_file = NamedTempFile::new()?;
    let records = serde_json::json!([{
        "alias": "normalized",
        "secret": "jbswy3dp=",
        "is_unencrypted": true,
        "algorithm": "SHA256",
        "digits": 6,
        "period": 30,
        "created_at": 1
    }]);
    std::fs::write(input_file.path(), serde_json::to_string_pretty(&records)?)?;

    hermes(destination.path())
        .arg("import")
        .arg(input_file.path())
        .assert()
        .success();

    let exported = export_json(destination.path())?;
    assert_eq!(exported[0]["secret"], "JBSWY3DP");
    assert_eq!(exported[0]["algorithm"], "sha256");
    assert_eq!(exported[0]["is_unencrypted"], true);

    hermes(destination.path())
        .arg("ls")
        .args(["normalized", "-q"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn import_validates_envelope_metadata_before_prompting() -> Result<(), Box<dyn std::error::Error>> {
    let envelope = exported_envelope("from-source", "source-pass")?;
    let content = std::fs::read_to_string(envelope.path())?;
    let mut json: serde_json::Value = serde_json::from_str(&content)?;
    json["records"][0]["algorithm"] = serde_json::Value::String("md5".to_string());
    std::fs::write(envelope.path(), serde_json::to_string_pretty(&json)?)?;

    let destination = NamedTempFile::new()?;
    hermes(destination.path())
        .arg("import")
        .arg(envelope.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Invalid imported record 'from-source'",
        ))
        .stderr(predicate::str::contains("algorithm=md5"));

    assert!(std::fs::read_to_string(destination.path())?.is_empty());
    Ok(())
}

fn v3_envelope_with_invalid_plaintext() -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use chacha20poly1305::{
        KeyInit, XChaCha20Poly1305, XNonce,
        aead::{Aead, Payload},
    };

    let password = "source-pass";
    let vault_key = [7u8; 32];

    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt)?;
    let mut wrap_nonce = [0u8; 24];
    getrandom::fill(&mut wrap_nonce)?;
    let params = Params::new(19_456, 2, 1, Some(32))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = [0u8; 32];
    argon2.hash_password_into(password.as_bytes(), &salt, &mut kek)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&kek)?;
    let wrapped = cipher.encrypt(
        &XNonce::from(wrap_nonce),
        Payload {
            msg: &vault_key,
            aad: b"hermes-otp:v3:vault-key",
        },
    )?;
    let wrapper = format!(
        "v3w${}${}${}",
        STANDARD.encode(salt),
        STANDARD.encode(wrap_nonce),
        STANDARD.encode(wrapped)
    );

    let mut record_nonce = [0u8; 24];
    getrandom::fill(&mut record_nonce)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&vault_key)?;
    let ciphertext = cipher.encrypt(
        &XNonce::from(record_nonce),
        Payload {
            msg: b"not-base32!",
            aad: b"bad",
        },
    )?;
    let secret = format!(
        "v3${}${}",
        STANDARD.encode(record_nonce),
        STANDARD.encode(ciphertext)
    );

    Ok(serde_json::json!({
        "version": 3,
        "vault": wrapper,
        "records": [{
            "alias": "bad",
            "secret": secret,
            "is_unencrypted": false,
            "algorithm": "sha1",
            "digits": 6,
            "period": 30,
            "created_at": 1
        }]
    }))
}

#[test]
fn import_rejects_invalid_decrypted_envelope_secret() -> Result<(), Box<dyn std::error::Error>> {
    let envelope = v3_envelope_with_invalid_plaintext()?;
    let input_file = NamedTempFile::new()?;
    std::fs::write(input_file.path(), serde_json::to_string_pretty(&envelope)?)?;
    let destination = NamedTempFile::new()?;

    hermes(destination.path())
        .arg("import")
        .arg(input_file.path())
        .args([
            "--password",
            "source-pass",
            "--destination-password",
            "destination-pass",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Invalid imported record 'bad': Invalid Base32 code",
        ));

    assert!(std::fs::read_to_string(destination.path())?.is_empty());
    Ok(())
}
