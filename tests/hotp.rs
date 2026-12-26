mod common;

use common::*;
use predicates::prelude::*;
use std::process::{Command, Stdio};
use tempfile::NamedTempFile;

/// RFC 4226 Appendix D secret ("12345678901234567890") in Base32.
const HOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// RFC 4226 Appendix D codes for counters 0..=9.
const HOTP_CODES: [&str; 10] = [
    "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
    "520489",
];

fn add_hotp(path: &std::path::Path, alias: &str, counter: u64) {
    hermes(path)
        .arg("add")
        .args([
            alias,
            "-c",
            HOTP_SECRET,
            "--hotp",
            "--counter",
            &counter.to_string(),
            "--password",
            PASSWORD,
        ])
        .assert()
        .success();
}

fn stored_counter(path: &std::path::Path) -> u64 {
    let json = export_json(path).unwrap();
    json["records"][0]["counter"].as_u64().unwrap()
}

#[test]
fn hotp_advances_once_per_invocation() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    add_hotp(path, "bank", 0);

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[0]));

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[1]));

    assert_eq!(stored_counter(path), 2);

    Ok(())
}

#[test]
fn hotp_uri_import_starts_at_the_uri_counter() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let uri = format!("otpauth://hotp/Bank:alice?secret={HOTP_SECRET}&counter=3");

    hermes(path)
        .arg("add")
        .args(["-c", &uri, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("hotp")
        .args(["Bank:alice", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[3]));

    assert_eq!(stored_counter(path), 4);

    Ok(())
}

#[test]
fn hotp_requires_the_counter_flag_with_hotp() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["bank", "-c", HOTP_SECRET, "--counter", "1"])
        .assert()
        .failure()
        .code(2);

    Ok(())
}

#[test]
fn hotp_rejects_a_period() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["bank", "-c", HOTP_SECRET, "--hotp", "--period", "30"])
        .assert()
        .failure()
        .code(2);

    Ok(())
}

#[test]
fn hotp_update_resyncs_the_counter() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    add_hotp(path, "bank", 0);

    hermes(path)
        .arg("update")
        .args(["bank", "--counter", "5", "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[5]));

    assert_eq!(stored_counter(path), 6);

    Ok(())
}

#[test]
fn hotp_update_rejects_a_totp_record() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("update")
        .args(["github", "--counter", "1", "--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("TOTP record"));

    Ok(())
}

#[test]
fn hotp_rejects_a_totp_record() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("hotp")
        .args(["github", "--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("TOTP record"));

    Ok(())
}

#[test]
fn hotp_wrong_password_does_not_advance() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    add_hotp(path, "bank", 0);

    hermes(path)
        .arg("hotp")
        .args(["bank", "--password", "wrong-password"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Incorrect password"));

    assert_eq!(stored_counter(path), 0);

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[0]));

    Ok(())
}

#[test]
fn ls_lists_hotp_without_advancing_or_asking_for_a_password()
-> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    add_hotp(path, "bank", 0);

    // No --password: listing HOTP metadata must not prompt or decrypt.
    hermes(path)
        .arg("ls")
        .args(["bank", "-q"])
        .assert()
        .success()
        .stdout(predicate::str::contains("HOTP #0"));

    assert_eq!(stored_counter(path), 0);

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[0]));

    Ok(())
}

#[test]
fn plaintext_hotp_needs_no_password() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let mut record = plaintext_record("bank", HOTP_SECRET, 1);
    record["type"] = serde_json::json!("hotp");
    record["counter"] = serde_json::json!(0);
    import_plaintext(path, serde_json::json!([record]))?;

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q"])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[0]));

    Ok(())
}

#[test]
fn hotp_json_output_reports_the_consumed_counter() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    add_hotp(path, "bank", 4);

    let output = hermes(path)
        .arg("hotp")
        .args(["bank", "-f", "json", "--password", PASSWORD])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(value["alias"], "bank");
    assert_eq!(value["type"], "hotp");
    assert_eq!(value["otp"], HOTP_CODES[4]);
    assert_eq!(value["counter"], 4);
    assert_eq!(value["next_counter"], 5);

    Ok(())
}

#[test]
fn export_import_preserves_hotp_type_and_counter() -> Result<(), Box<dyn std::error::Error>> {
    let source = NamedTempFile::new()?;
    let destination = NamedTempFile::new()?;
    let export_file = NamedTempFile::new()?;

    add_hotp(source.path(), "bank", 2);

    hermes(source.path())
        .arg("export")
        .arg("-o")
        .arg(export_file.path())
        .assert()
        .success();

    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(export_file.path())?)?;
    assert_eq!(json["version"], 4);
    assert_eq!(json["records"][0]["type"], "hotp");
    assert_eq!(json["records"][0]["counter"], 2);

    hermes(destination.path())
        .arg("import")
        .arg(export_file.path())
        .args(["--password", PASSWORD])
        .assert()
        .success();

    hermes(destination.path())
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[2]));

    Ok(())
}

#[test]
fn parallel_hotp_calls_consume_unique_counters() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("codex");

    add_hotp(&path, "bank", 0);

    let bin = env!("CARGO_BIN_EXE_hermes-otp");
    let mut children = Vec::new();

    for _ in 0..4 {
        let child = Command::new(bin)
            .args([
                "--path",
                path.to_str().unwrap(),
                "hotp",
                "bank",
                "-q",
                "--password",
                PASSWORD,
            ])
            .env("HERMES_OTP_TEST_WRITE_DELAY_MS", "50")
            .stdout(Stdio::piped())
            .spawn()?;
        children.push(child);
    }

    let mut codes = Vec::new();
    for child in children {
        let output = child.wait_with_output()?;
        assert!(output.status.success(), "{:?}", output);
        codes.push(String::from_utf8(output.stdout)?.trim().to_string());
    }

    codes.sort();
    codes.dedup();
    assert_eq!(
        codes.len(),
        4,
        "every invocation must consume a fresh counter"
    );
    assert_eq!(stored_counter(&path), 4);

    Ok(())
}

#[test]
fn hotp_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    add_hotp(path, "bank", 0);

    let mut command = hermes_process(path);
    command.args(["hotp", "bank", "-q", "--password", PASSWORD]);

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);
    assert_eq!(stored_counter(path), 1);

    Ok(())
}

#[test]
fn plaintext_hotp_counter_update_needs_no_password() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let mut record = plaintext_record("bank", HOTP_SECRET, 1);
    record["type"] = serde_json::json!("hotp");
    record["counter"] = serde_json::json!(0);
    import_plaintext(path, serde_json::json!([record]))?;

    let missing_password_file = path.with_extension("missing-password");

    hermes(path)
        .env_remove("HERMES_OTP_PASSWORD")
        .arg("update")
        .args(["bank", "--counter", "5"])
        .arg("--password-file")
        .arg(&missing_password_file)
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Record for 'bank' successfully updated.",
        ));

    let content = std::fs::read_to_string(path)?;
    assert!(content.contains("\"is_unencrypted\":true"), "{content}");
    assert!(content.contains("\"counter\":5"), "{content}");

    hermes(path)
        .env_remove("HERMES_OTP_PASSWORD")
        .arg("hotp")
        .args(["bank", "-q"])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[5]));

    Ok(())
}

#[test]
fn plaintext_hotp_update_with_code_still_requires_password()
-> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let mut record = plaintext_record("bank", HOTP_SECRET, 1);
    record["type"] = serde_json::json!("hotp");
    record["counter"] = serde_json::json!(0);
    import_plaintext(path, serde_json::json!([record]))?;

    hermes(path)
        .arg("update")
        .args(["bank", "-c", HOTP_SECRET, "--password", PASSWORD])
        .assert()
        .success();

    let json = export_json(path)?;
    let records = json["records"].as_array().unwrap();
    let record = records.iter().find(|r| r["alias"] == "bank").unwrap();
    assert_eq!(record["is_unencrypted"], false);
    assert!(record["secret"].as_str().unwrap().starts_with("v3$"));

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[0]));

    Ok(())
}

#[test]
fn encrypted_hotp_counter_update_still_verifies_password() -> Result<(), Box<dyn std::error::Error>>
{
    let file = NamedTempFile::new()?;
    let path = file.path();

    add_hotp(path, "bank", 0);
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("update")
        .args(["bank", "--counter", "5", "--password", "wrong-password"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password. Nothing was changed.",
        ));
    assert_eq!(std::fs::read_to_string(path)?, before);

    hermes(path)
        .arg("update")
        .args(["bank", "--counter", "5", "--password", PASSWORD])
        .assert()
        .success();
    assert_eq!(stored_counter(path), 5);

    Ok(())
}

#[test]
fn update_fast_failures_do_not_touch_password_sources() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let missing_password_file = path.with_extension("missing-password");

    // Missing alias fails before resolving the password.
    hermes(path)
        .env_remove("HERMES_OTP_PASSWORD")
        .arg("update")
        .args(["missing", "--counter", "1"])
        .arg("--password-file")
        .arg(&missing_password_file)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("No record for 'missing' found."));

    // TOTP counter update fails before resolving the password.
    import_plaintext(
        path,
        serde_json::json!([plaintext_record("totp", HOTP_SECRET, 1)]),
    )?;
    hermes(path)
        .env_remove("HERMES_OTP_PASSWORD")
        .arg("update")
        .args(["totp", "--counter", "1"])
        .arg("--password-file")
        .arg(&missing_password_file)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Record 'totp' is a TOTP record; only HOTP records have a counter.",
        ));

    // Invalid new secret fails before resolving the password.
    let mut hotp = plaintext_record("bank", HOTP_SECRET, 2);
    hotp["type"] = serde_json::json!("hotp");
    hotp["counter"] = serde_json::json!(0);
    import_plaintext(path, serde_json::json!([hotp]))?;
    hermes(path)
        .env_remove("HERMES_OTP_PASSWORD")
        .arg("update")
        .args(["bank", "-c", "not-base32!", "--counter", "1"])
        .arg("--password-file")
        .arg(&missing_password_file)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Invalid Base32 code"));

    Ok(())
}

#[test]
fn hotp_advances_with_a_routine_backup() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    add_hotp(path, "bank", 0);

    let backup = path.with_extension("bak");
    let _ = std::fs::remove_file(&backup);

    let before = std::fs::read_to_string(path)?;
    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[0]));

    assert!(backup.exists(), "hotp must create a routine backup");
    assert_eq!(std::fs::read_to_string(&backup)?, before);
    assert_eq!(stored_counter(path), 1);

    let after_first = std::fs::read_to_string(path)?;
    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(format!("{}\n", HOTP_CODES[1]));

    assert_eq!(std::fs::read_to_string(&backup)?, after_first);
    assert_eq!(stored_counter(path), 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backup must stay owner-only");
    }

    Ok(())
}

#[test]
fn failed_hotp_leaves_the_routine_backup_untouched() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    add_hotp(path, "bank", 0);

    let backup = path.with_extension("bak");
    let _ = std::fs::remove_file(&backup);

    // A failed attempt with no existing backup must not create one.
    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", "wrong-password"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Incorrect password. Nothing was changed.",
        ));
    assert!(!backup.exists());
    assert_eq!(stored_counter(path), 0);

    // An existing backup must not be overwritten by a failed attempt.
    std::fs::write(&backup, "sentinel backup")?;
    hermes(path)
        .arg("hotp")
        .args(["missing", "-q", "--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("No record for 'missing' found."));
    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", "wrong-password"])
        .assert()
        .failure()
        .code(1);
    assert_eq!(std::fs::read_to_string(&backup)?, "sentinel backup");
    assert_eq!(stored_counter(path), 0);

    Ok(())
}

#[test]
fn hotp_backup_failure_prevents_counter_advance() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    add_hotp(path, "bank", 0);

    let backup = path.with_extension("bak");
    let _ = std::fs::remove_file(&backup);
    std::fs::create_dir(&backup)?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("hotp")
        .args(["bank", "-q", "--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("Could not create backup"));

    assert_eq!(std::fs::read_to_string(path)?, before);
    assert_eq!(stored_counter(path), 0);

    Ok(())
}
