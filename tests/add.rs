mod common;

use assert_cmd::cargo::cargo_bin_cmd;
use common::*;
use predicates::prelude::*;
use tempfile::NamedTempFile;

const OTPAUTH_URI: &str = "otpauth://totp/URI:alice?secret=JBSWY3DPEHPK3PXP&issuer=URI\
&algorithm=SHA256&digits=8&period=60";

fn otpauth_batch_file() -> Result<NamedTempFile, Box<dyn std::error::Error>> {
    let batch = NamedTempFile::new()?;
    std::fs::write(
        batch.path(),
        concat!(
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example\n",
            "otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&issuer=Example\n",
        ),
    )?;
    Ok(batch)
}

#[test]
fn fail_add_missing_args() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("alias is required"));

    Ok(())
}

#[test]
fn add_remove_isolated_flow() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args([ALIAS, "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("remove")
        .args([ALIAS])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "Record for {} removed.",
            ALIAS
        )));

    Ok(())
}

#[test]
fn add_update_remove_isolated_flow() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let alias = "test_update";
    let stdout_removed = format!("Record for {alias} removed.");

    hermes(path)
        .arg("add")
        .args([alias, "-c", CODE, "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("[0-9]{6}")?);

    hermes(path)
        .arg("update")
        .args([alias, "-c", CODE, "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "Record for '{alias}' successfully updated."
        )));

    hermes(path)
        .arg("remove")
        .args([alias])
        .assert()
        .success()
        .stdout(predicate::str::contains(stdout_removed));

    Ok(())
}

#[test]
fn add_rejects_a_different_master_password() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", "pw-github"])
        .assert()
        .success();

    // the vault has one master password; a second one must not be accepted
    hermes(path)
        .arg("add")
        .args(["aws", "-c", CODE, "--password", "pw-aws"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Incorrect password"));

    Ok(())
}

#[test]
fn add_defaults_to_sha1_6_30() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["defaults", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let json = export_json(path)?;
    let record = &json["records"].as_array().unwrap()[0];
    assert_eq!(record["algorithm"], "sha1");
    assert_eq!(record["digits"], 6);
    assert_eq!(record["period"], 30);

    let output = hermes(path)
        .arg("ls")
        .args(["defaults", "--password", PASSWORD, "--format", "json"])
        .output()?;
    let entry: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(entry["otp"].as_str().unwrap().len(), 6);

    Ok(())
}

#[test]
fn add_accepts_custom_otp_parameters() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["custom", "-c", CODE, "--password", PASSWORD])
        .args(["--algorithm", "sha256", "--digits", "8", "--period", "60"])
        .assert()
        .success();

    let json = export_json(path)?;
    let record = &json["records"].as_array().unwrap()[0];
    assert_eq!(record["algorithm"], "sha256");
    assert_eq!(record["digits"], 8);
    assert_eq!(record["period"], 60);

    // the code is generated with the custom parameters immediately
    let output = hermes(path)
        .arg("ls")
        .args(["custom", "--password", PASSWORD, "--format", "json"])
        .output()?;
    let entry: serde_json::Value = serde_json::from_slice(&output.stdout)?;

    assert_eq!(entry["otp"].as_str().unwrap().len(), 8);
    let remaining = entry["remaining_secs"].as_u64().unwrap();
    assert!(
        (1..=60).contains(&remaining),
        "remaining_secs should be within the 60s period, got {remaining}"
    );

    Ok(())
}

#[test]
fn add_rejects_invalid_otp_parameters() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["bad", "-c", CODE, "--digits", "5"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Only 6 to 8 digits"));

    hermes(path)
        .arg("add")
        .args(["bad", "-c", CODE, "--period", "0"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("between 1 and 300 seconds"));

    // --algorithm is a clap value enum, so it is rejected before our code
    hermes(path)
        .arg("add")
        .args(["bad", "-c", CODE, "--algorithm", "md5"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("possible values"));

    Ok(())
}

#[test]
fn add_accepts_otpauth_uri_via_code() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("-c")
        .arg(OTPAUTH_URI)
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let output = hermes(path)
        .arg("ls")
        .args(["URI:alice", "--password", PASSWORD, "--format", "json"])
        .output()?;
    let entry: serde_json::Value = serde_json::from_slice(&output.stdout)?;

    assert_eq!(entry["alias"], "URI:alice");
    assert_eq!(entry["otp"].as_str().unwrap().len(), 8);

    Ok(())
}

#[test]
fn add_rejects_mixing_uri_with_parameters() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("-c")
        .arg(OTPAUTH_URI)
        .args(["--digits", "8"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("cannot combine"));

    hermes(path)
        .arg("add")
        .args(["myalias", "-c", OTPAUTH_URI])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("already contains the alias"));

    Ok(())
}

#[test]
fn add_help_documents_otp_parameters() -> Result<(), Box<dyn std::error::Error>> {
    let output = cargo_bin_cmd!("hermes-otp")
        .arg("add")
        .arg("--help")
        .output()?;
    let help = String::from_utf8_lossy(&output.stdout);

    assert!(help.contains("--algorithm"), "{help}");
    assert!(help.contains("--digits"), "{help}");
    assert!(help.contains("--period"), "{help}");
    assert!(help.contains("[default: sha1]"), "{help}");
    assert!(
        help.contains("[possible values: sha1, sha256, sha512]"),
        "{help}"
    );
    assert!(!help.contains("--unencrypt"), "{help}");

    Ok(())
}

#[test]
fn add_and_update_reject_the_removed_unencrypt_flag() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;

    hermes(file.path())
        .args(["add", "x", "-c", CODE, "-u"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("unexpected argument"));

    hermes(file.path())
        .args(["update", "x", "-c", CODE, "-u"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("unexpected argument"));

    Ok(())
}

#[test]
fn add_writes_a_vault_header_and_v3_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["aws", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let content = std::fs::read_to_string(path)?;
    let header: serde_json::Value = serde_json::from_str(content.lines().next().unwrap())?;
    assert_eq!(header["version"], 3);
    assert!(header["vault"].as_str().unwrap().starts_with("v3w$"));

    // one key wraps the vault; every record uses its fast cipher
    assert_eq!(content.matches("v3w$").count(), 1);
    for line in content.lines().skip(1) {
        let record: serde_json::Value = serde_json::from_str(line)?;
        assert!(record["secret"].as_str().unwrap().starts_with("v3$"));
    }

    Ok(())
}

#[test]
fn plaintext_records_live_alongside_a_vault() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // legacy plaintext records still need no master password
    import_plaintext(
        path,
        serde_json::json!([plaintext_record("plain", CODE, 1)]),
    )?;

    hermes(path)
        .arg("ls")
        .args(["plain", "-q"])
        .assert()
        .success();

    hermes(path)
        .arg("ls")
        .args(["secure", "-q", "--password", PASSWORD])
        .assert()
        .success();

    Ok(())
}

#[test]
fn add_imports_an_encrypted_batch() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let batch = otpauth_batch_file()?;

    hermes(path)
        .arg("add")
        .arg("--import")
        .arg(batch.path())
        .args(["--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::contains("Successfully imported 2 records."));

    for alias in ["Example:alice", "Example:bob"] {
        hermes(path)
            .arg("ls")
            .args([alias, "-q", "--password", PASSWORD])
            .assert()
            .success()
            .stdout(predicate::str::is_match("^[0-9]{6}")?);
    }

    let content = std::fs::read_to_string(path)?;
    assert!(content.starts_with("{\"version\":3"));
    assert!(content.contains("\"v3$"));

    Ok(())
}

#[test]
fn add_otpauth_rejects_an_invalid_secret() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("--otpauth")
        .arg("otpauth://totp/App:user?secret=not-base32!")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Invalid Base32 code"));

    assert!(std::fs::read_to_string(path)?.is_empty());

    Ok(())
}

#[test]
fn add_import_rejects_an_invalid_batch_secret() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let batch = NamedTempFile::new()?;

    std::fs::write(
        batch.path(),
        "otpauth://totp/Service:good?secret=JBSWY3DPEHPK3PXP\n\
         otpauth://totp/Service:bad?secret=not-base32!\n",
    )?;
    let before = std::fs::read(path)?;

    hermes(path)
        .arg("add")
        .arg("--import")
        .arg(batch.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Invalid Base32 code"));

    assert_eq!(std::fs::read(path)?, before);

    Ok(())
}

#[test]
fn add_otpauth_normalizes_a_lowercase_secret() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .arg("--otpauth")
        .arg("otpauth://totp/App:user?secret=jbswy3dpehpk3pxp")
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let content = std::fs::read_to_string(path)?;
    assert!(content.starts_with("{\"version\":3"), "{content}");
    assert!(content.contains("\"v3$"), "{content}");

    hermes(path)
        .arg("ls")
        .args(["App:user", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn add_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let mut command = hermes_process(path);
    command.args(["add", "closed-pipe", "-c", CODE, "--password", PASSWORD]);

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    hermes(path)
        .arg("ls")
        .args(["closed-pipe", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn batch_add_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let batch = NamedTempFile::new()?;
    std::fs::write(
        batch.path(),
        format!("otpauth://totp/Closed:batch?secret={CODE}\n"),
    )?;

    let mut command = hermes_process(path);
    command
        .arg("add")
        .arg("--import")
        .arg(batch.path())
        .args(["--password", PASSWORD]);

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    hermes(path)
        .arg("ls")
        .args(["Closed:batch", "-q", "--password", PASSWORD])
        .assert()
        .success();

    Ok(())
}

#[test]
fn add_import_rejects_duplicate_aliases_in_batch() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let batch = NamedTempFile::new()?;

    std::fs::write(
        batch.path(),
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example\n\
         otpauth://totp/Example:bob?secret=GEZDGNBVGY3TQOJQ&issuer=Example\n\
         otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example\n",
    )?;
    let before = std::fs::read(path)?;

    hermes(path)
        .arg("add")
        .arg("--import")
        .arg(batch.path())
        .args(["--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Duplicate aliases in batch file: Example:alice. Aborting batch.",
        ));

    assert_eq!(std::fs::read(path)?, before);

    Ok(())
}

#[test]
fn add_import_rejects_batch_aliases_that_normalize_to_same_name()
-> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();
    let batch = NamedTempFile::new()?;

    std::fs::write(
        batch.path(),
        "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP\n\
         otpauth://totp/Example%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=Example\n",
    )?;

    hermes(path)
        .arg("add")
        .arg("--import")
        .arg(batch.path())
        .args(["--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Duplicate aliases in batch file: Example:alice. Aborting batch.",
        ));

    assert!(std::fs::read(path)?.is_empty());

    Ok(())
}
