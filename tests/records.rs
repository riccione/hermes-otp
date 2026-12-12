mod common;

use common::*;
use predicates::prelude::*;
use tempfile::NamedTempFile;

#[test]
fn rename_alias_isolated_flow() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    // add two initial records
    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["google", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // rename: github -> gh
    hermes(path)
        .arg("rename")
        .args(["github", "gh", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::contains("Successfully renamed"));

    // verify: new alias exists, old alias is gone
    hermes(path)
        .arg("ls")
        .args(["gh"])
        .args(["--password", PASSWORD])
        .arg("-q")
        .assert()
        .success()
        .stdout(predicate::str::is_match(r"^\d{6}")?);

    hermes(path)
        .arg("ls")
        .args(["github"])
        .args(["--password", PASSWORD])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No records found matching 'github'",
        ));

    // collision Check: try to rename 'gh' to 'google' (exists)
    hermes(path)
        .arg("rename")
        .args(["gh", "google", "--password", PASSWORD])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));

    Ok(())
}

#[test]
fn update_wrong_password_leaves_record_intact() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // updating with a wrong password must not replace the secret
    hermes(path)
        .arg("update")
        .args(["github", "-c", CODE, "--password", "wrong-password"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Incorrect password"))
        .stderr(predicate::str::contains("Nothing was changed"));

    // the original password still works
    hermes(path)
        .arg("ls")
        .args(["github", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn update_encrypts_plaintext_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    import_plaintext(
        path,
        serde_json::json!([plaintext_record("plain", CODE, 1)]),
    )?;

    // a plaintext record still verifies the vault password before upgrading
    hermes(path)
        .arg("update")
        .args(["plain", "-c", CODE, "--password", "wrong-password"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Incorrect password"));

    // the failed update leaves the record untouched
    let content = std::fs::read_to_string(path)?;
    assert!(content.contains("\"is_unencrypted\":true"), "{content}");

    // the right password upgrades it to ciphertext
    hermes(path)
        .arg("update")
        .args(["plain", "-c", "GEZDGNBVGY3TQOJQ", "--password", PASSWORD])
        .assert()
        .success();

    let json = export_json(path)?;
    let records = json["records"].as_array().unwrap();
    let record = records.iter().find(|r| r["alias"] == "plain").unwrap();
    assert_eq!(record["is_unencrypted"], false);
    assert!(
        record["secret"].as_str().unwrap().starts_with("v3$"),
        "{record}"
    );

    Ok(())
}

#[test]
fn update_reencrypts_with_same_password() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("update")
        .args(["github", "-c", "GEZDGNBVGY3TQOJQ", "--password", PASSWORD])
        .assert()
        .success();

    // the replacement is encrypted with the same password
    hermes(path)
        .arg("ls")
        .args(["github", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn update_leaves_other_records_untouched() -> Result<(), Box<dyn std::error::Error>> {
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

    let before = std::fs::read_to_string(path)?;
    let aws_line = before
        .lines()
        .find(|line| line.contains("\"aws\""))
        .unwrap();

    hermes(path)
        .arg("update")
        .args(["github", "-c", "GEZDGNBVGY3TQOJQ", "--password", PASSWORD])
        .assert()
        .success();

    // the untouched record keeps its ciphertext and still opens
    let after = std::fs::read_to_string(path)?;
    assert!(after.contains(aws_line), "aws record must be untouched");

    hermes(path)
        .arg("ls")
        .args(["aws", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn update_preserves_otp_parameters() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["keep", "-c", CODE, "--password", PASSWORD])
        .args(["--algorithm", "sha512", "--digits", "7", "--period", "45"])
        .assert()
        .success();

    hermes(path)
        .arg("update")
        .args(["keep", "-c", "GEZDGNBVGY3TQOJQ", "--password", PASSWORD])
        .assert()
        .success();

    let json = export_json(path)?;
    let record = &json["records"].as_array().unwrap()[0];
    assert_eq!(record["algorithm"], "sha512");
    assert_eq!(record["digits"], 7);
    assert_eq!(record["period"], 45);

    Ok(())
}

#[test]
fn update_rejects_legacy_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let record = legacy_record("legacy", 1);
    std::fs::write(path, format!("{}\n", serde_json::to_string(&record)?))?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("update")
        .args(["legacy", "-c", CODE, "--password", PASSWORD])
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
fn remove_keeps_the_vault_header() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["keep", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["drop", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path).arg("remove").arg("drop").assert().success();

    let content = std::fs::read_to_string(path)?;
    let header: serde_json::Value = serde_json::from_str(content.lines().next().unwrap())?;
    assert_eq!(header["version"], 3);
    assert!(!content.contains("\"drop\""));

    // the vault key survives, so a new record still needs the password
    hermes(path)
        .arg("add")
        .args(["new", "-c", CODE, "--password", "wrong"])
        .assert()
        .failure();

    hermes(path)
        .arg("add")
        .args(["new", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    Ok(())
}

#[test]
fn rename_rejects_a_wrong_password() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["git", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("rename")
        .args(["git", "gh", "--password", "wrong"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Incorrect password"));

    hermes(path)
        .arg("rename")
        .args(["git", "gh", "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("ls")
        .args(["gh", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn mutating_command_refuses_to_rewrite_a_malformed_codex() -> Result<(), Box<dyn std::error::Error>>
{
    let file = codex_with_bad_line("not json")?;
    let path = file.path();
    let before = std::fs::read(path)?;
    let backup = path.with_extension("bak");
    assert!(!backup.exists());

    hermes(path)
        .arg("remove")
        .arg("seed")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Invalid codex record"));

    assert_eq!(
        std::fs::read(path)?,
        before,
        "a failed read must not truncate the codex"
    );
    assert!(
        !backup.exists(),
        "no backup should be taken before the read succeeds"
    );

    Ok(())
}

#[test]
fn remove_missing_alias_keeps_the_backup() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["one", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["two", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let backup = path.with_extension("bak");
    assert!(backup.exists(), "the second add should create codex.bak");

    let codex_before = std::fs::read(path)?;
    let backup_before = std::fs::read(&backup)?;

    hermes(path)
        .arg("remove")
        .arg("missing")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::eq("Error: No record for 'missing' found\n"));

    assert_eq!(
        std::fs::read(path)?,
        codex_before,
        "a failed remove must not change the codex"
    );
    assert_eq!(
        std::fs::read(&backup)?,
        backup_before,
        "a failed remove must not overwrite the backup"
    );

    Ok(())
}

#[test]
fn remove_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["closed-remove", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let mut command = hermes_process(path);
    command.args(["remove", "closed-remove"]);

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    hermes(path)
        .arg("ls")
        .args(["closed-remove", "-q", "--password", PASSWORD])
        .assert()
        .failure();

    Ok(())
}
