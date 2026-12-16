mod common;

use common::*;
use predicates::prelude::*;
use std::io::Write;
use tempfile::NamedTempFile;

fn password_file(contents: &str) -> Result<NamedTempFile, Box<dyn std::error::Error>> {
    let mut file = NamedTempFile::new()?;
    file.write_all(contents.as_bytes())?;
    Ok(file)
}

#[test]
fn password_file_reads_password_and_strips_one_line_ending()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let password = password_file(&format!("{PASSWORD}\n"))?;

    hermes(codex.path())
        .args(["add", "github", "-c", CODE, "--password-file"])
        .arg(password.path())
        .env("HERMES_OTP_PASSWORD", "wrong-env-password")
        .assert()
        .success()
        .stdout(predicate::str::is_match("^Record saved\\.[\n]")?)
        .stdout(predicate::str::is_match("(?m)^[0-9]{6}$")?);

    hermes(codex.path())
        .args(["ls", "github", "-q", "--password"])
        .arg(PASSWORD)
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    hermes(codex.path())
        .args(["ls", "github", "-q", "--password-file"])
        .arg(password.path())
        .assert()
        .success();

    Ok(())
}

#[test]
fn password_file_preserves_significant_whitespace() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let spaced = "  pass word  ";
    let password = password_file(&format!("{spaced}\n"))?;

    hermes(codex.path())
        .args(["add", "github", "-c", CODE, "--password-file"])
        .arg(password.path())
        .assert()
        .success();

    hermes(codex.path())
        .args(["ls", "github", "-q", "--password"])
        .arg(spaced)
        .assert()
        .success();

    hermes(codex.path())
        .args(["ls", "github", "-q", "--password"])
        .arg("pass word")
        .assert()
        .failure()
        .code(1);

    Ok(())
}

#[test]
fn password_file_errors_do_not_fall_back_or_leak_contents() -> Result<(), Box<dyn std::error::Error>>
{
    let codex = NamedTempFile::new()?;
    let missing = codex.path().with_extension("missing");

    hermes(codex.path())
        .args(["add", "github", "-c", CODE, "--password-file"])
        .arg(&missing)
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Could not open password file"));

    let invalid = password_file("")?;
    std::fs::write(invalid.path(), [0xff, 0xfe])?;

    hermes(codex.path())
        .args(["add", "github", "-c", CODE, "--password-file"])
        .arg(invalid.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("not valid UTF-8"));

    assert!(std::fs::read_to_string(codex.path())?.is_empty());

    Ok(())
}

#[test]
fn password_stdin_reads_password_and_strips_one_line_ending()
-> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;

    hermes(codex.path())
        .args(["add", "github", "-c", CODE, "--password-stdin"])
        .write_stdin(format!("{PASSWORD}\n"))
        .assert()
        .success();

    hermes(codex.path())
        .args(["ls", "github", "-q", "--password-stdin"])
        .write_stdin(format!("{PASSWORD}\r\n"))
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn password_sources_conflict_at_cli_level() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let password = password_file(PASSWORD)?;

    for args in [
        vec![
            "ls".to_string(),
            "github".to_string(),
            "--password".to_string(),
            PASSWORD.to_string(),
            "--password-file".to_string(),
            password.path().display().to_string(),
        ],
        vec![
            "ls".to_string(),
            "github".to_string(),
            "--password".to_string(),
            PASSWORD.to_string(),
            "--password-stdin".to_string(),
        ],
        vec![
            "ls".to_string(),
            "github".to_string(),
            "--password-file".to_string(),
            password.path().display().to_string(),
            "--password-stdin".to_string(),
        ],
    ] {
        hermes(codex.path()).args(args).assert().failure().code(2);
    }

    Ok(())
}

#[test]
fn passwd_reads_current_and_new_passwords_from_files() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let current = password_file("old-pass\n")?;
    let new = password_file("new pass\n")?;

    hermes(codex.path())
        .args(["add", "secure", "-c", CODE, "--password"])
        .arg("old-pass")
        .assert()
        .success();

    hermes(codex.path())
        .args(["passwd", "--password-file"])
        .arg(current.path())
        .arg("--new-password-file")
        .arg(new.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Master password updated."));

    hermes(codex.path())
        .args(["ls", "secure", "-q", "--password-stdin"])
        .write_stdin("new pass\n")
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    hermes(codex.path())
        .args(["ls", "secure", "-q", "--password"])
        .arg("old-pass")
        .assert()
        .failure()
        .code(1);

    Ok(())
}

#[test]
fn passwd_rejects_conflicting_new_password_sources() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let new = password_file("new-pass\n")?;

    hermes(codex.path())
        .args([
            "passwd",
            "--password",
            "old-pass",
            "--new-password",
            "new-pass",
        ])
        .arg("--new-password-file")
        .arg(new.path())
        .assert()
        .failure()
        .code(2);

    Ok(())
}
