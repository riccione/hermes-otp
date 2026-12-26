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

#[test]
fn code_stdin_adds_and_updates_records() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;

    hermes(codex.path())
        .args(["add", "github", "--code-stdin", "--password"])
        .arg(PASSWORD)
        .write_stdin(format!("{CODE}\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Record saved."));

    hermes(codex.path())
        .args(["ls", "github", "-q", "--password"])
        .arg(PASSWORD)
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    let replacement = "GEZDGNBVGY3TQOJQ";
    hermes(codex.path())
        .args(["update", "github", "--code-stdin", "--password"])
        .arg(PASSWORD)
        .write_stdin(format!("{replacement}\r\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("successfully updated"));

    hermes(codex.path())
        .args(["ls", "github", "-q", "--password"])
        .arg(PASSWORD)
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn code_stdin_accepts_otpauth_uri() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let uri = "otpauth://totp/URI:stdin?secret=JBSWY3DPEHPK3PXP&issuer=URI&digits=8";

    hermes(codex.path())
        .args(["add", "--code-stdin", "--password"])
        .arg(PASSWORD)
        .write_stdin(format!("{uri}\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("Record saved: URI:stdin"));

    hermes(codex.path())
        .args(["ls", "URI:stdin", "-q", "--password"])
        .arg(PASSWORD)
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{8}")?);

    Ok(())
}

#[test]
fn code_stdin_rejects_empty_secret() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;

    hermes(codex.path())
        .args(["add", "empty", "--code-stdin", "--password"])
        .arg(PASSWORD)
        .write_stdin("\n")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("secret is empty"));

    assert!(std::fs::read_to_string(codex.path())?.is_empty());

    Ok(())
}

#[test]
fn code_stdin_conflicts_with_other_inputs() -> Result<(), Box<dyn std::error::Error>> {
    let codex = NamedTempFile::new()?;
    let uri = "otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP";

    for args in [
        vec!["add", "github", "-c", CODE, "--code-stdin"],
        vec!["add", "--otpauth", uri, "--code-stdin"],
        vec!["add", "--import", "batch.txt", "--code-stdin"],
        vec!["add", "github", "--code-stdin", "--password-stdin"],
        vec!["update", "github", "-c", CODE, "--code-stdin"],
        vec!["update", "github", "--code-stdin", "--password-stdin"],
    ] {
        hermes(codex.path()).args(args).assert().failure().code(2);
    }

    Ok(())
}

#[cfg(unix)]
mod unix_permissions {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), Box<dyn std::error::Error>> {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    #[test]
    fn password_file_warns_when_group_or_world_accessible() -> Result<(), Box<dyn std::error::Error>>
    {
        let codex = NamedTempFile::new()?;
        let password = password_file(&format!("{PASSWORD}\n"))?;
        set_mode(password.path(), 0o644)?;

        hermes(codex.path())
            .args(["add", "github", "-c", CODE, "--password-file"])
            .arg(password.path())
            .assert()
            .success()
            .stderr(predicate::str::contains("Warning: Password file"))
            .stderr(predicate::str::contains(
                password.path().display().to_string(),
            ))
            .stderr(predicate::str::contains("mode 0644"))
            .stderr(predicate::str::contains("chmod 600"));

        Ok(())
    }

    #[test]
    fn password_file_is_silent_when_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        let codex = NamedTempFile::new()?;
        let password = password_file(&format!("{PASSWORD}\n"))?;
        set_mode(password.path(), 0o600)?;

        hermes(codex.path())
            .args(["add", "github", "-c", CODE, "--password-file"])
            .arg(password.path())
            .assert()
            .success()
            .stderr(predicate::str::contains("Warning:").not());

        Ok(())
    }

    #[test]
    fn password_file_world_readable_still_succeeds_without_polluting_stdout()
    -> Result<(), Box<dyn std::error::Error>> {
        let codex = NamedTempFile::new()?;
        let password = password_file(&format!("{PASSWORD}\n"))?;

        hermes(codex.path())
            .args(["add", "github", "-c", CODE, "--password-file"])
            .arg(password.path())
            .assert()
            .success();

        set_mode(password.path(), 0o444)?;
        let output = hermes(codex.path())
            .args(["ls", "github", "-q", "-f", "json", "--password-file"])
            .arg(password.path())
            .output()?;

        assert!(output.status.success());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(json["alias"], "github");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("Warning: Password file"), "{stderr}");
        assert!(stderr.contains("mode 0444"), "{stderr}");

        Ok(())
    }

    #[test]
    fn new_and_destination_password_files_warn_too() -> Result<(), Box<dyn std::error::Error>> {
        let codex = NamedTempFile::new()?;
        hermes(codex.path())
            .args(["add", "secure", "-c", CODE, "--password", "old-pass"])
            .assert()
            .success();

        let new_password = password_file("new-pass\n")?;
        set_mode(new_password.path(), 0o644)?;
        hermes(codex.path())
            .args(["passwd", "--password", "old-pass", "--new-password-file"])
            .arg(new_password.path())
            .assert()
            .success()
            .stderr(predicate::str::contains("Warning: Password file"))
            .stderr(predicate::str::contains(
                new_password.path().display().to_string(),
            ));

        let source = NamedTempFile::new()?;
        let export = NamedTempFile::new()?;
        hermes(source.path())
            .args(["add", "source", "-c", CODE, "--password", "source-pass"])
            .assert()
            .success();
        hermes(source.path())
            .arg("export")
            .arg("-o")
            .arg(export.path())
            .assert()
            .success();

        let destination = NamedTempFile::new()?;
        let destination_password = password_file("destination-pass\n")?;
        set_mode(destination_password.path(), 0o644)?;
        hermes(destination.path())
            .arg("import")
            .arg(export.path())
            .args(["--password", "source-pass"])
            .arg("--destination-password-file")
            .arg(destination_password.path())
            .assert()
            .success()
            .stderr(predicate::str::contains("Warning: Password file"))
            .stderr(predicate::str::contains(
                destination_password.path().display().to_string(),
            ));

        Ok(())
    }
}
