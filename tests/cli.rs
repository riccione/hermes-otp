mod common;

use assert_cmd::cargo::cargo_bin_cmd;
use common::*;
use predicates::prelude::*;
use tempfile::NamedTempFile;

#[test]
fn fail_run_with_no_args() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("Usage:"))
        .stderr(predicate::str::contains("<COMMAND>"));

    Ok(())
}

#[test]
fn config_reports_path_and_rejects_missing_file() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("config")
        .assert()
        .success()
        .stdout(predicate::eq(format!("{}\n", path.display())));

    let missing = NamedTempFile::new()?;
    let missing_path = missing.path().to_path_buf();
    drop(missing);

    hermes(&missing_path)
        .arg("config")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::eq(format!(
            "Error: Codex file does not exist at {}\n",
            missing_path.display()
        )));

    Ok(())
}

#[cfg(unix)]
mod unix_permissions {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    fn add_record(path: &std::path::Path, alias: &str) {
        hermes(path)
            .arg("add")
            .args([alias, "-c", CODE, "--password", PASSWORD])
            .assert()
            .success();
    }

    #[test]
    fn codex_file_and_dir_are_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");

        add_record(&codex, "github");

        assert_eq!(mode(&codex), 0o600, "codex must be 0600");
        assert_eq!(mode(&nested), 0o700, "config dir must be 0700");

        Ok(())
    }

    #[test]
    fn existing_wide_codex_is_repaired() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");

        std::fs::create_dir_all(&nested)?;
        std::fs::write(&codex, "")?;
        std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o755))?;
        assert_eq!(mode(&codex), 0o755);

        add_record(&codex, "github");

        assert_eq!(mode(&codex), 0o600, "pre-existing codex must be repaired");

        Ok(())
    }

    #[test]
    fn custom_parent_is_not_repermissioned() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let codex = dir.path().join("codex");

        // a user-supplied parent must never be chmod'd
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;

        add_record(&codex, "github");

        assert_eq!(mode(dir.path()), 0o755, "custom parent must be left alone");
        assert_eq!(mode(&codex), 0o600);

        Ok(())
    }

    #[test]
    fn routine_backup_does_not_follow_planted_symlink() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");
        let backup = nested.join("codex.bak");
        let victim = dir.path().join("victim");

        add_record(&codex, "github");

        std::fs::write(&victim, "sentinel")?;
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644))?;
        std::os::unix::fs::symlink(&victim, &backup)?;

        add_record(&codex, "aws");

        assert_eq!(std::fs::read_to_string(&victim)?, "sentinel");
        assert_eq!(mode(&victim), 0o644, "victim permissions must be untouched");
        assert!(
            !std::fs::symlink_metadata(&backup)?.file_type().is_symlink(),
            "backup path must be replaced with a regular file"
        );
        assert_eq!(mode(&backup), 0o600, "backup must be 0600");

        Ok(())
    }

    #[test]
    fn backup_is_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");

        add_record(&codex, "github");
        // a second write creates codex.bak
        add_record(&codex, "aws");

        let backup = nested.join("codex.bak");
        assert!(backup.exists(), "backup should exist");
        assert_eq!(mode(&backup), 0o600, "backup must be 0600");

        Ok(())
    }

    #[test]
    fn export_is_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");
        let out = dir.path().join("backup.json");

        add_record(&codex, "github");

        hermes(&codex)
            .arg("export")
            .arg("-o")
            .arg(&out)
            .assert()
            .success();

        assert_eq!(mode(&out), 0o600, "export must be 0600");

        Ok(())
    }

    #[test]
    fn export_tightens_an_existing_file() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");
        let out = dir.path().join("backup.json");

        add_record(&codex, "github");

        std::fs::write(&out, "old backup")?;
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644))?;
        assert_eq!(mode(&out), 0o644);

        hermes(&codex)
            .arg("export")
            .arg("-o")
            .arg(&out)
            .assert()
            .success();

        assert_eq!(mode(&out), 0o600, "export must tighten to 0600");

        let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out)?)?;
        assert_eq!(json["version"], 3);

        Ok(())
    }

    #[test]
    fn default_config_dir_is_repaired() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let config = dir.path().join("hermes-otp");
        std::fs::create_dir_all(&config)?;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755))?;

        // no --path: the default config dir is resolved from XDG_CONFIG_HOME
        cargo_bin_cmd!("hermes-otp")
            .env("XDG_CONFIG_HOME", dir.path())
            .args(["add", "github", "-c", CODE, "--password", PASSWORD])
            .assert()
            .success();

        assert_eq!(mode(&config), 0o700, "default config dir must be repaired");
        assert_eq!(mode(&config.join("codex")), 0o600);

        Ok(())
    }

    #[test]
    fn lock_file_is_owner_only() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");

        add_record(&codex, "github");

        let lock = nested.join("codex.lock");
        assert!(lock.exists(), "lock file should exist");
        assert_eq!(mode(&lock), 0o600, "lock file must be 0600");

        Ok(())
    }
}

#[test]
fn completions_are_generated_for_supported_shells() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    for (shell, marker) in [
        ("bash", "complete -F"),
        ("zsh", "#compdef hermes-otp"),
        ("fish", "complete -c hermes-otp"),
        ("elvish", "arg-completer[hermes-otp]"),
        ("powershell", "CommandName 'hermes-otp'"),
    ] {
        hermes(path)
            .arg("completions")
            .arg(shell)
            .assert()
            .success()
            .stdout(predicate::str::contains(marker))
            .stdout(predicate::str::contains("hermes-otp"))
            .stdout(predicate::str::contains("passwd"));
    }

    Ok(())
}

#[test]
fn completions_reject_an_unknown_shell() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("completions")
        .arg("tcsh")
        .assert()
        .failure()
        .code(2);

    Ok(())
}

#[test]
fn concurrent_adds_keep_both_records() -> Result<(), Box<dyn std::error::Error>> {
    let binary = env!("CARGO_BIN_EXE_hermes-otp");

    for seed in [true, false] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("codex");

        if seed {
            hermes(&path)
                .arg("add")
                .args(["seed", "-c", CODE, "--password", PASSWORD])
                .assert()
                .success();
        }

        let spawn = |alias: &str| {
            std::process::Command::new(binary)
                .arg("--path")
                .arg(&path)
                .args(["add", alias, "-c", CODE, "--password", PASSWORD])
                .env("HERMES_OTP_TEST_WRITE_DELAY_MS", "400")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
        };

        let first = spawn("one")?;
        let second = spawn("two")?;

        let first = first.wait_with_output()?;
        let second = second.wait_with_output()?;

        assert!(
            first.status.success(),
            "first add failed: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert!(
            second.status.success(),
            "second add failed: {}",
            String::from_utf8_lossy(&second.stderr)
        );

        for alias in ["one", "two"] {
            hermes(&path)
                .arg("ls")
                .args([alias, "-q", "--password", PASSWORD])
                .assert()
                .success()
                .stdout(predicate::str::is_match("^[0-9]{6}")?);
        }
    }

    Ok(())
}

#[test]
fn completions_tolerate_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_hermes-otp"));
    command.args(["completions", "bash"]);

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    Ok(())
}

#[cfg(unix)]
mod lock_safety {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    fn lock_path(codex: &std::path::Path) -> std::path::PathBuf {
        let mut lock = codex.as_os_str().to_os_string();
        lock.push(".lock");
        std::path::PathBuf::from(lock)
    }

    fn add_record(path: &std::path::Path, alias: &str) {
        hermes(path)
            .arg("add")
            .args([alias, "-c", CODE, "--password", PASSWORD])
            .assert()
            .success();
    }

    #[test]
    fn lock_symlink_to_file_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");
        add_record(&codex, "github");

        let lock = lock_path(&codex);
        std::fs::remove_file(&lock)?;
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "sentinel")?;
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644))?;
        symlink(&victim, &lock)?;

        let before = std::fs::read(&codex)?;
        hermes(&codex)
            .arg("add")
            .args(["aws", "-c", CODE, "--password", PASSWORD])
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains("lock file"))
            .stderr(predicate::str::contains("symlink"))
            .stderr(predicate::str::contains(lock.display().to_string()));

        assert_eq!(std::fs::read_to_string(&victim)?, "sentinel");
        assert_eq!(mode(&victim), 0o644);
        assert_eq!(std::fs::read(&codex)?, before);

        Ok(())
    }

    #[test]
    fn dangling_lock_symlink_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        std::fs::create_dir_all(&nested)?;
        let codex = nested.join("codex");
        let lock = lock_path(&codex);
        let missing = dir.path().join("missing-lock-target");
        symlink(&missing, &lock)?;

        hermes(&codex)
            .arg("add")
            .args(["github", "-c", CODE, "--password", PASSWORD])
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains("lock file"))
            .stderr(predicate::str::contains("symlink"));

        assert!(!missing.exists(), "symlink target must not be created");
        assert!(!codex.exists());

        Ok(())
    }

    #[test]
    fn non_regular_lock_path_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        std::fs::create_dir_all(&nested)?;
        let codex = nested.join("codex");
        let lock = lock_path(&codex);
        std::fs::create_dir(&lock)?;

        hermes(&codex)
            .arg("add")
            .args(["github", "-c", CODE, "--password", PASSWORD])
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains(lock.display().to_string()));

        assert!(!codex.exists());

        Ok(())
    }

    #[test]
    fn existing_wide_lock_file_is_tightened() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let nested = dir.path().join("nested");
        let codex = nested.join("codex");
        add_record(&codex, "github");

        let lock = lock_path(&codex);
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644))?;
        assert_eq!(mode(&lock), 0o644);

        add_record(&codex, "aws");

        assert_eq!(mode(&lock), 0o600, "lock file must be tightened to 0600");

        Ok(())
    }
}
