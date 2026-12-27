mod common;

use common::*;
use predicates::prelude::*;
use tempfile::NamedTempFile;

fn file_with(contents: &str) -> Result<NamedTempFile, Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    std::fs::write(file.path(), contents)?;
    Ok(file)
}

#[test]
fn import_enforces_and_overrides_max_input_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let records = serde_json::json!([{
        "alias": "bounded",
        "secret": CODE,
        "is_unencrypted": true,
        "algorithm": "sha1",
        "digits": 6,
        "period": 30,
        "created_at": 1
    }]);
    let json = serde_json::to_string_pretty(&records)?;
    let input = file_with(&json)?;

    let destination = NamedTempFile::new()?;
    hermes(destination.path())
        .arg("import")
        .arg(input.path())
        .env("HERMES_OTP_MAX_INPUT_BYTES", "100")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Import file"))
        .stderr(predicate::str::contains(
            "exceeds the maximum size of 100 bytes.",
        ));

    assert!(std::fs::read_to_string(destination.path())?.is_empty());
    assert!(!destination.path().with_extension("bak").exists());

    // The exact size of the file is accepted.
    let exact_limit = json.len().to_string();
    let destination_at_limit = NamedTempFile::new()?;
    hermes(destination_at_limit.path())
        .arg("import")
        .arg(input.path())
        .env("HERMES_OTP_MAX_INPUT_BYTES", exact_limit)
        .assert()
        .success();

    hermes(destination_at_limit.path())
        .arg("ls")
        .args(["bounded", "-q"])
        .assert()
        .success();

    // Zero/invalid values are configuration errors, not silently ignored.
    let destination_invalid_env = NamedTempFile::new()?;
    hermes(destination_invalid_env.path())
        .arg("import")
        .arg(input.path())
        .env("HERMES_OTP_MAX_INPUT_BYTES", "0")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "Invalid HERMES_OTP_MAX_INPUT_BYTES value '0'",
        ));
    assert!(std::fs::read_to_string(destination_invalid_env.path())?.is_empty());

    Ok(())
}

#[test]
fn export_enforces_max_codex_size_without_touching_output() -> Result<(), Box<dyn std::error::Error>>
{
    let codex = NamedTempFile::new()?;
    hermes(codex.path())
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let out = file_with("keep existing export")?;
    hermes(codex.path())
        .arg("export")
        .arg("-o")
        .arg(out.path())
        .env("HERMES_OTP_MAX_INPUT_BYTES", "10")
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Codex file"))
        .stderr(predicate::str::contains(
            "exceeds the maximum size of 10 bytes.",
        ));

    assert_eq!(std::fs::read_to_string(out.path())?, "keep existing export");

    // A limit matching the codex size allows export to succeed.
    let codex_size = std::fs::metadata(codex.path())?.len();
    let out_ok = NamedTempFile::new()?;
    hermes(codex.path())
        .arg("export")
        .arg("-o")
        .arg(out_ok.path())
        .env("HERMES_OTP_MAX_INPUT_BYTES", codex_size.to_string())
        .assert()
        .success();

    let exported: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out_ok.path())?)?;
    assert_eq!(exported["version"], 3);

    Ok(())
}

#[test]
fn import_rejects_trailing_json_garbage() -> Result<(), Box<dyn std::error::Error>> {
    let records = serde_json::json!([{
        "alias": "bounded",
        "secret": CODE,
        "is_unencrypted": true,
        "algorithm": "sha1",
        "digits": 6,
        "period": 30,
        "created_at": 1
    }]);
    let mut json = serde_json::to_string_pretty(&records)?;
    json.push_str("\n trailing");
    let input = file_with(&json)?;
    let destination = NamedTempFile::new()?;

    hermes(destination.path())
        .arg("import")
        .arg(input.path())
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Invalid JSON in"));

    assert!(std::fs::read_to_string(destination.path())?.is_empty());
    Ok(())
}
