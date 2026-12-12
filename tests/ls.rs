mod common;

use assert_cmd::cargo::cargo_bin_cmd;
use common::*;
use predicates::prelude::*;
use tempfile::NamedTempFile;

/// Flips one ciphertext character of the first record, keeping it decodable.
fn tamper_first_record(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let content = std::fs::read_to_string(path)?;
    let mut lines = content.lines().filter(|line| !line.trim().is_empty());
    let header = lines.next().ok_or("missing vault header")?;
    let record_line = lines.next().ok_or("missing record")?;
    let mut record: serde_json::Value = serde_json::from_str(record_line)?;

    let secret = record["secret"].as_str().unwrap().to_string();
    let parts: Vec<&str> = secret.split('$').collect();
    assert_eq!(parts.len(), 3, "expected a v3 payload");

    let mut ciphertext: Vec<char> = parts[2].chars().collect();
    let position = ciphertext.iter().position(|c| *c != '=').unwrap();
    ciphertext[position] = if ciphertext[position] == 'A' {
        'B'
    } else {
        'A'
    };

    record["secret"] = serde_json::Value::String(format!(
        "{}${}${}",
        parts[0],
        parts[1],
        ciphertext.into_iter().collect::<String>()
    ));

    std::fs::write(
        path,
        format!("{}\n{}\n", header, serde_json::to_string(&record)?),
    )?;
    Ok(())
}

#[test]
fn ls_partial_search_isolated() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    // add multiple records with similar prefixes
    hermes(path)
        .arg("add")
        .args(["google", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["goodreads", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // test partial search: "goo" should return google and goodreads only
    hermes(path)
        .arg("ls")
        .args(["goo"])
        .args(["--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::contains("google"))
        .stdout(predicate::str::contains("goodreads"))
        .stdout(predicate::str::contains("github").count(0)); // no github

    // test non-matching search
    hermes(path)
        .arg("ls")
        .args(["no_match"])
        .args(["--password", PASSWORD])
        .assert()
        .failure();

    Ok(())
}

#[test]
fn ls_exact_match_is_case_sensitive() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["Google", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // exact match with the same case should find the record
    hermes(path)
        .arg("ls")
        .args(["--exact", "Google", "--password", PASSWORD])
        .arg("-q")
        .assert()
        .success();

    // exact match with a different case should not find the record
    hermes(path)
        .arg("ls")
        .args(["--exact", "google", "--password", PASSWORD])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No record found with exact alias 'google'",
        ));

    hermes(path)
        .arg("ls")
        .args(["--exact", "GOOGLE", "--password", PASSWORD])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "No record found with exact alias 'GOOGLE'",
        ));

    // partial match stays case-insensitive
    hermes(path)
        .arg("ls")
        .args(["google", "--password", PASSWORD])
        .arg("-q")
        .assert()
        .success();

    Ok(())
}

#[test]
fn ls_fuzzy_search_isolated() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["google", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["goodreads", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // fuzzy "ggl" should match "google"
    hermes(path)
        .arg("ls")
        .args(["-z", "ggl", "--password", PASSWORD])
        .arg("-q")
        .assert()
        .success();

    // fuzzy "gih" should match "github" (g, i, h in order)
    hermes(path)
        .arg("ls")
        .args(["-z", "gih", "--password", PASSWORD])
        .arg("-q")
        .assert()
        .success();

    // fuzzy "oo" should match "google" and "goodreads"
    hermes(path)
        .arg("ls")
        .args(["-z", "oo", "--password", PASSWORD])
        .arg("-q")
        .assert()
        .success();

    // fuzzy "nope" should match nothing
    hermes(path)
        .arg("ls")
        .args(["-z", "nope", "--password", PASSWORD])
        .assert()
        .failure();

    Ok(())
}

#[test]
fn ls_json_format_isolated() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    // add multiply records
    let entries = vec![("apple", CODE), ("banana", CODE)];
    for (alias, code) in &entries {
        hermes(path)
            .arg("add")
            .args([alias, "-c", code, "--password", PASSWORD])
            .assert()
            .success();
    }

    // ls with JSON format
    let output = hermes(path)
        .arg("ls")
        .args(["--password", PASSWORD])
        .args(["--format", "json"])
        .output()?;

    // parse the actual JSON
    // it will panic if the output is not valid JSON
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;

    // verify structure
    assert!(json.is_array(), "Output should be a JSON array");

    let array = json.as_array().unwrap();
    assert_eq!(array.len(), 2, "Should contain exactly 2 records");

    // check if the first entry contains the expected key
    let first_record = &array[0];
    assert!(
        first_record.get("alias").is_some(),
        "Record missing 'alias' field"
    );

    // verify specific content
    let has_apple = array.iter().any(|r| r["alias"] == "apple");
    assert!(has_apple, "JSON output missing 'apple' alias");

    Ok(())
}

#[test]
fn test_ls_handles_mashed_json_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    // Manually construct raw JSON strings
    let record1 = format!(
        r#"{{"alias":"github","secret":"{}","is_unencrypted":true,"algorithm":"sha256","created_at":1700000000}}"#,
        CODE
    );
    let record2 = format!(
        r#"{{"alias":"google","secret":"{}","is_unencrypted":true,"algorithm":"sha256","created_at":1700000001}}"#,
        CODE
    );
    let mashed_json = format!("{}{}", record1, record2);

    std::fs::write(file.path(), mashed_json)?;

    let assert = hermes(path)
        .arg("ls")
        .args(["--password", PASSWORD])
        .assert();

    assert
        .success()
        .stdout(predicates::str::contains("github"))
        .stdout(predicates::str::contains("google"))
        .stdout(predicates::str::contains("{\"alias\"").not())
        .stdout(predicates::str::contains("Error").not());

    Ok(())
}

#[test]
fn ls_wrong_password_exits_with_error() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // wrong password: the vault key cannot be unwrapped, so this must not exit 0
    hermes(path)
        .arg("ls")
        .args(["github", "-q", "--password", "wrong-password"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("Incorrect password"));

    Ok(())
}

#[test]
fn ls_partial_failure_exits_with_partial_code() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    // one working plaintext record
    hermes(path)
        .arg("add")
        .args(["good", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // one record whose secret is not valid base32
    let mut content = std::fs::read_to_string(path)?;
    content.push_str(
        r#"{"alias":"corrupt","secret":"NOT!BASE32","is_unencrypted":true,"algorithm":"sha1","digits":6,"period":30,"created_at":1}"#,
    );
    std::fs::write(path, content)?;

    // some records worked, some did not -> partial exit code
    hermes(path)
        .arg("ls")
        .args(["-q", "--password", PASSWORD])
        .assert()
        .failure()
        .code(3)
        .stderr(predicate::str::contains("1 of 2 records failed"))
        .stderr(predicate::str::contains("corrupt"));

    Ok(())
}

#[test]
fn ls_json_reports_error_field() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    // a tampered record fails authentication while the vault key still opens
    tamper_first_record(path)?;

    let output = hermes(path)
        .arg("ls")
        .args(["--password", PASSWORD, "--format", "json"])
        .output()?;

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let entry = &json.as_array().unwrap()[0];

    // the failure is reported in a dedicated field
    assert_eq!(entry["error"], "authentication failed");
    // and the otp field still carries a visible marker
    assert!(entry["otp"].as_str().unwrap().contains("decryption failed"));

    Ok(())
}

#[test]
fn ls_json_omits_error_field_on_success() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["github", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let output = hermes(path)
        .arg("ls")
        .args(["--password", PASSWORD, "--format", "json"])
        .output()?;

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let entry = &json.as_array().unwrap()[0];

    // successful entries stay unchanged
    assert!(entry.get("error").is_none());

    Ok(())
}

#[test]
fn ls_json_single_alias_is_object() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["git", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["aws", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let output = hermes(path)
        .arg("ls")
        .args(["git", "--password", PASSWORD, "--format", "json"])
        .output()?;

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;

    // a unique alias match is a single object, so `jq .otp` works directly
    assert!(json.is_object(), "single alias must be a JSON object");
    assert_eq!(json["alias"], "git");
    assert!(
        json["otp"].as_str().is_some_and(|otp| otp.len() == 6),
        "otp should be a 6 character string"
    );

    Ok(())
}

#[test]
fn ls_json_partial_match_multiple_is_array() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    for alias in ["google", "goodreads", "github"] {
        hermes(path)
            .arg("add")
            .args([alias, "-c", CODE, "--password", PASSWORD])
            .assert()
            .success();
    }

    let output = hermes(path)
        .arg("ls")
        .args(["goo", "--password", PASSWORD, "--format", "json"])
        .output()?;

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;

    // an alias matching several records cannot be a single object
    let array = json
        .as_array()
        .expect("multiple matches must stay a JSON array");
    assert_eq!(array.len(), 2, "goo should match google and goodreads");
    assert!(array.iter().all(|r| r["alias"] != "github"));

    Ok(())
}

#[test]
fn ls_json_single_alias_error_is_object() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["aws", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    tamper_first_record(path)?;

    let output = hermes(path)
        .arg("ls")
        .args(["aws", "--password", PASSWORD, "--format", "json"])
        .output()?;

    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;

    // the failure path keeps the object shape and reports the reason
    assert!(json.is_object(), "single alias must be a JSON object");
    assert_eq!(json["alias"], "aws");
    assert_eq!(json["error"], "authentication failed");

    Ok(())
}

#[test]
fn ls_help_does_not_advertise_unencrypt() -> Result<(), Box<dyn std::error::Error>> {
    let output = cargo_bin_cmd!("hermes-otp")
        .arg("ls")
        .arg("--help")
        .output()?;
    let help = String::from_utf8_lossy(&output.stdout);

    assert!(!help.contains("--unencrypt"), "{help}");

    Ok(())
}

#[test]
fn ls_rejects_the_removed_unencrypt_flag() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;

    hermes(file.path())
        .arg("ls")
        .arg("-u")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("unexpected argument"));

    Ok(())
}

#[test]
fn ls_rejects_legacy_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    let record = legacy_record("legacy", 1);
    std::fs::write(path, format!("{}\n", serde_json::to_string(&record)?))?;
    let before = std::fs::read_to_string(path)?;

    hermes(path)
        .arg("ls")
        .args(["legacy", "--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("legacy v1 record(s)"))
        .stderr(predicate::str::contains("0.8.x"));

    assert_eq!(
        std::fs::read_to_string(path)?,
        before,
        "a rejected legacy record must not be rewritten"
    );

    Ok(())
}

#[test]
fn ls_filtered_alias_ignores_unselected_legacy_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["current", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    let mut content = std::fs::read_to_string(path)?;
    content.push_str(&format!(
        "{}\n",
        serde_json::to_string(&legacy_record("legacy", 2))?
    ));
    std::fs::write(path, content)?;

    hermes(path)
        .arg("ls")
        .args(["current", "-q", "--password", PASSWORD])
        .assert()
        .success()
        .stdout(predicate::str::is_match("^[0-9]{6}")?);

    Ok(())
}

#[test]
fn tampered_record_reports_authentication_failure() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["secure", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    tamper_first_record(path)?;

    hermes(path)
        .arg("ls")
        .args(["-q", "-f", "json", "--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stdout(predicate::str::contains("authentication failed"));

    Ok(())
}

#[test]
fn ls_rejects_malformed_json_records() -> Result<(), Box<dyn std::error::Error>> {
    let file = codex_with_bad_line("not json")?;
    let before = std::fs::read(file.path())?;

    hermes(file.path())
        .arg("ls")
        .args(["--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("Invalid codex record"))
        .stderr(predicate::str::contains("line"));

    assert_eq!(
        std::fs::read(file.path())?,
        before,
        "a malformed codex must not be rewritten"
    );

    Ok(())
}

#[test]
fn ls_rejects_invalid_record_shape() -> Result<(), Box<dyn std::error::Error>> {
    let file = codex_with_bad_line(
        r#"{"alias":123,"secret":"x","is_unencrypted":false,"algorithm":"sha1","digits":6,"period":30,"created_at":1}"#,
    )?;
    let before = std::fs::read(file.path())?;

    hermes(file.path())
        .arg("ls")
        .args(["--password", PASSWORD])
        .assert()
        .failure()
        .code(1)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("Invalid codex record"));

    assert_eq!(std::fs::read(file.path())?, before);

    Ok(())
}

#[test]
fn ls_json_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let mut content = String::new();
    for i in 0..1000 {
        content.push_str(&format!(
            r#"{{"alias":"a{i}","secret":"{CODE}","is_unencrypted":true,"algorithm":"sha1","digits":6,"period":30,"created_at":1}}"#
        ));
        content.push('\n');
    }
    std::fs::write(file.path(), content)?;

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_hermes-otp"))
        .arg("--path")
        .arg(file.path())
        .args(["ls", "-f", "json"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    // Close the read end before the child writes. The output is larger than the
    // pipe buffer, so the write must fail with EPIPE.
    drop(child.stdout.take());

    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "ls must tolerate a closed pipe: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(())
}

#[test]
fn ls_quiet_table_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    write_plaintext_records(file.path(), 1000)?;

    let mut command = hermes_process(file.path());
    command.args(["ls", "-q"]);

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    Ok(())
}

#[test]
fn ls_table_tolerates_a_closed_pipe() -> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    write_plaintext_records(file.path(), 1000)?;

    let mut command = hermes_process(file.path());
    command.arg("ls");

    let output = run_with_closed_stdout(command)?;
    assert_survived_closed_stdout(&output);

    Ok(())
}

#[test]
fn ls_partial_match_is_case_insensitive_for_ascii_and_unicode()
-> Result<(), Box<dyn std::error::Error>> {
    let file = NamedTempFile::new()?;
    let path = file.path();

    hermes(path)
        .arg("add")
        .args(["GitHub", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    hermes(path)
        .arg("add")
        .args(["Ünïcode", "-c", CODE, "--password", PASSWORD])
        .assert()
        .success();

    for filter in ["github", "GITHUB", "git"] {
        hermes(path)
            .arg("ls")
            .args([filter, "-q", "--password", PASSWORD])
            .assert()
            .success()
            .stdout(predicate::str::is_match("^[0-9]{6}")?);
    }

    for filter in ["ünï", "ÜNÏ"] {
        hermes(path)
            .arg("ls")
            .args([filter, "-q", "--password", PASSWORD])
            .assert()
            .success()
            .stdout(predicate::str::is_match("^[0-9]{6}")?);
    }

    Ok(())
}
