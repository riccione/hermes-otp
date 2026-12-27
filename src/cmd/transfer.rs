//! Export and import of codex JSON.

use crate::args::{DestinationPasswordArgs, PasswordArgs};
use crate::crypto;
use crate::error::AppError;
use crate::file;
use crate::input;
use crate::models::Record;
use crate::otp;
use crate::output;
use crate::validation;
use crate::vault::{self, KeyMode};
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub fn export(codex_path: &Path, output_path: &Path) -> Result<(), AppError> {
    let codex = file::read_codex(codex_path)?;

    if codex.records.is_empty() {
        return Err("No records to export.".into());
    }

    let count = codex.records.len();

    #[derive(serde::Serialize)]
    struct ExportEnvelope<'a> {
        records: &'a [Record],
        vault: &'a str,
        version: u8,
    }

    file::ensure_dir_exists(output_path).map_err(|e| e.to_string())?;
    file::write_atomic(output_path, |file| {
        // A headerless vault exports as a plain array (the old format); a v3
        // vault exports its wrapped key so it can be restored with the master
        // password.
        if let Some(vault) = &codex.vault {
            let envelope = ExportEnvelope {
                records: &codex.records,
                vault: vault.as_str(),
                version: codex.required_version(),
            };
            serde_json::to_writer_pretty(&mut *file, &envelope).map_err(std::io::Error::other)?;
        } else {
            serde_json::to_writer_pretty(&mut *file, &codex.records)
                .map_err(std::io::Error::other)?;
        }
        file.write_all(b"\n")
    })
    .map_err(|e| format!("Error writing to '{}': {e}", output_path.display()))?;

    output::stdout_line(format_args!(
        "Exported {count} records to '{}'.",
        output_path.display()
    ))?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct Envelope {
    version: u8,
    vault: Zeroizing<String>,
    records: Vec<Record>,
}

pub fn import(
    codex_path: &Path,
    input_path: &Path,
    password: &PasswordArgs,
    destination_password: &DestinationPasswordArgs,
) -> Result<(), AppError> {
    let limit = input::max_input_bytes()?;
    let label = format!("Import file '{}'", input_path.display());
    let file = std::fs::File::open(input_path)
        .map_err(|e| format!("Error reading '{}': {e}", input_path.display()))?;
    if let Ok(metadata) = file.metadata()
        && input::file_exceeds_limit(&metadata, limit)
    {
        return Err(input::limit_exceeded_error(&label, limit).into());
    }

    let (limited, limit_state) = input::limited_reader(file, limit);
    let mut reader = BufReader::new(limited);
    let parse_error = |e: serde_json::Error, prefix: &str| -> AppError {
        if limit_state.exceeded() {
            input::limit_exceeded_error(&label, limit).into()
        } else {
            format!("{prefix} '{}': {e}", input_path.display()).into()
        }
    };

    let first = match input::first_non_whitespace(&mut reader) {
        Ok(first) => first,
        Err(e) => {
            return Err(if limit_state.exceeded() {
                input::limit_exceeded_error(&label, limit).into()
            } else {
                format!("Error reading '{}': {e}", input_path.display()).into()
            });
        }
    };

    let (source_vault, mut imported): (Option<Zeroizing<String>>, Vec<Record>) = match first {
        Some(b'[') => {
            let records: Vec<Record> = serde_json::from_reader(&mut reader)
                .map_err(|e| parse_error(e, "Invalid JSON in"))?;

            let encrypted: Vec<&str> = records
                .iter()
                .filter(|record| {
                    !record.is_unencrypted
                        || crypto::is_v2(&record.secret)
                        || crypto::is_v3(&record.secret)
                })
                .map(|record| record.alias.as_str())
                .collect();

            if !encrypted.is_empty() {
                return Err(format!(
                    "Encrypted records cannot be imported from a JSON array: {}. \
                     Export the source vault as a vault envelope instead.",
                    encrypted.join(", ")
                )
                .into());
            }

            (None, records)
        }
        Some(b'{') => {
            let envelope: Envelope = serde_json::from_reader(&mut reader)
                .map_err(|e| parse_error(e, "Invalid vault file"))?;

            if !(3..=4).contains(&envelope.version) {
                return Err(format!("Unsupported vault version {}.", envelope.version).into());
            }

            (Some(envelope.vault), envelope.records)
        }
        _ => {
            serde_json::from_reader::<_, serde::de::IgnoredAny>(&mut reader)
                .map_err(|e| parse_error(e, "Invalid JSON in"))?;
            return Err("Invalid JSON: expected an array or a vault object.".into());
        }
    };

    if imported.is_empty() {
        return Err("No records found in import file.".into());
    }

    // Validate metadata and plaintext secrets before resolving passwords or
    // touching the destination.
    for record in &mut imported {
        validation::validate_record_metadata(record)
            .map_err(|e| format!("Invalid imported record '{}': {e}", record.alias))?;
        if record.is_unencrypted {
            validation::normalize_plaintext_secret(record)
                .map_err(|e| format!("Invalid imported record '{}': {e}", record.alias))?;
        }
    }

    let mut last_seen: HashMap<&str, usize> = HashMap::with_capacity(imported.len());
    for (index, record) in imported.iter().enumerate() {
        last_seen.insert(record.alias.as_str(), index);
    }

    let duplicates: Vec<&str> = imported
        .iter()
        .enumerate()
        .filter(|(index, record)| last_seen[record.alias.as_str()] != *index)
        .map(|(_, record)| record.alias.as_str())
        .collect();

    if !duplicates.is_empty() {
        return Err(format!(
            "Duplicate aliases in import file: {}. Aborting.",
            duplicates.join(", ")
        )
        .into());
    }

    // Resolve both passwords and decrypt every imported record before taking
    // the destination lock so bad credentials or corrupt input cannot block or
    // modify the destination.
    let envelope = if let Some(source_vault) = source_vault {
        let source_pass = vault::resolve_import_password(password)?;
        let destination_pass =
            vault::resolve_destination_password(destination_password, &source_pass)?;
        let source_key = crypto::unwrap_vault_key(source_vault.as_str(), source_pass.as_str())
            .map_err(|_| "Incorrect password for the imported vault.".to_string())?;

        let mut plaintexts = Vec::with_capacity(imported.len());
        for record in &imported {
            if record.is_unencrypted {
                plaintexts.push(None);
            } else {
                let plaintext = crypto::decrypt_record(&record.secret, &source_key, &record.alias)
                    .map_err(|_| {
                        format!("Could not decrypt imported record '{}'.", record.alias)
                    })?;
                let normalized = otp::normalize_secret(plaintext.as_str())
                    .map_err(|e| format!("Invalid imported record '{}': {e}", record.alias))?;
                plaintexts.push(Some(normalized));
            }
        }

        Some((destination_pass, plaintexts))
    } else {
        None
    };

    file::ensure_dir_exists(codex_path).map_err(|e| e.to_string())?;
    let _lock = file::lock_codex(codex_path)?;

    let existed = codex_path.exists();
    let mut codex = if existed {
        file::read_codex(codex_path)?
    } else {
        file::Codex::default()
    };

    {
        let existing: HashSet<&str> = codex.records.iter().map(|r| r.alias.as_str()).collect();
        if let Some(record) = imported
            .iter()
            .find(|record| existing.contains(record.alias.as_str()))
        {
            return Err(format!(
                "Alias '{}' already exists in codex. Aborting import.",
                record.alias
            )
            .into());
        }
    }

    // A vault envelope carries records encrypted with its own key, so they
    // have to be re-encrypted under the destination vault key.
    let imported = if let Some((destination_pass, plaintexts)) = envelope {
        let destination_key = vault::unlock(
            codex_path,
            &mut codex,
            &Some(destination_pass),
            KeyMode::CreateIfMissing,
            false,
        )
        .map_err(|e| {
            if e == "Incorrect password. Nothing was changed." {
                "Incorrect password for the destination vault. Nothing was changed.".to_string()
            } else {
                e
            }
        })?
        .ok_or("No vault key available.")?;

        let mut converted = Vec::with_capacity(imported.len());
        for (mut record, plaintext) in imported.into_iter().zip(plaintexts) {
            if let Some(plaintext) = plaintext {
                record.secret = Zeroizing::new(
                    crypto::encrypt_record(plaintext.as_str(), &destination_key, &record.alias)
                        .map_err(|e| e.to_string())?,
                );
            }
            converted.push(record);
        }
        converted
    } else {
        imported
    };

    if existed {
        file::create_routine_backup(codex_path)
            .map_err(|e| format!("Warning: Backup failed: {e}"))?;
    }

    for record in imported {
        codex.records.push(record);
    }

    file::write_codex_atomic(codex_path, &codex)?;

    let count = codex.records.len();
    output::stdout_line(format_args!("Successfully imported {count} records total."))?;
    Ok(())
}
