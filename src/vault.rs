//! Vault key unlocking, password resolution, and v2 -> v3 migration.

use crate::args::{DestinationPasswordArgs, PasswordArgs};
use crate::crypto;
use crate::file;
use crate::input;
use crate::output;
use crate::validation;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// A resolved password kept in memory only for the duration of the command.
pub(crate) type Password = Zeroizing<String>;

fn resolve_with_prompt(password: &PasswordArgs, prompt: &str) -> Result<Password, String> {
    if let Some(password) = &password.password {
        return Ok(Zeroizing::new(password.clone()));
    }
    if let Some(path) = &password.password_file {
        return input::read_password_file(path);
    }
    if password.password_stdin {
        return input::read_password_stdin();
    }
    if let Ok(password) = std::env::var("HERMES_OTP_PASSWORD") {
        return Ok(Zeroizing::new(password));
    }

    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| {
            format!(
                "Could not read password from the terminal ({e}); \
                 use --password-file, --password-stdin, or HERMES_OTP_PASSWORD."
            )
        })
}

pub(crate) fn resolve_password(password: &PasswordArgs) -> Result<Password, String> {
    resolve_with_prompt(password, "Enter password: ")
}

pub(crate) fn resolve_import_password(password: &PasswordArgs) -> Result<Password, String> {
    resolve_with_prompt(password, "Enter password for the imported vault: ")
}

pub(crate) fn resolve_destination_password(
    password: &DestinationPasswordArgs,
    fallback: &Password,
) -> Result<Password, String> {
    if let Some(password) = &password.destination_password {
        return Ok(Zeroizing::new(password.clone()));
    }
    if let Some(path) = &password.destination_password_file {
        return input::read_password_file(path);
    }
    if password.destination_password_stdin {
        return input::read_password_stdin();
    }
    Ok(Zeroizing::new(fallback.as_str().to_string()))
}

fn resolve_vault_password(password: &Option<Password>) -> Result<Password, String> {
    match password {
        Some(password) => Ok(Zeroizing::new(password.as_str().to_string())),
        None => resolve_password(&PasswordArgs::default()),
    }
}

/// Whether [`unlock`] may create a key for a vault that has none yet.
#[derive(Clone, Copy)]
pub(crate) enum KeyMode {
    ExistingOnly,
    CreateIfMissing,
}

/// Returns the vault key, unwrapping the header or migrating a v2 vault.
///
/// A file without a header and without encrypted records has no key unless
/// `mode` allows creating one. Migration decrypts every v2 record once with the
/// master password and rewrites the file atomically after a `pre-v3` snapshot.
pub(crate) fn unlock(
    path: &Path,
    codex: &mut file::Codex,
    password: &Option<Password>,
    mode: KeyMode,
    quiet: bool,
) -> Result<Option<crypto::VaultKey>, String> {
    if let Some(wrapper) = &codex.vault {
        let pass = resolve_vault_password(password)?;
        let key = crypto::unwrap_vault_key(wrapper, pass.as_str())
            .map_err(|_| "Incorrect password. Nothing was changed.".to_string())?;
        return Ok(Some(key));
    }

    let encrypted: Vec<usize> = codex
        .records
        .iter()
        .enumerate()
        .filter(|(_, record)| !record.is_unencrypted)
        .map(|(index, _)| index)
        .collect();

    if encrypted.is_empty() {
        return match mode {
            KeyMode::ExistingOnly => Ok(None),
            KeyMode::CreateIfMissing => {
                let pass = resolve_vault_password(password)?;
                let key = crypto::generate_vault_key().map_err(|e| e.to_string())?;
                let wrapper =
                    crypto::wrap_vault_key(pass.as_str(), &key).map_err(|e| e.to_string())?;
                codex.vault = Some(wrapper);
                Ok(Some(key))
            }
        };
    }

    let pass = resolve_vault_password(password)?;
    let mut plaintext = Vec::with_capacity(encrypted.len());
    let mut failed = Vec::new();

    for &index in &encrypted {
        let record = &codex.records[index];

        if !crypto::is_v2(&record.secret) && !crypto::is_v3(&record.secret) {
            return Err(crypto::CryptoError::Legacy.to_string());
        }

        match crypto::decrypt_v2(&record.secret, pass.as_str()) {
            Ok(secret) => plaintext.push((index, secret)),
            Err(_) => failed.push(record.alias.as_str()),
        }
    }

    if !failed.is_empty() {
        return if failed.len() == encrypted.len() {
            Err("Incorrect password. Nothing was changed.".to_string())
        } else {
            Err(format!(
                "could not decrypt record(s) with this password: {}. \
                 In hermes-otp 0.9.x, run `passwd <alias>` to give them the same password, then retry.",
                failed.join(", ")
            ))
        };
    }

    let key = crypto::generate_vault_key().map_err(|e| e.to_string())?;

    for (index, secret) in plaintext {
        let alias = codex.records[index].alias.clone();
        codex.records[index].secret = Zeroizing::new(
            crypto::encrypt_record(secret.as_str(), &key, &alias).map_err(|e| e.to_string())?,
        );
    }

    codex.vault = Some(crypto::wrap_vault_key(pass.as_str(), &key).map_err(|e| e.to_string())?);

    let backup = file::backup_pre_v3(path).map_err(|e| format!("backup failed: {e}"))?;
    file::write_codex_atomic(path, codex)?;

    if !quiet {
        match backup {
            Some(backup) => output::status_line(format_args!(
                "Migrated records to the vault format; backup at {}",
                backup.display()
            )),
            None => output::status_line(format_args!("Migrated records to the vault format.")),
        }
    }

    Ok(Some(key))
}

/// Rotates the vault key: re-encrypts every encrypted record under a fresh key
/// and wraps that key with `new_password`.
///
/// Plaintext records are left untouched. All records are processed in memory
/// before the codex is modified, so a failure leaves the old key valid.
pub(crate) fn rotate_key(
    codex: &mut file::Codex,
    old_key: &crypto::VaultKey,
    new_password: &str,
) -> Result<(), String> {
    let new_key = crypto::generate_vault_key().map_err(|e| e.to_string())?;
    let wrapper = crypto::wrap_vault_key(new_password, &new_key).map_err(|e| e.to_string())?;

    let mut reencrypted = Vec::with_capacity(codex.records.len());
    for record in &codex.records {
        if record.is_unencrypted {
            reencrypted.push(None);
            continue;
        }

        if !crypto::is_v3(&record.secret) {
            return Err(format!(
                "Record '{}' is not a v3 ciphertext; cannot rotate the vault key. \
                 Nothing was changed.",
                record.alias
            ));
        }

        let plaintext =
            crypto::decrypt_record(&record.secret, old_key, &record.alias).map_err(|e| {
                format!(
                    "Could not decrypt record '{}': {e}. Nothing was changed.",
                    record.alias
                )
            })?;
        let secret = Zeroizing::new(
            crypto::encrypt_record(plaintext.as_str(), &new_key, &record.alias).map_err(|e| {
                format!(
                    "Could not re-encrypt record '{}': {e}. Nothing was changed.",
                    record.alias
                )
            })?,
        );
        reencrypted.push(Some(secret));
    }

    for (record, secret) in codex.records.iter_mut().zip(reencrypted) {
        if let Some(secret) = secret {
            record.secret = secret;
        }
    }
    codex.vault = Some(wrapper);

    Ok(())
}

/// Validates plaintext records without modifying the codex.
pub(crate) fn validate_plaintext_records(codex: &file::Codex) -> Result<(), String> {
    for record in &codex.records {
        if !record.is_unencrypted {
            continue;
        }
        let mut candidate = record.clone();
        validation::validate_record_metadata(&mut candidate)
            .map_err(|e| format!("Invalid plaintext record '{}': {e}", record.alias))?;
        validation::normalize_plaintext_secret(&mut candidate)
            .map_err(|e| format!("Invalid plaintext record '{}': {e}", record.alias))?;
    }
    Ok(())
}

/// Encrypts every plaintext record under `key`. All records are validated and
/// encrypted in memory before the codex is modified.
pub(crate) fn encrypt_plaintext_records(
    codex: &mut file::Codex,
    key: &crypto::VaultKey,
) -> Result<usize, String> {
    let mut encrypted = Vec::new();
    for (index, record) in codex.records.iter().enumerate() {
        if !record.is_unencrypted {
            continue;
        }

        let mut candidate = record.clone();
        validation::validate_record_metadata(&mut candidate)
            .map_err(|e| format!("Invalid plaintext record '{}': {e}", record.alias))?;
        validation::normalize_plaintext_secret(&mut candidate)
            .map_err(|e| format!("Invalid plaintext record '{}': {e}", record.alias))?;

        let ciphertext = Zeroizing::new(
            crypto::encrypt_record(candidate.secret.as_str(), key, &record.alias).map_err(|e| {
                format!(
                    "Could not encrypt record '{}': {e}. Nothing was changed.",
                    record.alias
                )
            })?,
        );
        encrypted.push((index, ciphertext, candidate.algorithm));
    }

    let count = encrypted.len();
    for (index, secret, algorithm) in encrypted {
        let record = &mut codex.records[index];
        record.secret = secret;
        record.algorithm = algorithm;
        record.is_unencrypted = false;
    }

    Ok(count)
}

pub(crate) fn resolve_current_password(current: &PasswordArgs) -> Result<Password, String> {
    resolve_with_prompt(current, "Enter current password: ")
}

pub(crate) fn resolve_new_password(
    password: &Option<String>,
    password_file: &Option<PathBuf>,
) -> Result<Password, String> {
    if let Some(password) = password {
        return Ok(Zeroizing::new(password.clone()));
    }
    if let Some(path) = password_file {
        return input::read_password_file(path);
    }
    prompt_new_password()
}

fn prompt_new_password() -> Result<Password, String> {
    let first = rpassword::prompt_password("Enter new password: ")
        .map(Zeroizing::new)
        .map_err(|e| {
            format!(
                "Could not read new password from the terminal ({e}); \
                 use --new-password-file or run in a terminal."
            )
        })?;
    let confirmation = rpassword::prompt_password("Confirm new password: ")
        .map(Zeroizing::new)
        .map_err(|e| {
            format!(
                "Could not confirm new password from the terminal ({e}); \
                 use --new-password-file or run in a terminal."
            )
        })?;

    if first.as_str() != confirmation.as_str() {
        return Err("Passwords do not match.".to_string());
    }

    Ok(first)
}
