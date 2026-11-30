//! Vault key unlocking, password resolution, and v2 -> v3 migration.

use crate::crypto;
use crate::file;
use std::path::Path;
use zeroize::Zeroizing;

/// A resolved password kept in memory only for the duration of the command.
pub(crate) type Password = Zeroizing<String>;

pub(crate) fn resolve_password(password: &Option<String>) -> Result<Password, String> {
    password
        .as_deref()
        .map(|password| Zeroizing::new(password.to_string()))
        .or_else(|| {
            std::env::var("HERMES_OTP_PASSWORD")
                .ok()
                .map(Zeroizing::new)
        })
        .map(Ok)
        .unwrap_or_else(|| {
            rpassword::prompt_password("Enter password: ")
                .map(Zeroizing::new)
                .map_err(|e| format!("TTY error: {e}"))
        })
}

fn resolve_vault_password(password: &Option<Password>) -> Result<Password, String> {
    match password {
        Some(password) => Ok(Zeroizing::new(password.as_str().to_string())),
        None => resolve_password(&None),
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
                let key = crypto::generate_vault_key().map_err(|e| e.as_str().to_string())?;
                let wrapper = crypto::wrap_vault_key(pass.as_str(), &key)
                    .map_err(|e| e.as_str().to_string())?;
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
            return Err(crypto::CryptoError::Legacy.as_str().to_string());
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

    let key = crypto::generate_vault_key().map_err(|e| e.as_str().to_string())?;

    for (index, secret) in plaintext {
        let alias = codex.records[index].alias.clone();
        codex.records[index].secret =
            crypto::encrypt_record(&secret, &key, &alias).map_err(|e| e.as_str().to_string())?;
    }

    codex.vault =
        Some(crypto::wrap_vault_key(pass.as_str(), &key).map_err(|e| e.as_str().to_string())?);

    let backup = file::backup_pre_v3(path).map_err(|e| format!("backup failed: {e}"))?;
    file::write_codex_atomic(path, codex)?;

    if !quiet {
        match backup {
            Some(backup) => eprintln!(
                "Migrated records to the vault format; backup at {}",
                backup.display()
            ),
            None => eprintln!("Migrated records to the vault format."),
        }
    }

    Ok(Some(key))
}

pub(crate) fn resolve_current_password(current: &Option<String>) -> Result<Password, String> {
    current
        .as_deref()
        .map(|password| Zeroizing::new(password.to_string()))
        .or_else(|| {
            std::env::var("HERMES_OTP_PASSWORD")
                .ok()
                .map(Zeroizing::new)
        })
        .map(Ok)
        .unwrap_or_else(|| {
            rpassword::prompt_password("Enter current password: ")
                .map(Zeroizing::new)
                .map_err(|e| format!("TTY error: {e}"))
        })
}

pub(crate) fn prompt_new_password() -> Result<Password, String> {
    let first = rpassword::prompt_password("Enter new password: ")
        .map(Zeroizing::new)
        .map_err(|e| format!("TTY error: {e}"))?;
    let confirmation = rpassword::prompt_password("Confirm new password: ")
        .map(Zeroizing::new)
        .map_err(|e| format!("TTY error: {e}"))?;

    if first.as_str() != confirmation.as_str() {
        return Err("Passwords do not match.".to_string());
    }

    Ok(first)
}
