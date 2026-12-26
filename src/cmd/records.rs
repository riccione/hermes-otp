//! Mutating existing records: update, rename, and remove.

use crate::args::PasswordArgs;
use crate::crypto;
use crate::error::AppError;
use crate::file;
use crate::otp;
use crate::output;
use crate::vault::{self, KeyMode};
use std::path::Path;
use zeroize::Zeroizing;

fn locate_update_target(
    codex: &file::Codex,
    alias: &str,
    counter: Option<u64>,
) -> Result<usize, AppError> {
    let index = codex
        .records
        .iter()
        .position(|r| r.alias == *alias)
        .ok_or_else(|| format!("No record for '{alias}' found."))?;

    if counter.is_some() && !codex.records[index].otp_type.is_hotp() {
        return Err(format!(
            "Record '{alias}' is a TOTP record; only HOTP records have a counter."
        )
        .into());
    }

    Ok(index)
}

pub fn update_code(
    path: &Path,
    alias: &str,
    new_code: Option<&str>,
    counter: Option<u64>,
    password: &PasswordArgs,
) -> Result<(), AppError> {
    let clean_code = new_code.map(otp::normalize_secret).transpose()?;
    let mut pass: Option<vault::Password> = None;

    for attempt in 0..2 {
        // Preflight without the lock so we only resolve/prompt for a password
        // when the update actually needs one.
        let preflight = file::read_codex(path)?;
        let index = locate_update_target(&preflight, alias, counter)?;
        let needs_password = clean_code.is_some() || !preflight.records[index].is_unencrypted;
        if needs_password && pass.is_none() {
            pass = Some(vault::resolve_password(password)?);
        }

        let lock = file::lock_codex(path)?;
        let mut codex = file::read_codex(path)?;
        let index = locate_update_target(&codex, alias, counter)?;
        let target_is_encrypted = !codex.records[index].is_unencrypted;
        let needs_password = clean_code.is_some() || target_is_encrypted;

        if needs_password && pass.is_none() {
            // The vault changed between preflight and lock; retry outside the
            // lock so any prompt still cannot block other processes.
            drop(lock);
            if attempt == 1 {
                return Err("Codex changed while reading the password; retry.".into());
            }
            continue;
        }

        let mut key = None;
        if target_is_encrypted {
            let unlocked = vault::unlock(path, &mut codex, &pass, KeyMode::ExistingOnly, false)?
                .ok_or("No vault key available.")?;
            crypto::decrypt_record(
                &codex.records[index].secret,
                &unlocked,
                &codex.records[index].alias,
            )
            .map_err(|e| match e {
                crypto::CryptoError::Legacy => e.to_string(),
                _ => "Incorrect password. Nothing was changed.".to_string(),
            })?;
            key = Some(unlocked);
        }

        if let Some(counter) = counter {
            codex.records[index].counter = counter;
        }

        if let Some(clean_code) = &clean_code {
            // A plaintext record needs a vault key too: existing plaintext
            // records are upgraded to ciphertext, so create the key if the
            // vault has none.
            let key = match key {
                Some(key) => key,
                None => vault::unlock(path, &mut codex, &pass, KeyMode::CreateIfMissing, false)?
                    .ok_or("No vault key available.")?,
            };
            let secret = crypto::encrypt_record(clean_code.as_str(), &key, alias)
                .map_err(|e| e.to_string())?;

            let record = &mut codex.records[index];
            record.secret = Zeroizing::new(secret);
            record.is_unencrypted = false;
        }

        file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;
        file::write_codex_atomic(path, &codex)?;

        output::stdout_line(format_args!("Record for '{alias}' successfully updated."))?;
        return Ok(());
    }

    Err("Codex changed while reading the password; retry.".into())
}

pub fn remove(path: &Path, alias: &str) -> Result<(), AppError> {
    let _lock = file::lock_codex(path)?;

    let mut codex = file::read_codex(path)?;
    let original_len = codex.records.len();

    codex.records.retain(|r| r.alias != alias);

    if codex.records.len() == original_len {
        return Err(format!("No record for '{alias}' found").into());
    }

    file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;
    file::write_codex_atomic(path, &codex)?;

    output::stdout_line(format_args!("Record for {alias} removed."))?;
    Ok(())
}

pub fn rename(
    path: &Path,
    old_alias: &str,
    new_alias: &str,
    password: &PasswordArgs,
) -> Result<(), AppError> {
    let _lock = file::lock_codex(path)?;

    // read the file
    let mut codex = file::read_codex(path)?;

    if codex.records.iter().any(|record| record.alias == new_alias) {
        return Err(format!("Alias '{new_alias}' already exists.").into());
    }

    let index = codex
        .records
        .iter()
        .position(|record| record.alias == old_alias)
        .ok_or_else(|| format!("Alias '{}' not found.", old_alias))?;

    // Encrypted records are bound to their alias, so the ciphertext has to be
    // re-encrypted under the new name.
    if !codex.records[index].is_unencrypted {
        let pass = vault::resolve_password(password)?;
        let key = vault::unlock(path, &mut codex, &Some(pass), KeyMode::ExistingOnly, false)?
            .ok_or("No vault key available.")?;
        let plaintext = crypto::decrypt_record(
            &codex.records[index].secret,
            &key,
            &codex.records[index].alias,
        )
        .map_err(|_| "Incorrect password. Nothing was changed.".to_string())?;

        codex.records[index].secret = Zeroizing::new(
            crypto::encrypt_record(plaintext.as_str(), &key, new_alias)
                .map_err(|e| e.to_string())?,
        );
    }

    codex.records[index].alias = new_alias.to_string();

    file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;

    file::write_codex_atomic(path, &codex)?;

    output::stdout_line(format_args!(
        "Successfully renamed '{}' to '{}'",
        old_alias, new_alias
    ))?;
    Ok(())
}
