//! Mutating existing records: update, rename, and remove.

use crate::crypto;
use crate::file;
use crate::otp;
use crate::vault::{self, KeyMode};
use std::path::Path;

pub fn update_code(
    path: &Path,
    alias: &str,
    new_code: &str,
    is_unencrypt: &bool,
    password: &Option<String>,
) -> Result<(), String> {
    let clean_code = otp::normalize_secret(new_code)?;

    let _lock = file::lock_codex(path)?;

    // Locate the record first: we need to know whether it is encrypted.
    let mut codex = file::read_codex(path)?;
    let index = codex
        .records
        .iter()
        .position(|r| r.alias == *alias)
        .ok_or_else(|| format!("No record for '{alias}' found."))?;

    let target_is_encrypted = !codex.records[index].is_unencrypted;

    // The master password is needed to prove access whenever the record is
    // encrypted, even if the replacement will be stored in plaintext (-u).
    let need_password = target_is_encrypted || !*is_unencrypt;
    let pass = need_password
        .then(|| vault::resolve_password(password))
        .transpose()?;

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

    let secret = if *is_unencrypt {
        clean_code
    } else {
        let key = match key {
            Some(key) => key,
            None => vault::unlock(path, &mut codex, &pass, KeyMode::CreateIfMissing, false)?
                .ok_or("No vault key available.")?,
        };
        crypto::encrypt_record(&clean_code, &key, alias).map_err(|e| e.to_string())?
    };

    let record = &mut codex.records[index];
    record.secret = secret;
    record.is_unencrypted = *is_unencrypt;

    file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;
    file::write_codex_atomic(path, &codex)?;

    println!("Record for '{alias}' successfully updated.");
    Ok(())
}

pub fn remove(path: &Path, alias: &str) -> Result<(), String> {
    let _lock = file::lock_codex(path)?;

    let mut codex = file::read_codex(path)?;
    let original_len = codex.records.len();

    codex.records.retain(|r| r.alias != alias);

    if codex.records.len() == original_len {
        return Err(format!("No record for '{alias}' found"));
    }

    file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;
    file::write_codex_atomic(path, &codex)?;

    println!("Record for {alias} removed.");
    Ok(())
}

pub fn rename(
    path: &Path,
    old_alias: &str,
    new_alias: &str,
    password: &Option<String>,
) -> Result<(), String> {
    let _lock = file::lock_codex(path)?;

    // read the file
    let mut codex = file::read_codex(path)?;

    if codex.records.iter().any(|record| record.alias == new_alias) {
        return Err(format!("Alias '{new_alias}' already exists."));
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

        codex.records[index].secret =
            crypto::encrypt_record(&plaintext, &key, new_alias).map_err(|e| e.to_string())?;
    }

    codex.records[index].alias = new_alias.to_string();

    file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;

    file::write_codex_atomic(path, &codex)?;

    println!("Successfully renamed '{}' to '{}'", old_alias, new_alias);
    Ok(())
}
