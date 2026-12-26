//! Master password changes.

use crate::args::PasswordArgs;
use crate::error::AppError;
use crate::file;
use crate::output;
use crate::vault::{self as keys, KeyMode};
use std::path::{Path, PathBuf};

pub fn encrypt(path: &Path, password: &PasswordArgs) -> Result<(), AppError> {
    let preflight = file::read_codex(path)?;
    if !preflight.records.iter().any(|record| record.is_unencrypted) {
        output::stdout_line(format_args!("No plaintext records to encrypt."))?;
        return Ok(());
    }

    let pass = Some(keys::resolve_password(password)?);
    let _lock = file::lock_codex(path)?;
    let mut codex = file::read_codex(path)?;

    if !codex.records.iter().any(|record| record.is_unencrypted) {
        output::stdout_line(format_args!("No plaintext records to encrypt."))?;
        return Ok(());
    }

    keys::validate_plaintext_records(&codex)?;
    let key = keys::unlock(path, &mut codex, &pass, KeyMode::CreateIfMissing, false)?
        .ok_or("No vault key available.")?;
    let count = keys::encrypt_plaintext_records(&mut codex, &key)?;

    save_records_routine(path, &codex)?;

    output::stdout_line(format_args!("Encrypted {count} plaintext record(s)."))?;
    Ok(())
}

pub fn passwd(
    path: &Path,
    current: &PasswordArgs,
    new: &Option<String>,
    new_file: &Option<PathBuf>,
) -> Result<(), AppError> {
    // Resolve the passwords before taking the lock so interactive prompts do
    // not block other processes.
    let current_password = keys::resolve_current_password(current)?;
    let new_password = keys::resolve_new_password(new, new_file)?;

    let _lock = file::lock_codex(path)?;
    let mut codex = file::read_codex(path)?;

    if codex.vault.is_none() && codex.records.iter().all(|record| record.is_unencrypted) {
        return Err("No encrypted records in this vault. Nothing to change.".into());
    }

    let key = keys::unlock(
        path,
        &mut codex,
        &Some(current_password),
        KeyMode::ExistingOnly,
        false,
    )?
    .ok_or("No vault key available.")?;

    keys::rotate_key(&mut codex, &key, new_password.as_str())?;

    save_records_routine(path, &codex)?;

    output::stdout_line(format_args!("Master password updated."))?;
    Ok(())
}

fn save_records_routine(path: &Path, codex: &file::Codex) -> Result<(), String> {
    file::create_routine_backup(path).map_err(|e| format!("Could not create backup: {e}"))?;

    file::write_codex_atomic(path, codex).map_err(|e| format!("Could not save changes: {e}"))
}
