//! Master password changes.

use crate::crypto;
use crate::error::AppError;
use crate::file;
use crate::output;
use crate::vault::{self as keys, KeyMode};
use std::path::Path;
use zeroize::Zeroizing;

pub fn passwd(path: &Path, current: &Option<String>, new: &Option<String>) -> Result<(), AppError> {
    // Resolve the passwords before taking the lock so interactive prompts do
    // not block other processes.
    let current_password = keys::resolve_current_password(current)?;
    let new_password = match new {
        Some(password) => Zeroizing::new(password.clone()),
        None => keys::prompt_new_password()?,
    };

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

    // Only the wrapper changes; record ciphertexts stay untouched.
    codex.vault =
        Some(crypto::wrap_vault_key(new_password.as_str(), &key).map_err(|e| e.to_string())?);

    save_records_routine(path, &codex)?;

    output::stdout_line(format_args!("Master password updated."))?;
    Ok(())
}

fn save_records_routine(path: &Path, codex: &file::Codex) -> Result<(), String> {
    file::create_routine_backup(path).map_err(|e| format!("Could not create backup: {e}"))?;

    file::write_codex_atomic(path, codex).map_err(|e| format!("Could not save changes: {e}"))
}
