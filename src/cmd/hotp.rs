//! Generating HOTP codes: the counter is advanced atomically with the write.

use crate::args::OutputFormat;
use crate::crypto;
use crate::error::AppError;
use crate::file;
use crate::otp;
use crate::vault::{self, KeyMode};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

/// Best-effort pre-read: only encrypted records need a password. The locked
/// read below remains authoritative.
fn needs_password(path: &Path, alias: &str) -> bool {
    file::read_codex(path)
        .ok()
        .and_then(|codex| {
            codex
                .records
                .into_iter()
                .find(|record| record.alias == alias)
        })
        .is_some_and(|record| !record.is_unencrypted)
}

pub fn hotp(
    path: &Path,
    alias: &str,
    password: &Option<String>,
    format: &OutputFormat,
    quiet: bool,
) -> Result<(), AppError> {
    // Resolve the password before taking the lock so an interactive prompt
    // cannot block other processes. Plaintext HOTP records need no password.
    let pass = if needs_password(path, alias) {
        Some(vault::resolve_password(password)?)
    } else {
        None
    };

    let _lock = file::lock_codex(path)?;
    let mut codex = file::read_codex(path)?;

    let index = codex
        .records
        .iter()
        .position(|record| record.alias == alias)
        .ok_or_else(|| format!("No record for '{alias}' found."))?;

    if !codex.records[index].otp_type.is_hotp() {
        return Err(
            format!("Record '{alias}' is a TOTP record; use `hermes-otp ls {alias}`.").into(),
        );
    }

    let is_unencrypted = codex.records[index].is_unencrypted;
    let stored = codex.records[index].secret.clone();
    let record_alias = codex.records[index].alias.clone();
    let algorithm = codex.records[index].algorithm.clone();
    let digits = codex.records[index].digits;
    let counter = codex.records[index].counter;

    let secret = if is_unencrypted {
        Zeroizing::new(stored)
    } else {
        let key = vault::unlock(path, &mut codex, &pass, KeyMode::ExistingOnly, false)?
            .ok_or("No vault key available.")?;
        match crypto::decrypt_record(&stored, &key, &record_alias) {
            Ok(secret) => Zeroizing::new(secret),
            Err(crypto::CryptoError::Legacy) => {
                return Err(crypto::CryptoError::Legacy.to_string().into());
            }
            Err(_) => return Err("Incorrect password. Nothing was changed.".into()),
        }
    };

    let code = otp::generate_hotp(secret.as_str(), &algorithm, digits as u32, counter)
        .map_err(|e| format!("could not generate an HOTP code for '{alias}': {e}"))?;

    let next = counter
        .checked_add(1)
        .ok_or("HOTP counter exhausted; reset it with `update --counter`.")?;

    codex.records[index].counter = next;
    file::write_codex_atomic(path, &codex)?;

    match format {
        OutputFormat::Json => {
            let value = serde_json::json!({
                "alias": alias,
                "otp": code,
                "type": "hotp",
                "counter": counter,
                "next_counter": next,
            });
            let json = serde_json::to_string_pretty(&value)
                .map_err(|e| format!("serialization error: {e}"))?;
            let mut stdout = std::io::stdout();
            if let Err(e) = writeln!(stdout, "{json}")
                && e.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(e.to_string().into());
            }
        }
        OutputFormat::Table => {
            if quiet {
                println!("{code}");
            } else {
                println!("{code}");
                eprintln!("counter {counter} -> {next}");
            }
        }
    }

    Ok(())
}
