//! Creating records: direct secrets, otpauth URIs, and batch imports.

use crate::args::PasswordArgs;
use crate::crypto;
use crate::error::AppError;
use crate::file;
use crate::models::{OtpType, Record};
use crate::otp;
use crate::otpauth;
use crate::output;
use crate::vault::{self, KeyMode};
use std::collections::HashSet;
use std::path::Path;
use zeroize::Zeroizing;

/* Validate code - check if it is a valid base32
* Here I beleive it is necessary to add some explanation for base32 and TOTP.
* Overtime I forgot what it does and my code comments are not good :/
* This is how it works:
* 1. user enters username and password on website
* 2. website asks for second factor (TOTP)
* 3. TOTP app generates 6-digit (usually) code based on the secret key and current time using
*    SHA1 (usually):
*   - Secret key (code) is base32 encoded
*   - base32 should be valid
*   - base32 based on RFC 4648 https://datatracker.ietf.org/doc/html/rfc4648
*   - it uses alphabet of 32 digits: A-Z, 2-7
*   - in some cases padding (=) used - the length of the string % 8 (every 5 bits to 8 bit
*   output)
*   - correct base32 encoded string should decode without errors
* 4. users enters the TOTP code into the website
* 5. website verifies the code using the same secret key and TOTP generation algorithm (SHA1)
* 6. success or fail
*
* The issue #3 was related to BASE32 method from data-encoding crate.
* BASE32 has auto padding
* BASE32_NOPAD - no padding
* I did test code and notice that some codes produce errors - Invalid length with BASE32,
* switching to BASE32_NOPAD fixed the issue.
* It is interesting, I tried 2 crates: base32 and data-encoding.
* base32 produces same results with padding set to true/false?!
* data-encoding - different results.
* I stick for now with data-encoding only because it more popular.
*/
#[allow(clippy::too_many_arguments)]
pub fn add(
    path: &Path,
    alias: &str,
    code: &str,
    algorithm: &str,
    digits: u32,
    period: u32,
    otp_type: OtpType,
    counter: u64,
    password: &PasswordArgs,
) -> Result<(), AppError> {
    let clean_code = otp::normalize_secret(code)?;

    // reject parameters the generator could not honor
    if otp_type.is_hotp() {
        otp::validate_algorithm_digits(algorithm, digits)?;
    } else {
        otp::validate_params(algorithm, digits, period)?;
    }

    // Resolve the password before taking the lock so an interactive prompt
    // cannot block other processes.
    let pass = Some(vault::resolve_password(password)?);

    file::ensure_dir_exists(path).map_err(|e| e.to_string())?;
    let _lock = file::lock_codex(path)?;

    let existed = path.exists();
    let mut codex = if existed {
        file::read_codex(path)?
    } else {
        file::Codex::default()
    };

    if codex.records.iter().any(|r| r.alias == *alias) {
        return Err(format!("Alias '{alias}' already exists.").into());
    }

    let key = vault::unlock(path, &mut codex, &pass, KeyMode::CreateIfMissing, false)?
        .ok_or("No vault key available.")?;
    let secret =
        crypto::encrypt_record(clean_code.as_str(), &key, alias).map_err(|e| e.to_string())?;

    codex.records.push(
        Record::new(
            alias.to_string(),
            secret,
            false,
            algorithm.to_string(),
            digits as u8,
            period,
        )
        .with_otp(otp_type, counter),
    );

    if existed {
        file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;
    }

    file::write_codex_atomic(path, &codex)?;

    output::stdout_line(format_args!("Record saved."))?;

    if otp_type.is_hotp() {
        // HOTP generation advances the counter, so only the dedicated command
        // prints a code.
        output::stdout_line(format_args!(
            "Run `hermes-otp hotp {alias}` to generate a code."
        ))?;
    } else {
        match otp::generate_otp(clean_code.as_str(), algorithm, digits, period as u64) {
            Ok(code) => output::stdout_line(format_args!("{code}"))?,
            Err(_) => output::stdout_line(format_args!("Error: failed to generate OTP"))?,
        }
    }

    Ok(())
}

pub fn add_from_otpauth(path: &Path, uri: &str, password: &PasswordArgs) -> Result<(), AppError> {
    let parsed = otpauth::parse(uri)?;
    let alias = parsed.alias.clone();

    let pass = Some(vault::resolve_password(password)?);

    file::ensure_dir_exists(path).map_err(|e| e.to_string())?;
    let _lock = file::lock_codex(path)?;

    let existed = path.exists();
    let mut codex = if existed {
        file::read_codex(path)?
    } else {
        file::Codex::default()
    };

    if codex.records.iter().any(|r| r.alias == alias) {
        return Err(format!("Alias '{alias}' already exists.").into());
    }

    let key = vault::unlock(path, &mut codex, &pass, KeyMode::CreateIfMissing, false)?
        .ok_or("No vault key available.")?;
    let secret = Zeroizing::new(
        crypto::encrypt_record(parsed.secret.as_str(), &key, &alias).map_err(|e| e.to_string())?,
    );

    codex.records.push(Record {
        alias: alias.clone(),
        secret,
        is_unencrypted: false,
        algorithm: parsed.algorithm,
        digits: parsed.digits,
        period: parsed.period,
        otp_type: parsed.otp_type,
        counter: parsed.counter,
        created_at: parsed.created_at,
    });

    if existed {
        file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;
    }

    file::write_codex_atomic(path, &codex)?;

    output::stdout_line(format_args!("Record saved: {alias}"))?;
    Ok(())
}

pub fn add_batch(path: &Path, file_path: &str, password: &PasswordArgs) -> Result<(), AppError> {
    let parsed_records = otpauth::parse_batch(file_path)?;

    let mut seen = HashSet::with_capacity(parsed_records.len());
    let mut reported = HashSet::new();
    let mut duplicates = Vec::new();
    for parsed in &parsed_records {
        if !seen.insert(parsed.alias.as_str()) && reported.insert(parsed.alias.as_str()) {
            duplicates.push(parsed.alias.as_str());
        }
    }
    if !duplicates.is_empty() {
        return Err(format!(
            "Duplicate aliases in batch file: {}. Aborting batch.",
            duplicates.join(", ")
        )
        .into());
    }

    let count = parsed_records.len();

    let pass = Some(vault::resolve_password(password)?);

    file::ensure_dir_exists(path).map_err(|e| e.to_string())?;
    let _lock = file::lock_codex(path)?;

    let existed = path.exists();
    let mut codex = if existed {
        file::read_codex(path)?
    } else {
        file::Codex::default()
    };

    for parsed in &parsed_records {
        if codex.records.iter().any(|r| r.alias == parsed.alias) {
            return Err(format!("Alias '{}' already exists. Aborting batch.", parsed.alias).into());
        }
    }

    let key = vault::unlock(path, &mut codex, &pass, KeyMode::CreateIfMissing, false)?
        .ok_or("No vault key available.")?;

    for parsed in parsed_records {
        let secret = Zeroizing::new(
            crypto::encrypt_record(parsed.secret.as_str(), &key, &parsed.alias)
                .map_err(|e| e.to_string())?,
        );

        codex.records.push(Record {
            alias: parsed.alias,
            secret,
            is_unencrypted: false,
            algorithm: parsed.algorithm,
            digits: parsed.digits,
            period: parsed.period,
            otp_type: parsed.otp_type,
            counter: parsed.counter,
            created_at: parsed.created_at,
        });
    }

    if existed {
        file::create_routine_backup(path).map_err(|e| format!("Warning: Backup failed: {}", e))?;
    }

    file::write_codex_atomic(path, &codex)?;

    output::stdout_line(format_args!("Successfully imported {count} records."))?;
    Ok(())
}
