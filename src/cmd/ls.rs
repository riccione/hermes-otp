//! Listing and searching records, including table and JSON output.

use crate::args::{OutputFormat, PasswordArgs};
use crate::crypto;
use crate::error::AppError;
use crate::file;
use crate::render::{Row, failed_aliases, print_json, print_table};
use crate::ui::Table;
use crate::vault::{self, KeyMode};
use nucleo_matcher::{Config, Utf32Str};
use std::path::Path;
use zeroize::Zeroizing;

/// ASCII case-insensitive substring search without allocating.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();

    if needle.is_empty() {
        return true;
    }

    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

pub fn ls(
    path: &Path,
    alias_filter: &Option<String>,
    password: &PasswordArgs,
    format: &OutputFormat,
    quiet: bool,
    exact_match: bool,
    fuzzy: bool,
) -> Result<(), AppError> {
    // The lock only covers the read and the lazy v2->v3 migration. The live
    // UI below must not hold it while waiting for a keypress.
    let (codex, matched, key) = {
        let _lock = if path.exists() {
            Some(file::lock_codex(path)?)
        } else {
            None
        };

        let mut codex = file::read_codex(path)?;

        // Indices of the matching records, in display order.
        let matched: Vec<usize> = if let Some(filter) = alias_filter {
            if fuzzy {
                let mut matcher = nucleo_matcher::Matcher::new(Config::DEFAULT);

                let mut scored: Vec<(u32, usize)> = codex
                    .records
                    .iter()
                    .enumerate()
                    .filter_map(|(index, r)| {
                        let mut buf = Vec::new();
                        let haystack = Utf32Str::new(&r.alias, &mut buf);
                        let mut fbuf = Vec::new();
                        let needle = Utf32Str::new(filter, &mut fbuf);
                        matcher
                            .fuzzy_match(haystack, needle)
                            .map(|score| (score as u32, index))
                    })
                    .collect();

                scored.sort_by_key(|b| std::cmp::Reverse(b.0));
                scored.into_iter().map(|(_, index)| index).collect()
            } else if exact_match {
                // exact match is case-sensitive, like remove/rename/update
                codex
                    .records
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.alias == *filter)
                    .map(|(index, _)| index)
                    .collect()
            } else {
                // partial match is case-insensitive
                let filter_lower = filter.to_lowercase();
                let filter_is_ascii = filter.is_ascii();
                codex
                    .records
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        if filter_is_ascii && r.alias.is_ascii() {
                            contains_ignore_ascii_case(&r.alias, filter)
                        } else {
                            r.alias.to_lowercase().contains(&filter_lower)
                        }
                    })
                    .map(|(index, _)| index)
                    .collect()
            }
        } else {
            (0..codex.records.len()).collect()
        };

        if matched.is_empty() {
            return Err(if let Some(filter) = alias_filter {
                if exact_match {
                    format!("No record found with exact alias '{}'", filter)
                } else {
                    format!("No records found matching '{}'", filter)
                }
            } else {
                "No records found".into()
            }
            .into());
        }

        // The legacy v1 format was removed: fail before rendering instead of
        // silently producing an empty or partial table.
        let legacy: Vec<&str> = matched
            .iter()
            .map(|&index| &codex.records[index])
            .filter(|record| {
                !record.is_unencrypted
                    && !crypto::is_v2(&record.secret)
                    && !crypto::is_v3(&record.secret)
            })
            .map(|record| record.alias.as_str())
            .collect();

        if !legacy.is_empty() {
            return Err(AppError::from(format!(
                "legacy v1 record(s) are no longer supported: {}. \
                 Run hermes-otp 0.8.x to migrate them first.",
                legacy.join(", ")
            )));
        }

        // HOTP rows are listed without a code, so their secrets are never
        // needed here (and `ls` must not advance their counters).
        let needs_password = matched.iter().any(|&index| {
            let record = &codex.records[index];
            !record.is_unencrypted && !record.otp_type.is_hotp()
        });

        let pass = needs_password
            .then(|| vault::resolve_password(password))
            .transpose()?;

        // Argon2 runs once here, when the vault key is unwrapped (or a v2
        // vault is migrated); the records themselves only need fast XChaCha20.
        let key = if needs_password {
            vault::unlock(path, &mut codex, &pass, KeyMode::ExistingOnly, quiet)?
        } else {
            None
        };

        (codex, matched, key)
    };

    // Decrypt each matched record exactly once. This keeps decryption out of
    // the render and live-redraw paths.
    let mut plaintext: Vec<Option<Zeroizing<String>>> = Vec::with_capacity(matched.len());
    let mut decrypt_errors: Vec<Option<String>> = Vec::with_capacity(matched.len());

    for &index in &matched {
        let record = &codex.records[index];

        if record.otp_type.is_hotp() {
            plaintext.push(None);
            decrypt_errors.push(None);
            continue;
        }

        if record.is_unencrypted {
            plaintext.push(Some(Zeroizing::new(record.secret.clone())));
            decrypt_errors.push(None);
            continue;
        }

        match key.as_ref() {
            Some(key) => match crypto::decrypt_record(&record.secret, key, &record.alias) {
                Ok(secret) => {
                    plaintext.push(Some(secret));
                    decrypt_errors.push(None);
                }
                Err(e) => {
                    plaintext.push(None);
                    decrypt_errors.push(Some(e.to_string()));
                }
            },
            None => {
                plaintext.push(None);
                decrypt_errors.push(Some("vault key unavailable".to_string()));
            }
        }
    }

    let rows: Vec<Row> = matched
        .iter()
        .enumerate()
        .map(|(position, &index)| {
            Row::new(
                &codex.records[index],
                plaintext[position].as_ref().map(|secret| secret.as_str()),
                decrypt_errors[position].as_deref(),
            )
        })
        .collect();

    let failed: Vec<&str> = match format {
        OutputFormat::Json => {
            let otps: Vec<Result<String, &str>> = rows.iter().map(Row::otp).collect();
            let failed = failed_aliases(&rows, &otps);
            if let Err(error) = print_json(&rows, &otps, alias_filter.is_some())
                && !error.is_broken_pipe()
            {
                return Err(error);
            }
            failed
        }
        OutputFormat::Table => {
            if quiet {
                let otps: Vec<Result<String, &str>> = rows.iter().map(Row::otp).collect();
                let failed = failed_aliases(&rows, &otps);
                if let Err(error) = print_table(&rows, &otps, alias_filter.is_some(), quiet)
                    && !error.is_broken_pipe()
                {
                    return Err(error);
                }
                failed
            } else {
                Table::new(&rows, alias_filter.is_some()).render()?
            }
        }
    };

    if !failed.is_empty() {
        let aliases = failed.join(", ");
        let total = rows.len();

        return if failed.len() == total {
            Err(AppError::from(format!(
                "could not produce a code for {failed_len} record(s) \
                 (wrong password, corrupt secret, or unsupported parameters): {aliases}",
                failed_len = failed.len()
            )))
        } else {
            Err(AppError::partial(format!(
                "{failed_len} of {total} records failed \
                 (wrong password, corrupt secret, or unsupported parameters): {aliases}",
                failed_len = failed.len()
            )))
        };
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::contains_ignore_ascii_case;

    #[test]
    fn ascii_substring_match_is_case_insensitive() {
        assert!(contains_ignore_ascii_case("GitHub", "hub"));
        assert!(contains_ignore_ascii_case("GitHub", "GITHUB"));
        assert!(contains_ignore_ascii_case("GitHub", ""));
        assert!(!contains_ignore_ascii_case("GitHub", "gitlab"));
        assert!(!contains_ignore_ascii_case("ab", "abc"));
    }
}
