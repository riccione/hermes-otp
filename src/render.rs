//! Non-interactive rendering: rows, tables, and JSON.

use crate::error::AppError;
use crate::models::Record;
use crate::otp;
use crate::output;
use std::fmt;
use std::fmt::Write as _;

/// Marker returned by [`Row::otp`] for HOTP rows, which are advanced by the
/// dedicated `hotp` command instead of being rendered here.
const HOTP_NO_CODE: &str = "HOTP";

// Shown in place of the code when a record cannot be decrypted or the secret
// is not valid base32.
const OTP_ERROR_TEXT: &str = "Error Invalid secret or decryption failed";

/// A matched record together with its decrypted secret, or a failure reason.
pub(crate) struct Row<'a> {
    record: &'a Record,
    secret: Option<&'a str>,
    error: Option<&'a str>,
}

impl<'a> Row<'a> {
    pub(crate) fn new(record: &'a Record, secret: Option<&'a str>, error: Option<&'a str>) -> Self {
        Self {
            record,
            secret,
            error,
        }
    }

    /// Alias of this row, used when reporting failed records.
    pub(crate) fn alias(&self) -> &'a str {
        self.record.alias.as_str()
    }

    pub(crate) fn is_hotp(&self) -> bool {
        self.record.otp_type.is_hotp()
    }

    /// The counter stored on the record. `ls` never advances it.
    pub(crate) fn counter(&self) -> u64 {
        self.record.counter
    }

    /// Generates the current code for this row.
    pub(crate) fn otp(&self) -> Result<String, &str> {
        if self.is_hotp() {
            return Err(HOTP_NO_CODE);
        }

        match (self.secret, self.error) {
            (Some(secret), _) => otp::generate_otp(
                secret,
                &self.record.algorithm,
                self.record.digits as u32,
                self.record.period as u64,
            )
            .map_err(|e| e.as_str()),
            (None, Some(error)) => Err(error),
            (None, None) => Err(OTP_ERROR_TEXT),
        }
    }
}

/// Renders a computed OTP result, falling back to the error marker.
fn cell<'a>(otp: &'a Result<String, &str>) -> &'a str {
    otp.as_ref().map(String::as_str).unwrap_or(OTP_ERROR_TEXT)
}

/// Renders the countdown bar for `rem` seconds out of `period`.
fn progress_bar(rem: u64, period: u64, width: usize) -> String {
    let period = period.max(1);
    let safe_rem = rem.min(period) as usize;
    let filled = safe_rem * width / period as usize;
    let empty = width - filled;

    format!("[{0}{1}]", "#".repeat(filled), ".".repeat(empty))
}

/// Appends a formatted line to a `String`. Writing to a `String` cannot fail.
fn push_line(out: &mut String, args: fmt::Arguments<'_>) {
    writeln!(out, "{args}").expect("writing to a String cannot fail");
}

pub(crate) fn print_table(
    rows: &[Row],
    otps: &[Result<String, &str>],
    is_single_alias: bool,
    quiet: bool,
) -> Result<(), AppError> {
    debug_assert_eq!(rows.len(), otps.len());

    let mut out = String::new();

    if is_single_alias && rows.len() == 1 {
        let row = &rows[0];
        if row.is_hotp() {
            push_line(&mut out, format_args!("HOTP #{}", row.counter()));
        } else {
            let otp = cell(&otps[0]);
            if !quiet {
                let period = row.record.period as u64;
                let rem = otp::get_remaining_seconds(period);
                let bar = progress_bar(rem, period, 20);
                output::status_line(format_args!(
                    "{0} {1: <3} remaining",
                    bar,
                    rem.to_string() + "s"
                ));
            }
            push_line(&mut out, format_args!("{otp}"));
        }
    } else {
        push_line(
            &mut out,
            format_args!("{0: <15} | {1: <10} | {2: <4}", "Alias", "OTP", "Rem"),
        );
        push_line(
            &mut out,
            format_args!("{:-<15}-|-{:-<10}-|-{:-<4}", "", "", ""),
        );
        for (row, otp) in rows.iter().zip(otps) {
            if row.is_hotp() {
                push_line(
                    &mut out,
                    format_args!(
                        "{0: <15} | {1: <10} | {2: <4}",
                        row.record.alias,
                        "HOTP",
                        format!("#{}", row.counter())
                    ),
                );
                continue;
            }

            let otp = cell(otp);
            let period = row.record.period as u64;
            let rem = otp::get_remaining_seconds(period);
            let bar = if quiet {
                String::new()
            } else {
                progress_bar(rem, period, 20)
            };
            push_line(
                &mut out,
                format_args!(
                    "{0: <15} | {1: <10} | {2: <4} {3}",
                    row.record.alias,
                    otp,
                    rem.to_string() + "s",
                    bar
                ),
            );
        }
    }

    output::stdout_bytes(out.as_bytes())
}

fn row_to_json(row: &Row, otp: &Result<String, &str>) -> serde_json::Value {
    let is_encrypted = !row.record.is_unencrypted;

    if row.is_hotp() {
        return serde_json::json!({
            "alias": row.record.alias,
            "otp": serde_json::Value::Null,
            "type": "hotp",
            "counter": row.counter(),
            "is_encrypted": is_encrypted,
            "created_at": row.record.created_at
        });
    }

    let rem = otp::get_remaining_seconds(row.record.period as u64);

    let (otp, error) = match otp {
        Ok(otp) => (otp.as_str(), None),
        Err(e) => (OTP_ERROR_TEXT, Some(*e)),
    };

    let mut entry = serde_json::json!({
        "alias": row.record.alias,
        "otp": otp,
        "type": row.record.otp_type.as_str(),
        "remaining_secs": rem,
        "is_encrypted": is_encrypted,
        "created_at": row.record.created_at
    });

    // only present on failures, so successful entries stay unchanged
    if let Some(message) = error {
        entry["error"] = serde_json::Value::String(message.to_string());
    }

    entry
}

/// Prints rows as JSON. A single alias that matches exactly one record is
/// printed as an object, so `jq .otp` works without indexing.
pub(crate) fn print_json(
    rows: &[Row],
    otps: &[Result<String, &str>],
    single: bool,
) -> Result<(), AppError> {
    debug_assert_eq!(rows.len(), otps.len());

    let entries: Vec<serde_json::Value> = rows
        .iter()
        .zip(otps)
        .map(|(row, otp)| row_to_json(row, otp))
        .collect();

    let output = if single && entries.len() == 1 {
        entries[0].clone()
    } else {
        serde_json::Value::Array(entries)
    };

    let mut json = serde_json::to_string_pretty(&output)
        .map_err(|e| AppError::from(format!("serialization error: {e}")))?;
    json.push('\n');

    output::stdout_bytes(json.as_bytes())
}

/// Aliases whose OTP computation failed, in record order.
pub(crate) fn failed_aliases<'a>(rows: &[Row<'a>], otps: &[Result<String, &str>]) -> Vec<&'a str> {
    rows.iter()
        .zip(otps)
        .filter(|(row, otp)| !row.is_hotp() && otp.is_err())
        .map(|(row, _)| row.alias())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::progress_bar;

    #[test]
    fn bar_fills_against_the_record_period() {
        // 30 second period
        assert_eq!(progress_bar(30, 30, 20), format!("[{}]", "#".repeat(20)));
        assert_eq!(progress_bar(0, 30, 20), format!("[{}]", ".".repeat(20)));

        // 60 second period: half way is half the bar, not a full one
        assert_eq!(progress_bar(60, 60, 20), format!("[{}]", "#".repeat(20)));
        assert_eq!(
            progress_bar(30, 60, 20),
            format!("[{}]", "#".repeat(10) + &".".repeat(10))
        );
        assert_eq!(progress_bar(0, 60, 20), format!("[{}]", ".".repeat(20)));
    }

    #[test]
    fn bar_does_not_divide_by_zero() {
        assert_eq!(progress_bar(0, 0, 20), format!("[{}]", ".".repeat(20)));
    }
}
