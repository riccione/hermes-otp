use crate::models::Record;
use crate::otp;
use std::io::Write;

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
    pub(crate) fn alias(&self) -> &str {
        &self.record.alias
    }

    /// Generates the current code for this row.
    pub(crate) fn otp(&self) -> Result<String, &str> {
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

    /// Renders the OTP cell of the row, falling back to an error marker.
    fn cell(&self) -> String {
        self.otp().unwrap_or_else(|_| OTP_ERROR_TEXT.to_string())
    }
}

/// Renders the countdown bar for `rem` seconds out of `period`.
fn progress_bar(rem: u64, period: u64, width: usize) -> String {
    let period = period.max(1);
    let safe_rem = rem.min(period) as usize;
    let filled = safe_rem * width / period as usize;
    let empty = width - filled;

    format!("[{0}{1}]", "#".repeat(filled), ".".repeat(empty))
}

pub(crate) fn print_table(rows: &[Row], is_single_alias: bool, quiet: bool) {
    if is_single_alias && rows.len() == 1 {
        let row = &rows[0];
        let otp = row.cell();
        if !quiet {
            let period = row.record.period as u64;
            let rem = otp::get_remaining_seconds(period);
            let bar = progress_bar(rem, period, 20);
            eprintln!("{0} {1: <3} remaining", bar, rem.to_string() + "s");
        }
        println!("{}", otp);
    } else {
        println!("{0: <15} | {1: <10} | {2: <4}", "Alias", "OTP", "Rem");
        println!("{:-<15}-|-{:-<10}-|-{:-<4}", "", "", "");
        for row in rows {
            let otp = row.cell();
            let period = row.record.period as u64;
            let rem = otp::get_remaining_seconds(period);
            let bar = if quiet {
                String::new()
            } else {
                progress_bar(rem, period, 20)
            };
            println!(
                "{0: <15} | {1: <10} | {2: <4} {3}",
                row.record.alias,
                otp,
                rem.to_string() + "s",
                bar
            );
        }
    }
}

fn row_to_json(row: &Row) -> serde_json::Value {
    let rem = otp::get_remaining_seconds(row.record.period as u64);

    let (otp, error) = match row.otp() {
        Ok(otp) => (otp, None),
        Err(e) => (OTP_ERROR_TEXT.to_string(), Some(e)),
    };

    let mut entry = serde_json::json!({
        "alias": row.record.alias,
        "otp": otp,
        "remaining_secs": rem,
        "is_encrypted": !row.record.is_unencrypted,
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
pub(crate) fn print_json(rows: &[Row], single: bool) -> Result<(), String> {
    let entries: Vec<serde_json::Value> = rows.iter().map(row_to_json).collect();

    let output = if single && entries.len() == 1 {
        entries[0].clone()
    } else {
        serde_json::Value::Array(entries)
    };

    let json =
        serde_json::to_string_pretty(&output).map_err(|e| format!("serialization error: {e}"))?;

    let mut stdout = std::io::stdout();
    if let Err(e) = writeln!(stdout, "{json}")
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(e.to_string());
    }

    Ok(())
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
