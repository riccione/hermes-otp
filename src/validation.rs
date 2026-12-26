//! Shared validation for OTP record metadata and plaintext secrets.

use crate::models::Record;
use crate::otp;

/// Validates OTP parameters and canonicalizes the algorithm name.
pub(crate) fn validate_record_metadata(record: &mut Record) -> Result<(), String> {
    otp::validate_algorithm_digits(&record.algorithm, record.digits as u32)
        .and_then(|()| otp::validate_period(record.period))?;
    record.algorithm = record.algorithm.to_ascii_lowercase();
    Ok(())
}

/// Validates and normalizes a plaintext Base32 secret.
pub(crate) fn normalize_plaintext_secret(record: &mut Record) -> Result<(), String> {
    record.secret = otp::normalize_secret(&record.secret)?;
    Ok(())
}
