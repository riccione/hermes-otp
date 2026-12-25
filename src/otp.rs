use data_encoding::BASE32_NOPAD;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use totp_lite::{Sha1, Sha256, Sha512, totp_custom};
use zeroize::Zeroizing;

/// Digit counts accepted by the RFC 4226 / 6238 implementations in the wild.
const MIN_DIGITS: u32 = 6;
const MAX_DIGITS: u32 = 8;
/// Longest accepted time step, in seconds.
const MAX_PERIOD: u32 = 300;

#[derive(Debug)]
pub enum OtpError {
    InvalidBase32,
    SystemTimeError,
    UnsupportedAlgorithm,
    InvalidDigits,
    InvalidPeriod,
}

impl OtpError {
    pub fn as_str(&self) -> &'static str {
        match self {
            OtpError::InvalidBase32 => "invalid base32 secret",
            OtpError::SystemTimeError => "system time error",
            OtpError::UnsupportedAlgorithm => "unsupported algorithm",
            OtpError::InvalidDigits => "unsupported digit count",
            OtpError::InvalidPeriod => "invalid period",
        }
    }
}

impl fmt::Display for OtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for OtpError {}

// helper fn to get UNIX timestamp
fn get_current_timestamp() -> Result<u64, OtpError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| OtpError::SystemTimeError)
}

/// Seconds remaining in the current window, for the given period.
pub fn get_remaining_seconds(period: u64) -> u64 {
    if period == 0 {
        return 0;
    }

    let now = get_current_timestamp().unwrap_or(0);
    period - (now % period)
}

/// Normalizes a Base32 secret for storage: uppercase, unpadded, and valid.
pub fn normalize_secret(code: &str) -> Result<Zeroizing<String>, String> {
    let mut clean = Zeroizing::new(code.to_uppercase());
    clean.retain(|c| c != '=');

    if clean.is_empty() {
        return Err("Invalid Base32 code: secret is empty".to_string());
    }

    BASE32_NOPAD
        .decode(clean.as_bytes())
        .map_err(|e| format!("Invalid Base32 code: {e}"))?;

    Ok(clean)
}

/// Validates the algorithm and digit count shared by TOTP and HOTP.
pub fn validate_algorithm_digits(algorithm: &str, digits: u32) -> Result<(), String> {
    if !(algorithm.eq_ignore_ascii_case("sha1")
        || algorithm.eq_ignore_ascii_case("sha256")
        || algorithm.eq_ignore_ascii_case("sha512"))
    {
        return Err(format!(
            "Unsupported OTP parameter (algorithm={algorithm}). \
             Only sha1, sha256 and sha512 are supported."
        ));
    }

    if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return Err(format!(
            "Unsupported OTP parameter (digits={digits}). \
             Only {MIN_DIGITS} to {MAX_DIGITS} digits are supported."
        ));
    }

    Ok(())
}

/// Validates the time step used by TOTP.
pub fn validate_period(period: u32) -> Result<(), String> {
    if !(1..=MAX_PERIOD).contains(&period) {
        return Err(format!(
            "Unsupported OTP parameter (period={period}). \
             Period must be between 1 and {MAX_PERIOD} seconds."
        ));
    }

    Ok(())
}

/// Validates the parameters accepted by [`generate_otp`], returning a message
/// suitable for the user when they are out of range.
pub fn validate_params(algorithm: &str, digits: u32, period: u32) -> Result<(), String> {
    validate_algorithm_digits(algorithm, digits)?;
    validate_period(period)
}

/// Generates a code for `secret` using the given parameters, at the current
/// time.
pub fn generate_otp(
    secret: &str,
    algorithm: &str,
    digits: u32,
    period: u64,
) -> Result<String, OtpError> {
    let now = get_current_timestamp()?;
    generate_otp_at(secret, algorithm, digits, period, now)
}

/// Generates a code at a specific timestamp. Used by tests to pin the RFC 6238
/// test vectors.
fn generate_otp_at(
    secret: &str,
    algorithm: &str,
    digits: u32,
    period: u64,
    time: u64,
) -> Result<String, OtpError> {
    if period == 0 {
        return Err(OtpError::InvalidPeriod);
    }

    // TOTP is HOTP evaluated at floor(time / period).
    generate_hotp_at(secret, algorithm, digits, time / period)
}

/// Generates an HOTP code for the given counter (RFC 4226).
pub fn generate_hotp(
    secret: &str,
    algorithm: &str,
    digits: u32,
    counter: u64,
) -> Result<String, OtpError> {
    generate_hotp_at(secret, algorithm, digits, counter)
}

/// Shared HMAC-based code generation. TOTP passes `time / period`; HOTP passes
/// the stored counter directly.
fn generate_hotp_at(
    secret: &str,
    algorithm: &str,
    digits: u32,
    counter: u64,
) -> Result<String, OtpError> {
    if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
        return Err(OtpError::InvalidDigits);
    }

    let decoded = Zeroizing::new(
        BASE32_NOPAD
            .decode(secret.as_bytes())
            .map_err(|_| OtpError::InvalidBase32)?,
    );

    // A period of one makes `totp_custom` hash the counter verbatim, which is
    // exactly the RFC 4226 moving factor.
    if algorithm.eq_ignore_ascii_case("sha1") {
        Ok(totp_custom::<Sha1>(1, digits, decoded.as_slice(), counter))
    } else if algorithm.eq_ignore_ascii_case("sha256") {
        Ok(totp_custom::<Sha256>(
            1,
            digits,
            decoded.as_slice(),
            counter,
        ))
    } else if algorithm.eq_ignore_ascii_case("sha512") {
        Ok(totp_custom::<Sha512>(
            1,
            digits,
            decoded.as_slice(),
            counter,
        ))
    } else {
        Err(OtpError::UnsupportedAlgorithm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B seeds, Base32-encoded the way the app expects.
    const SHA1_SEED: &[u8] = b"12345678901234567890";
    const SHA256_SEED: &[u8] = b"12345678901234567890123456789012";
    const SHA512_SEED: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    fn secret(seed: &[u8]) -> String {
        BASE32_NOPAD.encode(seed)
    }

    #[test]
    fn rfc6238_vectors_sha1() {
        let secret = secret(SHA1_SEED);
        let cases = [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ];

        for (time, expected) in cases {
            let otp = generate_otp_at(&secret, "sha1", 8, 30, time).unwrap();
            assert_eq!(otp, expected, "sha1 at {time}");
        }
    }

    #[test]
    fn rfc4226_vectors_sha1() {
        // RFC 4226 Appendix D: secret "12345678901234567890", counters 0..=9.
        let secret = BASE32_NOPAD.encode(b"12345678901234567890");
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];

        for (counter, expected) in expected.iter().enumerate() {
            let otp = generate_hotp(&secret, "sha1", 6, counter as u64).unwrap();
            assert_eq!(&otp, expected, "counter={counter}");
        }
    }

    #[test]
    fn rfc6238_vectors_sha256() {
        let secret = secret(SHA256_SEED);
        let cases = [
            (59, "46119246"),
            (1111111109, "68084774"),
            (1111111111, "67062674"),
            (1234567890, "91819424"),
            (2000000000, "90698825"),
            (20000000000, "77737706"),
        ];

        for (time, expected) in cases {
            let otp = generate_otp_at(&secret, "sha256", 8, 30, time).unwrap();
            assert_eq!(otp, expected, "sha256 at {time}");
        }
    }

    #[test]
    fn rfc6238_vectors_sha512() {
        let secret = secret(SHA512_SEED);
        let cases = [
            (59, "90693936"),
            (1111111109, "25091201"),
            (1111111111, "99943326"),
            (1234567890, "93441116"),
            (2000000000, "38618901"),
            (20000000000, "47863826"),
        ];

        for (time, expected) in cases {
            let otp = generate_otp_at(&secret, "sha512", 8, 30, time).unwrap();
            assert_eq!(otp, expected, "sha512 at {time}");
        }
    }

    #[test]
    fn period_windows_are_respected() {
        let secret = secret(SHA1_SEED);

        let start = generate_otp_at(&secret, "sha1", 6, 60, 0).unwrap();
        let last = generate_otp_at(&secret, "sha1", 6, 60, 59).unwrap();
        let next = generate_otp_at(&secret, "sha1", 6, 60, 60).unwrap();

        // the whole 60 second window shares one code
        assert_eq!(start, last);
        assert_ne!(start, next);
    }

    #[test]
    fn digit_counts_from_six_to_eight_are_accepted() {
        let secret = secret(SHA1_SEED);

        for digits in MIN_DIGITS..=MAX_DIGITS {
            let otp = generate_otp_at(&secret, "sha1", digits, 30, 59).unwrap();
            assert_eq!(otp.len(), digits as usize, "digits={digits}");
        }
    }

    #[test]
    fn algorithm_is_case_insensitive() {
        let secret = secret(SHA1_SEED);

        let lower = generate_otp_at(&secret, "sha1", 8, 30, 59).unwrap();
        let upper = generate_otp_at(&secret, "SHA1", 8, 30, 59).unwrap();
        let mixed = generate_otp_at(&secret, "ShA1", 8, 30, 59).unwrap();
        assert_eq!(lower, upper);
        assert_eq!(lower, mixed);
    }

    #[test]
    fn invalid_parameters_are_rejected() {
        let secret = secret(SHA1_SEED);

        assert!(matches!(
            generate_otp_at(&secret, "sha1", 5, 30, 59),
            Err(OtpError::InvalidDigits)
        ));
        assert!(matches!(
            generate_otp_at(&secret, "sha1", 9, 30, 59),
            Err(OtpError::InvalidDigits)
        ));
        assert!(matches!(
            generate_otp_at(&secret, "sha1", 6, 0, 59),
            Err(OtpError::InvalidPeriod)
        ));
        assert!(matches!(
            generate_otp_at(&secret, "md5", 6, 30, 59),
            Err(OtpError::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn remaining_seconds_uses_the_period() {
        for period in [30u64, 60] {
            let rem = get_remaining_seconds(period);
            assert!((1..=period).contains(&rem), "rem={rem} period={period}");
        }

        assert_eq!(get_remaining_seconds(0), 0);
    }

    #[test]
    fn validate_params_accepts_supported_values() {
        for algorithm in ["sha1", "sha256", "sha512", "SHA256", "ShA512"] {
            assert!(validate_params(algorithm, 6, 30).is_ok(), "{algorithm}");
        }

        for digits in MIN_DIGITS..=MAX_DIGITS {
            assert!(
                validate_params("sha1", digits, 30).is_ok(),
                "digits={digits}"
            );
        }

        for period in [1, 30, 300] {
            assert!(
                validate_params("sha1", 6, period).is_ok(),
                "period={period}"
            );
        }
    }

    #[test]
    fn validate_params_rejects_out_of_range_values() {
        let err = validate_params("sha1", 5, 30).unwrap_err();
        assert!(err.contains("digits=5"), "{err}");
        assert!(err.contains("Only 6 to 8 digits"), "{err}");

        let err = validate_params("sha1", 9, 30).unwrap_err();
        assert!(err.contains("digits=9"), "{err}");

        let err = validate_params("sha1", 6, 0).unwrap_err();
        assert!(err.contains("period=0"), "{err}");
        assert!(err.contains("between 1 and 300 seconds"), "{err}");

        let err = validate_params("sha1", 6, 301).unwrap_err();
        assert!(err.contains("period=301"), "{err}");

        let err = validate_params("md5", 6, 30).unwrap_err();
        assert!(err.contains("algorithm=md5"), "{err}");
        assert!(err.contains("Only sha1, sha256 and sha512"), "{err}");
    }

    #[test]
    fn normalize_secret_uppercases_and_strips_padding() {
        assert_eq!(
            normalize_secret("jbswy3dpehpk3pxp").unwrap().as_str(),
            "JBSWY3DPEHPK3PXP"
        );
        assert_eq!(normalize_secret("JBSWY3DP=").unwrap().as_str(), "JBSWY3DP");
    }

    #[test]
    fn normalize_secret_rejects_invalid_characters() {
        assert!(normalize_secret("not base32!").is_err());
    }

    #[test]
    fn normalize_secret_rejects_empty_secrets() {
        assert!(normalize_secret("").is_err());
        assert!(normalize_secret("===").is_err());
    }

    #[test]
    fn error_displays_its_message_and_is_an_error() {
        fn assert_error<E: std::error::Error>() {}
        assert_error::<OtpError>();

        assert_eq!(
            OtpError::InvalidDigits.to_string(),
            "unsupported digit count"
        );
        assert_eq!(OtpError::InvalidPeriod.to_string(), "invalid period");
    }
}
