use crate::models::OtpType;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct ParsedUri {
    pub alias: String,
    pub secret: Zeroizing<String>,
    pub algorithm: String,
    pub digits: u8,
    pub period: u32,
    pub otp_type: OtpType,
    pub counter: u64,
    pub created_at: u64,
}

pub fn parse(uri: &str) -> Result<ParsedUri, String> {
    let parsed_url = Url::parse(uri).map_err(|e| format!("Invalid URL: {e}"))?;

    let otp_type = match parsed_url.host_str() {
        Some("totp") if parsed_url.scheme() == "otpauth" => OtpType::Totp,
        Some("hotp") if parsed_url.scheme() == "otpauth" => OtpType::Hotp,
        _ => {
            return Err(
                "Only 'otpauth://totp/...' and 'otpauth://hotp/...' URIs are supported".to_string(),
            );
        }
    };

    let raw_label = parsed_url.path().trim_start_matches('/');
    let decoded_label = urlencoding::decode(raw_label)
        .map(|cow| cow.into_owned())
        .unwrap_or_else(|_| raw_label.to_string());

    let mut raw_secret: Option<Zeroizing<String>> = None;
    let mut issuer: Option<String> = None;
    let mut algorithm: Option<String> = None;
    let mut digits: Option<String> = None;
    let mut period: Option<String> = None;
    let mut counter: Option<String> = None;

    for (key, value) in parsed_url.query_pairs() {
        match key.as_ref() {
            "secret" => raw_secret = Some(Zeroizing::new(value.into_owned())),
            "issuer" => issuer = Some(value.into_owned()),
            "algorithm" => algorithm = Some(value.into_owned()),
            "digits" => digits = Some(value.into_owned()),
            "period" => period = Some(value.into_owned()),
            "counter" => counter = Some(value.into_owned()),
            _ => {}
        }
    }

    let raw_secret = raw_secret.ok_or("Missing mandatory 'secret' parameter in URI")?;
    let secret = crate::otp::normalize_secret(raw_secret.as_str())?;
    drop(raw_secret);

    let alias = match issuer.as_deref() {
        Some(iss) if !decoded_label.contains(iss) => format!("{iss}:{decoded_label}"),
        _ => decoded_label,
    };

    let algorithm = algorithm
        .map(|raw| raw.to_lowercase())
        .unwrap_or_else(|| "sha1".to_string());

    // Absent parameters fall back to the defaults; present but unparseable
    // ones are rejected with the same wording as the shared validator.
    let digits = match digits {
        None => 6,
        Some(raw) => raw.parse::<u8>().map_err(|_| {
            format!(
                "Unsupported OTP parameter (digits={raw}). \
                     Only 6 to 8 digits are supported."
            )
        })?,
    };

    let (period, counter) = match otp_type {
        OtpType::Totp => {
            let period = match period {
                None => 30,
                Some(raw) => raw.parse::<u32>().map_err(|_| {
                    format!(
                        "Unsupported OTP parameter (period={raw}). \
                         Period must be between 1 and 300 seconds."
                    )
                })?,
            };
            (period, 0)
        }
        OtpType::Hotp => {
            // HOTP has no time step; a period in the URI is ignored.
            let raw = counter.ok_or("Missing mandatory 'counter' parameter in HOTP URI")?;
            let counter = raw
                .parse::<u64>()
                .map_err(|_| format!("Invalid HOTP counter '{raw}'."))?;
            (30, counter)
        }
    };

    match otp_type {
        OtpType::Totp => crate::otp::validate_params(&algorithm, digits as u32, period)?,
        OtpType::Hotp => crate::otp::validate_algorithm_digits(&algorithm, digits as u32)?,
    }

    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    Ok(ParsedUri {
        alias,
        secret,
        algorithm,
        digits,
        period,
        otp_type,
        counter,
        created_at,
    })
}

pub fn parse_batch<P: AsRef<Path>>(path: P) -> Result<Vec<ParsedUri>, String> {
    let file = File::open(path).map_err(|e| format!("Failed to open batch file: {e}"))?;
    let mut reader = BufReader::new(file);
    let mut line = Zeroizing::new(String::new());
    let mut parsed = Vec::new();

    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| format!("File read error: {e}"))?;
        if read == 0 {
            return Ok(parsed);
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        parsed.push(parse(trimmed)?);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_parse_standard_totp_success() {
        let uri = "otpauth://totp/GitHub:alice@gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let res = parse(uri);
        assert!(res.is_ok());
        let parsed = res.unwrap();
        assert_eq!(parsed.alias, "GitHub:alice@gmail.com");
        assert_eq!(parsed.secret.as_str(), "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.algorithm, "sha1");
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, 30);
    }

    #[test]
    fn test_parse_enterprise_custom_parameters() {
        let uri = "otpauth://totp/Cisco:admin?secret=KVKVEVOTEVKVEVOT&issuer=Cisco&digits=8&period=60&algorithm=SHA256";
        let res = parse(uri);
        assert!(res.is_ok());
        let parsed = res.unwrap();
        assert_eq!(parsed.alias, "Cisco:admin");
        assert_eq!(parsed.algorithm, "sha256");
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);
    }

    #[test]
    fn test_url_decoding_and_alias_deduplication() {
        let uri =
            "otpauth://totp/Google:stage%20user@corp.com?secret=JBSWY3DPEHPK3PXP&issuer=Google";
        let parsed = parse(uri).unwrap();
        assert_eq!(parsed.alias, "Google:stage user@corp.com");
    }

    #[test]
    fn test_missing_mandatory_secret_fails() {
        let uri = "otpauth://totp/App:user?issuer=App";
        let res = parse(uri);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Missing mandatory 'secret'"));
    }

    #[test]
    fn test_parse_hotp_with_counter() {
        let uri =
            "otpauth://hotp/Bank:user?secret=JBSWY3DPEHPK3PXP&issuer=Bank&counter=12&digits=8";
        let parsed = parse(uri).unwrap();

        assert_eq!(parsed.alias, "Bank:user");
        assert_eq!(parsed.otp_type, OtpType::Hotp);
        assert_eq!(parsed.counter, 12);
        assert_eq!(parsed.digits, 8);
    }

    #[test]
    fn test_hotp_requires_a_counter() {
        let uri = "otpauth://hotp/Bank:user?secret=JBSWY3DPEHPK3PXP";
        let err = parse(uri).unwrap_err();
        assert!(err.contains("counter"), "{err}");
    }

    #[test]
    fn test_hotp_rejects_an_invalid_counter() {
        let uri = "otpauth://hotp/Bank:user?secret=JBSWY3DPEHPK3PXP&counter=-1";
        let err = parse(uri).unwrap_err();
        assert!(err.contains("counter"), "{err}");
    }

    #[test]
    fn test_unsupported_scheme_fails() {
        let uri = "otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&foo=bar";
        assert!(parse(uri).is_ok());

        let err = parse("https://totp/App:user?secret=JBSWY3DPEHPK3PXP").unwrap_err();
        assert!(err.contains("otpauth"), "{err}");
    }

    #[test]
    fn test_seven_digits_are_accepted() {
        let uri = "otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&digits=7";
        assert_eq!(parse(uri).unwrap().digits, 7);
    }

    #[test]
    fn test_rejects_invalid_digits() {
        for raw in ["5", "9", "0", "abc"] {
            let uri = format!("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&digits={raw}");
            let err = parse(&uri).unwrap_err();

            assert!(err.contains(&format!("digits={raw}")), "{err}");
            assert!(err.contains("Only 6 to 8 digits"), "{err}");
        }
    }

    #[test]
    fn test_rejects_invalid_period() {
        for raw in ["0", "301", "abc"] {
            let uri = format!("otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&period={raw}");
            let err = parse(&uri).unwrap_err();

            assert!(err.contains(&format!("period={raw}")), "{err}");
            assert!(err.contains("between 1 and 300 seconds"), "{err}");
        }
    }

    #[test]
    fn test_rejects_unsupported_algorithm() {
        let uri = "otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP&algorithm=md5";
        let err = parse(uri).unwrap_err();

        assert!(err.contains("algorithm=md5"), "{err}");
        assert!(err.contains("Only sha1, sha256 and sha512"), "{err}");
    }

    #[test]
    fn test_defaults_apply_when_parameters_are_absent() {
        let uri = "otpauth://totp/App:user?secret=JBSWY3DPEHPK3PXP";
        let parsed = parse(uri).unwrap();

        assert_eq!(parsed.algorithm, "sha1");
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, 30);
    }

    #[test]
    fn test_atomic_batch_file_failure() {
        let mut tmp_file = NamedTempFile::new().unwrap();
        let file_contents = "\
            otpauth://totp/Service:A?secret=JBSWY3DPEHPK3PXP\n\
            \n\
            otpauth://totp/Broken?issuer=Broken\n\
            otpauth://totp/Service:B?secret=JBSWY3DPEHPK3PXP\n\
        ";
        tmp_file.write_all(file_contents.as_bytes()).unwrap();
        let batch_res = parse_batch(tmp_file.path());
        assert!(batch_res.is_err());
    }

    #[test]
    fn test_parse_batch_accepts_hotp_uris() {
        let mut tmp_file = NamedTempFile::new().unwrap();
        let file_contents = "\
            otpauth://totp/Service:A?secret=JBSWY3DPEHPK3PXP\n\
            otpauth://hotp/Service:B?secret=JBSWY3DPEHPK3PXP&counter=4\n\
        ";
        tmp_file.write_all(file_contents.as_bytes()).unwrap();

        let parsed = parse_batch(tmp_file.path()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].otp_type, OtpType::Hotp);
        assert_eq!(parsed[1].counter, 4);
    }

    #[test]
    fn test_normalizes_lowercase_secret() {
        let uri = "otpauth://totp/App:user?secret=jbswy3dpehpk3pxp";
        assert_eq!(parse(uri).unwrap().secret.as_str(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn test_rejects_invalid_secret() {
        let uri = "otpauth://totp/App:user?secret=not-base32!";
        let err = parse(uri).unwrap_err();
        assert!(err.contains("Invalid Base32 code"), "{err}");
    }

    #[test]
    fn test_rejects_empty_secret() {
        let uri = "otpauth://totp/App:user?secret=";
        let err = parse(uri).unwrap_err();
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn test_parse_batch_rejects_invalid_secret() {
        let mut tmp_file = NamedTempFile::new().unwrap();
        let file_contents = "\
            otpauth://totp/Service:Good?secret=JBSWY3DPEHPK3PXP\n\
            otpauth://totp/Service:Bad?secret=not-base32!\n\
        ";
        tmp_file.write_all(file_contents.as_bytes()).unwrap();
        assert!(parse_batch(tmp_file.path()).is_err());
    }
}
