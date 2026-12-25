use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

fn default_digits() -> u8 {
    6
}

fn default_period() -> u32 {
    30
}

/// The one-time-password scheme a record uses.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtpType {
    #[default]
    Totp,
    Hotp,
}

impl OtpType {
    pub fn as_str(self) -> &'static str {
        match self {
            OtpType::Totp => "totp",
            OtpType::Hotp => "hotp",
        }
    }

    pub fn is_hotp(self) -> bool {
        matches!(self, OtpType::Hotp)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Record {
    pub alias: String,
    pub secret: Zeroizing<String>,
    pub is_unencrypted: bool,
    pub algorithm: String,
    #[serde(default = "default_digits")]
    pub digits: u8,
    #[serde(default = "default_period")]
    pub period: u32,
    /// Defaults to `totp` so records written before HOTP support still load.
    #[serde(rename = "type", default)]
    pub otp_type: OtpType,
    /// Moving factor for HOTP; ignored for TOTP.
    #[serde(default)]
    pub counter: u64,
    pub created_at: u64,
}

impl Record {
    pub fn new(
        alias: String,
        secret: String,
        is_unencrypted: bool,
        algorithm: String,
        digits: u8,
        period: u32,
    ) -> Self {
        let start = SystemTime::now();
        let since_the_epoch = start
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Self {
            alias,
            secret: Zeroizing::new(secret),
            is_unencrypted,
            algorithm,
            digits,
            period,
            otp_type: OtpType::Totp,
            counter: 0,
            created_at: since_the_epoch,
        }
    }

    /// Sets the OTP scheme and moving factor for a freshly built record.
    pub fn with_otp(mut self, otp_type: OtpType, counter: u64) -> Self {
        self.otp_type = otp_type;
        self.counter = counter;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_secret_is_zeroizing_and_round_trips_as_a_json_string() {
        let record = Record::new(
            "github".to_string(),
            "v3$ciphertext".to_string(),
            false,
            "sha1".to_string(),
            6,
            30,
        );
        let _: &Zeroizing<String> = &record.secret;

        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("\"secret\":\"v3$ciphertext\""), "{json}");

        let decoded: Record = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.secret.as_str(), "v3$ciphertext");
    }
}
