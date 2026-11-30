// Exit codes are part of the public contract: scripts rely on them.
//
//   0  success
//   1  runtime error (also: no code could be produced)
//   2  usage error, owned by clap
//   3  partial success (some records produced a code, others did not)

use std::fmt;

pub const EXIT_ERROR: i32 = 1;
pub const EXIT_PARTIAL: i32 = 3;

#[derive(Debug)]
pub struct AppError {
    pub message: String,
    pub exit_code: i32,
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

impl From<String> for AppError {
    fn from(message: String) -> Self {
        AppError {
            message,
            exit_code: EXIT_ERROR,
        }
    }
}

impl From<&str> for AppError {
    fn from(message: &str) -> Self {
        AppError {
            message: message.to_string(),
            exit_code: EXIT_ERROR,
        }
    }
}

impl AppError {
    pub fn partial(message: impl Into<String>) -> Self {
        AppError {
            message: message.into(),
            exit_code: EXIT_PARTIAL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_the_message_and_is_an_error() {
        fn assert_error<E: std::error::Error>() {}
        assert_error::<AppError>();

        assert_eq!(AppError::from("boom").to_string(), "boom");
        assert_eq!(AppError::partial("partial").to_string(), "partial");
    }
}
