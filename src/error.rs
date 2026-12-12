// Exit codes are part of the public contract: scripts rely on them.
//
//   0  success
//   1  runtime error (also: no code could be produced)
//   2  usage error, owned by clap
//   3  partial success (some records produced a code, others did not)

use std::fmt;

pub const EXIT_SUCCESS: i32 = 0;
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

    /// Maps a stdout write error to an application result.
    ///
    /// A closed pipe means the consumer stopped reading, not that the command
    /// failed, so it becomes a silent success. Every other write error is
    /// still reported.
    pub fn from_output(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            AppError {
                message: String::new(),
                exit_code: EXIT_SUCCESS,
            }
        } else {
            AppError {
                message: format!("could not write output: {error}"),
                exit_code: EXIT_ERROR,
            }
        }
    }

    pub fn is_broken_pipe(&self) -> bool {
        self.exit_code == EXIT_SUCCESS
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

    #[test]
    fn broken_pipe_is_a_silent_success() {
        let error = AppError::from_output(std::io::Error::from(std::io::ErrorKind::BrokenPipe));

        assert_eq!(error.exit_code, EXIT_SUCCESS);
        assert!(error.is_broken_pipe());
        assert!(error.message.is_empty());
    }

    #[test]
    fn other_output_errors_are_still_failures() {
        let error = AppError::from_output(std::io::Error::other("disk full"));

        assert_eq!(error.exit_code, EXIT_ERROR);
        assert!(!error.is_broken_pipe());
        assert!(error.message.contains("disk full"));
    }
}
