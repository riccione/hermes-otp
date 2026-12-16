//! Panic-free CLI output.
//!
//! The standard `print!` family panics on I/O errors, including the
//! `BrokenPipe` produced when a downstream consumer such as `head` exits
//! early. Every command writes through this module so a closed pipe can be
//! reported as success without aborting the process.

use crate::error::AppError;
use std::fmt;
use std::io::{self, Write};

/// Writes one line to stdout.
pub(crate) fn stdout_line(args: fmt::Arguments<'_>) -> Result<(), AppError> {
    writeln!(io::stdout().lock(), "{args}").map_err(AppError::from_output)
}

/// Writes raw bytes to stdout and flushes them.
pub(crate) fn stdout_bytes(bytes: &[u8]) -> Result<(), AppError> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(bytes).map_err(AppError::from_output)?;
    stdout.flush().map_err(AppError::from_output)
}

/// Writes one status or progress line to stderr.
///
/// Stderr is for diagnostics only: if it is gone, losing the message must not
/// turn a completed command into a failure.
pub(crate) fn status_line(args: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{args}");
}
