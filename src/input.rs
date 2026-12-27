//! Bounded secret and password input from files and stdin.

use std::cell::Cell;
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::path::Path;
use std::rc::Rc;
use zeroize::Zeroizing;

/// Maximum bytes accepted for a password read from a file or stdin.
const MAX_PASSWORD_BYTES: usize = 64 * 1024;
/// Maximum bytes accepted for an OTP secret or otpauth URI read from stdin.
const MAX_SECRET_BYTES: usize = 16 * 1024;

/// Default maximum size for codex and JSON import input files.
pub(crate) const DEFAULT_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_INPUT_ENV: &str = "HERMES_OTP_MAX_INPUT_BYTES";

pub(crate) fn max_input_bytes() -> Result<u64, String> {
    match std::env::var(MAX_INPUT_ENV) {
        Ok(value) if value.trim().is_empty() => Ok(DEFAULT_MAX_INPUT_BYTES),
        Ok(value) => {
            let limit = value.trim().parse::<u64>().map_err(|_| {
                format!("Invalid {MAX_INPUT_ENV} value '{value}': expected a positive byte count.")
            })?;
            if limit == 0 {
                return Err(format!(
                    "Invalid {MAX_INPUT_ENV} value '{value}': expected a positive byte count."
                ));
            }
            Ok(limit)
        }
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_MAX_INPUT_BYTES),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("Invalid {MAX_INPUT_ENV} value: not valid UTF-8."))
        }
    }
}

pub(crate) fn file_exceeds_limit(metadata: &std::fs::Metadata, limit: u64) -> bool {
    metadata.is_file() && metadata.len() > limit
}

pub(crate) fn limit_exceeded_error(label: &str, limit: u64) -> String {
    format!("{label} exceeds the maximum size of {limit} bytes.")
}

pub(crate) struct LimitState {
    exceeded: Cell<bool>,
}

impl LimitState {
    fn new() -> Self {
        Self {
            exceeded: Cell::new(false),
        }
    }

    pub(crate) fn exceeded(&self) -> bool {
        self.exceeded.get()
    }

    fn mark_exceeded(&self) {
        self.exceeded.set(true);
    }
}

fn limit_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "input size limit exceeded")
}

/// Reader wrapper that fails once more than `limit` bytes are read.
pub(crate) struct LimitedReader<R> {
    inner: R,
    remaining: u64,
    state: Rc<LimitState>,
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.state.exceeded() {
            return Err(limit_error());
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                return Ok(0);
            }
            self.state.mark_exceeded();
            return Err(limit_error());
        }

        let take = (self.remaining.min(buf.len() as u64)) as usize;
        let read = self.inner.read(&mut buf[..take])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

pub(crate) fn limited_reader<R: Read>(inner: R, limit: u64) -> (LimitedReader<R>, Rc<LimitState>) {
    let state = Rc::new(LimitState::new());
    (
        LimitedReader {
            inner,
            remaining: limit,
            state: Rc::clone(&state),
        },
        state,
    )
}

/// Returns the first non-whitespace byte without consuming it.
pub(crate) fn first_non_whitespace<R: BufRead>(reader: &mut R) -> io::Result<Option<u8>> {
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(None);
        }
        if let Some(index) = buffer.iter().position(|byte| !byte.is_ascii_whitespace()) {
            return Ok(Some(buffer[index]));
        }
        let len = buffer.len();
        reader.consume(len);
    }
}

fn read_limited<R: Read>(
    mut reader: R,
    max: usize,
    source: &str,
) -> Result<Zeroizing<String>, String> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Could not read {source}: {e}"))?;

    if bytes.len() > max {
        return Err(format!("{source} exceeds the {max} byte limit."));
    }

    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{source} is not valid UTF-8."))?;
    let mut text = Zeroizing::new(text.to_owned());

    // Interactive prompts end the password at Enter, so drop one trailing
    // line ending from file/stdin input. All other whitespace is preserved.
    if text.ends_with("\r\n") {
        let len = text.len() - 2;
        text.truncate(len);
    } else if text.ends_with('\n') {
        let len = text.len() - 1;
        text.truncate(len);
    }

    Ok(text)
}

#[cfg(unix)]
fn warn_if_insecure_permissions(path: &Path, metadata: &std::fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        crate::output::status_line(format_args!(
            "Warning: Password file '{}' is accessible by group/others (mode {mode:04o}); \
             restrict it with chmod 600.",
            path.display()
        ));
    }
}

/// Windows ACLs are not inspected; permission warnings are Unix-only.
#[cfg(not(unix))]
fn warn_if_insecure_permissions(_path: &Path, _metadata: &std::fs::Metadata) {}

pub(crate) fn read_password_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let file = File::open(path)
        .map_err(|e| format!("Could not open password file '{}': {e}", path.display()))?;
    if let Ok(metadata) = file.metadata() {
        warn_if_insecure_permissions(path, &metadata);
    }
    read_limited(
        file,
        MAX_PASSWORD_BYTES,
        &format!("Password file '{}'", path.display()),
    )
}

pub(crate) fn read_password_stdin() -> Result<Zeroizing<String>, String> {
    read_limited(
        io::stdin().lock(),
        MAX_PASSWORD_BYTES,
        "Password from stdin",
    )
}

pub(crate) fn read_secret_stdin() -> Result<Zeroizing<String>, String> {
    read_limited(io::stdin().lock(), MAX_SECRET_BYTES, "Secret from stdin")
}

#[cfg(test)]
mod tests {
    use super::{MAX_PASSWORD_BYTES, first_non_whitespace, limited_reader, read_limited};
    use std::io::{BufReader, Cursor, Read};

    #[test]
    fn strips_one_trailing_line_ending_and_preserves_whitespace() {
        let password = read_limited(Cursor::new(b"  pass word \n"), 100, "test").unwrap();
        assert_eq!(password.as_str(), "  pass word ");

        let crlf = read_limited(Cursor::new(b"secret\r\n"), 100, "test").unwrap();
        assert_eq!(crlf.as_str(), "secret");

        let twice = read_limited(Cursor::new(b"secret\n\n"), 100, "test").unwrap();
        assert_eq!(twice.as_str(), "secret\n");
    }

    #[test]
    fn rejects_invalid_utf8_without_echoing_contents() {
        let error = read_limited(Cursor::new([0xff, 0xfe]), 100, "Password file 'x'").unwrap_err();
        assert!(error.contains("not valid UTF-8"), "{error}");
        assert!(!error.contains('\u{fffd}'), "{error}");
    }

    #[test]
    fn rejects_input_over_the_limit() {
        let input = vec![b'a'; MAX_PASSWORD_BYTES + 1];
        let error = read_limited(Cursor::new(input), MAX_PASSWORD_BYTES, "test").unwrap_err();
        assert!(error.contains("byte limit"), "{error}");
    }

    #[test]
    fn limited_reader_accepts_exact_limit_and_rejects_one_more_byte() {
        let (mut reader, state) = limited_reader(Cursor::new(vec![b'a'; 10]), 10);
        let mut output = Vec::new();
        reader.read_to_end(&mut output).unwrap();
        assert_eq!(output.len(), 10);
        assert!(!state.exceeded());

        let (mut reader, state) = limited_reader(Cursor::new(vec![b'a'; 11]), 10);
        let mut output = Vec::new();
        assert!(reader.read_to_end(&mut output).is_err());
        assert!(state.exceeded());
    }

    #[test]
    fn first_non_whitespace_skips_leading_whitespace() {
        let mut reader = BufReader::new(Cursor::new(b" \n\t[ {} ]".as_slice()));
        assert_eq!(first_non_whitespace(&mut reader).unwrap(), Some(b'['));
        assert_eq!(first_non_whitespace(&mut reader).unwrap(), Some(b'['));
    }
}
