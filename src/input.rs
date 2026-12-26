//! Bounded secret and password input from files and stdin.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use zeroize::Zeroizing;

/// Maximum bytes accepted for a password read from a file or stdin.
const MAX_PASSWORD_BYTES: usize = 64 * 1024;
/// Maximum bytes accepted for an OTP secret or otpauth URI read from stdin.
const MAX_SECRET_BYTES: usize = 16 * 1024;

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
    use super::{MAX_PASSWORD_BYTES, read_limited};
    use std::io::Cursor;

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
}
