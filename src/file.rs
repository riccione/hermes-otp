use crate::input;
use crate::models::Record;
use serde::{Deserialize, Serialize};
use serde_json::Deserializer;
use std::fs;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const FILE_CODEX: &str = "codex";
const PROJECT: &str = "hermes-otp";

/// First codex line that wraps the vault key with the master password.
#[derive(Deserialize)]
struct VaultHeader {
    version: u8,
    vault: String,
}

/// Borrowed form used when writing the vault header.
#[derive(Serialize)]
struct VaultHeaderOut<'a> {
    version: u8,
    vault: &'a str,
}

/// The codex contents: an optional vault header plus the records.
pub struct Codex {
    /// On-disk format version. v4 signals the presence of HOTP records.
    pub version: u8,
    /// Wrapped vault key, present once the file uses the vault format.
    pub vault: Option<String>,
    pub records: Vec<Record>,
}

impl Default for Codex {
    fn default() -> Self {
        Self {
            version: 3,
            vault: None,
            records: Vec::new(),
        }
    }
}

impl Codex {
    /// Bumps the format to v4 when the records require it. Never downgrades.
    pub fn required_version(&self) -> u8 {
        if self.records.iter().any(|record| record.otp_type.is_hotp()) {
            self.version.max(4)
        } else {
            self.version.max(3)
        }
    }
}

/// Directory this app owns for its own data, e.g. `~/.config/hermes-otp`.
fn default_config_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|mut path| {
        path.push(PROJECT);
        path
    })
}

/// True when `dir` is the directory this app owns for its own data.
fn is_default_config_dir(dir: &Path) -> bool {
    default_config_dir().map(|d| d == dir).unwrap_or(false)
}

/// Restricts `path` to owner read/write/execute (0700) on Unix.
///
/// Non-Unix platforms rely on inherited ACLs; this is a no-op on Windows.
pub fn secure_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

/// Tightens the app-owned config directory before writing, using an opened
/// directory handle rather than chmodding a post-rename file path.
#[cfg(unix)]
fn secure_default_config_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    if !is_default_config_dir(parent) {
        return Ok(());
    }

    match fs::File::open(parent) {
        Ok(dir) => dir.set_permissions(fs::Permissions::from_mode(0o700)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Windows currently relies on inherited NTFS ACLs rather than explicit ACL
/// hardening.
#[cfg(not(unix))]
fn secure_default_config_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Returns the default codex path, or an error when no config directory is
/// available (e.g. a minimal container without HOME).
pub fn get_default_path() -> Result<PathBuf, String> {
    // using dirs fn to get location of config directory
    default_config_dir()
        .map(|mut path| {
            path.push(FILE_CODEX);
            path
        })
        .ok_or_else(|| {
            "Could not determine the config directory; \
             set HERMES_OTP_PATH or pass --path."
                .to_string()
        })
}

/// Exclusive advisory lock protecting the codex for one read-modify-write.
///
/// The lock lives on a sidecar (`<codex>.lock`) because the codex inode is
/// replaced by a rename on every write; locking the codex itself would leave a
/// waiter holding a lock on the unlinked inode while another process locks the
/// new one.
#[must_use = "the lock is released when this guard is dropped"]
pub struct CodexLock {
    file: fs::File,
}

impl Drop for CodexLock {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

/// Blocks until this process holds the codex write lock.
pub fn lock_codex(codex_path: &Path) -> Result<CodexLock, String> {
    let lock_path = lock_path(codex_path);

    #[cfg(not(unix))]
    if let Ok(metadata) = fs::symlink_metadata(&lock_path)
        && metadata.file_type().is_symlink()
    {
        return Err(format!(
            "lock file '{}' is a symlink; refusing to use it.",
            lock_path.display()
        ));
    }

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW);
    }

    let file = options.open(&lock_path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return format!(
                "lock file '{}' is a symlink or not a regular file; refusing to use it.",
                lock_path.display()
            );
        }
        format!("could not open lock file '{}': {e}", lock_path.display())
    })?;

    let metadata = file
        .metadata()
        .map_err(|e| format!("could not inspect lock file '{}': {e}", lock_path.display()))?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "lock file '{}' is not a regular file; refusing to use it.",
            lock_path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    format!(
                        "could not restrict permissions on lock file '{}': {e}",
                        lock_path.display()
                    )
                })?;
        }
    }

    // UFCS is required: std::fs::File::lock shadows the fs4 trait method on
    // newer toolchains.
    fs4::FileExt::lock(&file).map_err(|e| format!("could not lock the codex: {e}"))?;

    Ok(CodexLock { file })
}

fn lock_path(codex_path: &Path) -> PathBuf {
    let mut name = codex_path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn read_records<R: Read>(reader: R) -> Result<Vec<Record>, serde_json::Error> {
    Deserializer::from_reader(reader)
        .into_iter::<Record>()
        .collect()
}

pub fn read_codex(path: &Path) -> Result<Codex, String> {
    let limit = input::max_input_bytes()?;
    let label = format!("Codex file '{}'", path.display());
    let file = fs::File::open(path).map_err(|_| "Codex not found.")?;
    if let Ok(metadata) = file.metadata()
        && input::file_exceeds_limit(&metadata, limit)
    {
        return Err(input::limit_exceeded_error(&label, limit));
    }

    let (limited, limit_state) = input::limited_reader(file, limit);
    let mut reader = BufReader::new(limited);

    match input::first_non_whitespace(&mut reader) {
        Ok(Some(b'{')) => {}
        Ok(None) => return Ok(Codex::default()),
        Ok(Some(_)) => return Err("Invalid codex format: expected JSON.".to_string()),
        Err(_) if limit_state.exceeded() => {
            return Err(input::limit_exceeded_error(&label, limit));
        }
        Err(_) => return Err("Codex not found.".to_string()),
    }

    let mut first_line = Zeroizing::new(String::new());
    reader.read_line(&mut first_line).map_err(|_| {
        if limit_state.exceeded() {
            input::limit_exceeded_error(&label, limit)
        } else {
            "Codex not found.".to_string()
        }
    })?;

    let mut codex = Codex::default();
    let records = if let Ok(header) = serde_json::from_str::<VaultHeader>(first_line.trim()) {
        if !(3..=4).contains(&header.version) {
            return Err(format!(
                "Unsupported vault version {}; upgrade hermes-otp.",
                header.version
            ));
        }
        codex.version = header.version;
        codex.vault = Some(header.vault);
        read_records(reader)
    } else {
        read_records(Cursor::new(first_line.as_bytes()).chain(reader))
    };

    codex.records = records.map_err(|e| {
        if limit_state.exceeded() {
            input::limit_exceeded_error(&label, limit)
        } else {
            format!("Invalid codex record: {e}")
        }
    })?;

    Ok(codex)
}

/// Writes the header (if any) followed by every record, atomically.
pub fn write_codex_atomic(path: &Path, codex: &Codex) -> Result<(), String> {
    // Test-only: widen the read-to-write window so the concurrency test can
    // prove the lock is held. Release builds ignore it.
    #[cfg(debug_assertions)]
    if let Ok(ms) = std::env::var("HERMES_OTP_TEST_WRITE_DELAY_MS")
        && let Ok(ms) = ms.parse::<u64>()
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    let version = codex.required_version();

    write_atomic(path, |file| {
        if let Some(vault) = &codex.vault {
            let header = VaultHeaderOut {
                version,
                vault: vault.as_str(),
            };
            serde_json::to_writer(&mut *file, &header).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
        }

        for record in &codex.records {
            serde_json::to_writer(&mut *file, record).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
        }

        Ok(())
    })
    .map_err(|e| format!("Failed to save changes: {e}"))
}

pub fn ensure_dir_exists(path: &Path) -> io::Result<()> {
    // only attempt to create directories if there is a parent component
    let Some(parent) = path.parent() else {
        return Ok(());
    };

    // if the path is just "test.codex", parent() might be Some("") or empty
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    let existed = parent.exists();

    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);

    // new directories are created owner-only
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    builder.create(parent)?;

    // Tighten a directory we just created, or the directory this app owns.
    // Never chmod an arbitrary pre-existing parent: it may be /tmp or $HOME.
    if !existed || is_default_config_dir(parent) {
        secure_dir(parent)?;
    }

    Ok(())
}

fn copy_atomic(source: &Path, destination: &Path) -> io::Result<()> {
    let mut source = fs::File::open(source)?;
    write_atomic(destination, |file| {
        std::io::copy(&mut source, file)?;
        Ok(())
    })
}

fn perform_backup(path: &Path, extension: &str) -> io::Result<PathBuf> {
    if !path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No Codex file found to backup.",
        ));
    }

    let mut backup_path = path.to_path_buf();
    backup_path.set_extension(extension);

    copy_atomic(path, &backup_path)?;

    Ok(backup_path)
}

// routine backups for add and remove cmd
pub fn create_routine_backup(path: &Path) -> io::Result<PathBuf> {
    perform_backup(path, "bak")
}

/// Copies the codex to `<name>.pre-v3.bak` once, before the first migration to
/// the vault format.
///
/// The snapshot is only created when it does not exist yet, so repeated or
/// partial migrations never overwrite the original v2 vault.
pub fn backup_pre_v3(path: &Path) -> io::Result<Option<PathBuf>> {
    if !path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No codex file found to back up.",
        ));
    }

    let mut backup_path = path.to_path_buf();
    backup_path.set_extension("pre-v3.bak");

    match fs::symlink_metadata(&backup_path) {
        Ok(metadata) if metadata.file_type().is_file() => return Ok(None),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Backup path '{}' is not a regular file.",
                    backup_path.display()
                ),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    copy_atomic(path, &backup_path)?;

    Ok(Some(backup_path))
}

fn temp_path(path: &Path) -> io::Result<PathBuf> {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| FILE_CODEX.to_string());

    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("randomness unavailable"))?;
    let suffix = u64::from_ne_bytes(bytes);

    Ok(path.with_file_name(format!(".{file_name}.{suffix:016x}.tmp")))
}

fn create_temp_file(path: &Path) -> io::Result<(fs::File, PathBuf)> {
    for _ in 0..16 {
        let tmp = temp_path(path)?;

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        match options.open(&tmp) {
            Ok(file) => return Ok((file, tmp)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique temporary file",
    ))
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    fs::File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Writes `path` atomically by streaming into a temp file and renaming it.
///
/// On Unix the temp file is created `0600` with a random name before being
/// flushed, renamed, and having the parent directory fsynced. On Windows it
/// inherits the parent directory's ACL.
pub fn write_atomic<F>(path: &Path, write: F) -> io::Result<()>
where
    F: FnOnce(&mut fs::File) -> io::Result<()>,
{
    secure_default_config_dir(path)?;
    let (mut file, tmp) = create_temp_file(path)?;

    let result = write(&mut file).and_then(|()| file.sync_all());
    drop(file);

    let result = result
        .and_then(|()| std::fs::rename(&tmp, path))
        .and_then(|()| sync_parent_dir(path));

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::{backup_pre_v3, create_routine_backup, temp_path, write_atomic};
    use std::io::Write;
    use std::path::Path;

    #[test]
    fn temp_paths_are_random_and_hidden() {
        let path = Path::new("/tmp/codex");
        let first = temp_path(path).unwrap();
        let second = temp_path(path).unwrap();

        assert_ne!(first, second);
        let name = first.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with(".codex."), "{name}");
        assert!(name.ends_with(".tmp"), "{name}");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_does_not_follow_planted_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("codex");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "sentinel").unwrap();

        // The old implementation used .<name>.<pid>.tmp.
        let old_tmp = dir
            .path()
            .join(format!(".codex.{}.tmp", std::process::id()));
        symlink(&victim, &old_tmp).unwrap();

        write_atomic(&path, |file| file.write_all(b"payload")).unwrap();

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "sentinel");
        assert!(path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn routine_backup_does_not_follow_planted_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let codex = dir.path().join("codex");
        let backup = dir.path().join("codex.bak");
        let victim = dir.path().join("victim");
        std::fs::write(&codex, "codex contents").unwrap();
        std::fs::write(&victim, "sentinel").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&victim, &backup).unwrap();

        let returned = create_routine_backup(&codex).unwrap();

        assert_eq!(returned, backup);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "sentinel");
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(
            !std::fs::symlink_metadata(&backup)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "codex contents");
        assert_eq!(
            std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn pre_v3_backup_rejects_planted_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let codex = dir.path().join("codex");
        let backup = dir.path().join("codex.pre-v3.bak");
        let victim = dir.path().join("victim");
        std::fs::write(&codex, "v2 codex").unwrap();
        std::fs::write(&victim, "sentinel").unwrap();

        symlink(&victim, &backup).unwrap();
        assert!(backup_pre_v3(&codex).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "sentinel");

        std::fs::remove_file(&backup).unwrap();
        let missing = dir.path().join("missing");
        symlink(&missing, &backup).unwrap();
        assert!(backup_pre_v3(&codex).is_err());
        assert!(!missing.exists());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_replaces_destination_symlink_without_touching_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "sentinel").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&victim, &path).unwrap();

        write_atomic(&path, |file| file.write_all(b"payload")).unwrap();

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "sentinel");
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(
            !std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "payload");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn parent_directory_is_syncable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("codex");
        std::fs::write(&path, "x").unwrap();

        super::sync_parent_dir(&path).unwrap();
    }
}
