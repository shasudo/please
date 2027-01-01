//! Read-only filesystem inspection: metadata and bounded text reads.
//!
//! Paths are canonicalized before touching them, so `..` and symlinks resolve
//! to what the OS actually sees. Text reads carry a byte limit: the daemon
//! never loads an unbounded file into memory on an agent's say-so.

use std::path::{Path, PathBuf};

/// Default cap for [`read_text`]: 1 MiB.
pub const DEFAULT_READ_LIMIT_BYTES: u64 = 1024 * 1024;

/// Default cap for [`write_text`]: 10 MiB.
pub const DEFAULT_WRITE_LIMIT_BYTES: u64 = 10 * 1024 * 1024;

/// Read-only filesystem failures, with the path attached for audit.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// Nothing exists at this path.
    #[error("no such file: {path}")]
    NotFound { path: String },
    /// The OS refused access.
    #[error("permission denied: {path}")]
    PermissionDenied { path: String },
    /// The file exceeds the caller's byte limit.
    #[error("refusing to read {actual} bytes (limit {limit}): {path}")]
    TooLarge {
        path: String,
        actual: u64,
        limit: u64,
    },
    /// The file is not valid UTF-8. Lossy reads would lie to the agent.
    #[error("not valid UTF-8: {path}")]
    InvalidUtf8 { path: String },
    /// A directory was passed where file contents were expected.
    #[error("not a file: {path}")]
    NotAFile { path: String },
    /// Anything else the OS reports.
    #[error("i/o error at {path}: {reason}")]
    Io { path: String, reason: String },
}

/// What `inspect` observed: the resolved path and its metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    /// Canonical path: symlinks and `..` resolved by the OS.
    pub path: PathBuf,
    pub is_dir: bool,
    pub len: u64,
}

/// Resolve `path` and report its metadata.
///
/// # Errors
///
/// Returns [`FsError`] when the path is missing, unreadable, or I/O fails.
pub fn inspect(path: &Path) -> Result<FileMeta, FsError> {
    let canonical = canonicalize(path)?;
    let meta = std::fs::metadata(&canonical).map_err(|e| map_io(&canonical, e))?;
    Ok(FileMeta {
        path: canonical,
        is_dir: meta.is_dir(),
        len: meta.len(),
    })
}

/// Read a UTF-8 file, refusing anything over `limit_bytes`.
///
/// The length is checked before allocating and again after reading, so a file
/// that grows mid-read cannot smuggle past the limit.
///
/// # Errors
///
/// Returns [`FsError`] for missing files, directories, oversize content,
/// invalid UTF-8, or I/O failures.
pub fn read_text(path: &Path, limit_bytes: u64) -> Result<String, FsError> {
    let meta = inspect(path)?;
    if meta.is_dir {
        return Err(FsError::NotAFile {
            path: display(&meta.path),
        });
    }
    if meta.len > limit_bytes {
        return Err(FsError::TooLarge {
            path: display(&meta.path),
            actual: meta.len,
            limit: limit_bytes,
        });
    }
    let bytes = std::fs::read(&meta.path).map_err(|e| map_io(&meta.path, e))?;
    if bytes.len() as u64 > limit_bytes {
        return Err(FsError::TooLarge {
            path: display(&meta.path),
            actual: bytes.len() as u64,
            limit: limit_bytes,
        });
    }
    String::from_utf8(bytes).map_err(|_| FsError::InvalidUtf8 {
        path: display(&meta.path),
    })
}

/// [`read_text`] with [`DEFAULT_READ_LIMIT_BYTES`].
///
/// # Errors
///
/// See [`read_text`].
pub fn read_text_default(path: &Path) -> Result<String, FsError> {
    read_text(path, DEFAULT_READ_LIMIT_BYTES)
}

/// Replace a file's contents with `content`, creating it if missing.
///
/// The parent directory must already exist: the daemon never creates
/// directories implicitly, so agents state their intent with directory
/// operations instead. Content is fsynced before returning, so a verified
/// write survived the OS buffer, not just the call.
///
/// # Errors
///
/// Returns [`FsError`] when content exceeds `limit_bytes`, the parent is
/// missing, or I/O fails.
pub fn write_text(path: &Path, content: &str, limit_bytes: u64) -> Result<u64, FsError> {
    if content.len() as u64 > limit_bytes {
        return Err(FsError::TooLarge {
            path: display(path),
            actual: content.len() as u64,
            limit: limit_bytes,
        });
    }
    let file = std::fs::File::create(path).map_err(|e| map_io(path, e))?;
    use std::io::Write as _;
    (&file)
        .write_all(content.as_bytes())
        .map_err(|e| map_io(path, e))?;
    file.sync_all().map_err(|e| map_io(path, e))?;
    Ok(content.len() as u64)
}

/// [`write_text`] with [`DEFAULT_WRITE_LIMIT_BYTES`].
///
/// # Errors
///
/// See [`write_text`].
pub fn write_text_default(path: &Path, content: &str) -> Result<u64, FsError> {
    write_text(path, content, DEFAULT_WRITE_LIMIT_BYTES)
}

/// Create a directory and its missing parents, like `mkdir -p`.
///
/// Idempotent: an existing directory is success, not an error. This is the
/// intentional way to create directories; [`write_text`] never does it
/// implicitly. Returns the canonical path.
///
/// # Errors
///
/// Returns [`FsError`] when creation fails or a non-directory blocks the way.
pub fn create_dir(path: &Path) -> Result<PathBuf, FsError> {
    std::fs::create_dir_all(path).map_err(|e| map_io(path, e))?;
    let canonical = canonicalize(path)?;
    if canonical.is_dir() {
        Ok(canonical)
    } else {
        Err(FsError::Io {
            path: display(&canonical),
            reason: "exists and is not a directory".to_string(),
        })
    }
}

/// Canonicalize, mapping "missing" to [`FsError::NotFound`].
fn canonicalize(path: &Path) -> Result<PathBuf, FsError> {
    std::fs::canonicalize(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound {
            path: display(path),
        },
        std::io::ErrorKind::PermissionDenied => FsError::PermissionDenied {
            path: display(path),
        },
        _ => FsError::Io {
            path: display(path),
            reason: e.to_string(),
        },
    })
}

/// Map a post-resolution I/O error onto the read-only taxonomy.
fn map_io(canonical: &Path, e: std::io::Error) -> FsError {
    let path = display(canonical);
    match e.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound { path },
        std::io::ErrorKind::PermissionDenied => FsError::PermissionDenied { path },
        _ => FsError::Io {
            path,
            reason: e.to_string(),
        },
    }
}

fn display(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("please-fs-{}-{name}", std::process::id()))
    }

    #[test]
    fn inspects_file_metadata() {
        let file = scratch("meta.txt");
        std::fs::write(&file, "hello").unwrap();
        let meta = inspect(&file).unwrap();
        assert!(!meta.is_dir);
        assert_eq!(meta.len, 5);
        assert!(meta.path.is_absolute());
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn inspects_directories() {
        let dir = scratch("dir");
        std::fs::create_dir_all(&dir).unwrap();
        let meta = inspect(&dir).unwrap();
        assert!(meta.is_dir);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn missing_path_is_not_found() {
        let err = inspect(&scratch("absent").join("nope")).unwrap_err();
        assert!(matches!(err, FsError::NotFound { .. }));
    }

    #[test]
    fn reads_text_within_limit() {
        let file = scratch("read.txt");
        std::fs::write(&file, "hello").unwrap();
        assert_eq!(read_text(&file, 100).unwrap(), "hello");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn oversize_read_is_refused() {
        let file = scratch("big.txt");
        std::fs::write(&file, "0123456789").unwrap();
        let err = read_text(&file, 4).unwrap_err();
        assert!(matches!(
            err,
            FsError::TooLarge {
                actual: 10,
                limit: 4,
                ..
            }
        ));
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn invalid_utf8_is_rejected() {
        let file = scratch("binary.bin");
        std::fs::write(&file, [0xff, 0xfe]).unwrap();
        let err = read_text(&file, 100).unwrap_err();
        assert!(matches!(err, FsError::InvalidUtf8 { .. }));
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn writes_and_replaces_content() {
        let file = scratch("write.txt");
        assert_eq!(write_text(&file, "one", 100).unwrap(), 3);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one");
        assert_eq!(write_text(&file, "two!", 100).unwrap(), 4);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two!");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn oversize_write_is_refused_before_touching_disk() {
        let file = scratch("write-big.txt");
        let err = write_text(&file, "0123456789", 4).unwrap_err();
        assert!(matches!(
            err,
            FsError::TooLarge {
                actual: 10,
                limit: 4,
                ..
            }
        ));
        assert!(!file.exists());
    }

    #[test]
    fn write_without_parent_fails() {
        let err = write_text(&scratch("absent").join("x.txt"), "hi", 100).unwrap_err();
        assert!(matches!(err, FsError::NotFound { .. }));
    }

    #[test]
    fn creates_nested_dirs_idempotently() {
        let dir = scratch("mkdir").join("a").join("b");
        let canonical = create_dir(&dir).unwrap();
        assert!(canonical.is_dir());
        assert_eq!(create_dir(&dir).unwrap(), canonical);
        std::fs::remove_dir_all(scratch("mkdir")).unwrap();
    }

    #[test]
    fn create_dir_fails_where_a_file_blocks() {
        let file = scratch("blocker.txt");
        std::fs::write(&file, "x").unwrap();
        assert!(create_dir(&file).is_err());
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn directory_read_is_not_a_file() {
        let dir = scratch("notafile");
        std::fs::create_dir_all(&dir).unwrap();
        let err = read_text(&dir, 100).unwrap_err();
        assert!(matches!(err, FsError::NotAFile { .. }));
        std::fs::remove_dir(&dir).unwrap();
    }
}
