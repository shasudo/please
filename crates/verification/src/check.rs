//! Verification checks: inspect the world, report what is actually there.
//!
//! A check never trusts a previous command's exit code. It looks at the
//! resulting state and says what it observed. New checks implement
//! [`Check`]; the runner in [`crate::verification`] aggregates them.

use std::path::PathBuf;

/// What one check observed, in its own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    /// Whether reality matched the expectation.
    pub passed: bool,
    /// Human-readable observation, safe for logs. Long values are truncated
    /// by the checks themselves so secrets never flood the audit trail.
    pub observed: String,
}

/// One falsifiable expectation about resulting state.
pub trait Check: std::fmt::Debug {
    /// Stable name for logs and reports, e.g. `path.exists`.
    fn name(&self) -> &str;
    /// Inspect state now. Infallible: I/O errors become failed outcomes with
    /// the error as the observation, never panics or silent passes.
    fn run(&self) -> CheckOutcome;
}

/// Expect a filesystem path to exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathExists {
    path: PathBuf,
}

impl PathExists {
    #[must_use]
    pub fn new(path: &std::path::Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl Check for PathExists {
    fn name(&self) -> &str {
        "path.exists"
    }

    fn run(&self) -> CheckOutcome {
        match std::fs::metadata(&self.path) {
            Ok(meta) => {
                let kind = if meta.is_dir() { "dir" } else { "file" };
                CheckOutcome {
                    passed: true,
                    observed: format!("exists ({kind}): {}", self.path.display()),
                }
            }
            Err(e) => CheckOutcome {
                passed: false,
                observed: format!("missing {}: {e}", self.path.display()),
            },
        }
    }
}

/// Expect a file's exact contents. The observation truncates long values so a
/// multi-megabyte mismatch does not land verbatim in the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContentsEqual {
    path: PathBuf,
    expected: String,
}

/// Characters of file content kept in a mismatch observation.
pub const OBSERVED_CONTENT_LIMIT: usize = 200;

impl FileContentsEqual {
    #[must_use]
    pub fn new(path: &std::path::Path, expected: &str) -> Self {
        Self {
            path: path.to_path_buf(),
            expected: expected.to_string(),
        }
    }
}

impl Check for FileContentsEqual {
    fn name(&self) -> &str {
        "file.contents_equal"
    }

    fn run(&self) -> CheckOutcome {
        match std::fs::read_to_string(&self.path) {
            Ok(actual) if actual == self.expected => CheckOutcome {
                passed: true,
                observed: format!("contents match: {}", self.path.display()),
            },
            Ok(actual) => {
                let mut observed: String = actual.chars().take(OBSERVED_CONTENT_LIMIT).collect();
                if actual.len() > OBSERVED_CONTENT_LIMIT {
                    observed.push('…');
                }
                CheckOutcome {
                    passed: false,
                    observed: format!("mismatch {}: {observed:?}", self.path.display()),
                }
            }
            Err(e) => CheckOutcome {
                passed: false,
                observed: format!("unreadable {}: {e}", self.path.display()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("please-verify-{}-{}", std::process::id(), name))
    }

    #[test]
    fn existing_path_passes() {
        let dir = scratch("exists");
        std::fs::create_dir_all(&dir).unwrap();
        let outcome = PathExists::new(&dir).run();
        assert!(outcome.passed);
        assert!(outcome.observed.contains("dir"));
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn missing_path_fails_with_reason() {
        let outcome = PathExists::new(&scratch("absent").join("nope")).run();
        assert!(!outcome.passed);
        assert!(outcome.observed.contains("missing"));
    }

    #[test]
    fn matching_contents_pass() {
        let file = scratch("match.txt");
        std::fs::write(&file, "hello").unwrap();
        let outcome = FileContentsEqual::new(&file, "hello").run();
        assert!(outcome.passed);
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn mismatch_reports_truncated_content() {
        let file = scratch("mismatch.txt");
        let long = "x".repeat(OBSERVED_CONTENT_LIMIT + 50);
        std::fs::write(&file, &long).unwrap();
        let outcome = FileContentsEqual::new(&file, "short").run();
        assert!(!outcome.passed);
        assert!(outcome.observed.contains('…'));
        std::fs::remove_file(&file).unwrap();
    }
}
