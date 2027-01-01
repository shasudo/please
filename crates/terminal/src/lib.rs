//! Controlled program execution: argv without a shell.
//!
//! The daemon runs agent-requested commands here. There is deliberately no
//! shell: `program` names one executable and `args` pass through untouched,
//! so metacharacters are data, never syntax. Every run carries a timeout
//! (the child is killed on expiry), per-stream output caps, and a reaped
//! exit status as first-hand evidence — never an assumed outcome.
//!
//! Environment is inherited from the daemon process plus explicit overrides:
//! agents get the `PATH` they need, and each override is recorded in the
//! operation parameters for the audit trail.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Default per-run wall-clock budget.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;

/// Hard ceiling: no single run may outlive this.
pub const MAX_TIMEOUT_SECS: u64 = 600;

/// Default per-stream output cap; the rest is cut and flagged, not kept.
pub const OUTPUT_LIMIT_BYTES: u64 = 1024 * 1024;

/// How often a running child is polled for exit.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// One program invocation.
#[derive(Debug, Clone)]
pub struct ExecRequest {
    /// Executable name (`echo`) or path (`/bin/echo`). Never shell syntax.
    pub program: String,
    /// Arguments passed untouched to the executable.
    pub args: Vec<String>,
    /// Working directory. Must exist; otherwise the daemon's is inherited.
    pub cwd: Option<PathBuf>,
    /// Extra `KEY=value` pairs layered over the inherited environment.
    pub env_add: Vec<(String, String)>,
    /// Wall-clock budget; the child is killed past it.
    pub timeout: Duration,
    /// Per-stream output cap in bytes.
    pub output_limit: u64,
}

impl ExecRequest {
    /// Usual request: inherited directory and environment, default budget.
    #[must_use]
    pub fn new(program: &str, args: Vec<String>) -> Self {
        Self {
            program: program.to_string(),
            args,
            cwd: None,
            env_add: vec![],
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            output_limit: OUTPUT_LIMIT_BYTES,
        }
    }
}

/// What the OS actually reported: reaped exit status plus capped output.
///
/// A nonzero `exit_code` is data, not failure: the command ran and the OS
/// reaped it. Only `timed_out` or an [`TerminalError`] means PLEASE itself
/// could not complete the run.
#[derive(Debug, Clone)]
pub struct ExecOutcome {
    /// Resolved executable that ran, for the audit trail.
    pub resolved: PathBuf,
    /// Reaped exit code, or `None` when killed by a signal (e.g. timeout).
    pub exit_code: Option<i32>,
    /// Captured standard output, lossy UTF-8, capped at the request limit.
    pub stdout: String,
    /// Whether standard output exceeded the cap.
    pub stdout_truncated: bool,
    /// Captured standard error, lossy UTF-8, capped at the request limit.
    pub stderr: String,
    /// Whether standard error exceeded the cap.
    pub stderr_truncated: bool,
    /// Whether the timeout killed the child; output is partial.
    pub timed_out: bool,
}

/// Ways a run fails before producing an outcome.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TerminalError {
    /// No executable was named.
    #[error("no program given")]
    EmptyProgram,
    /// The executable resolves to nothing runnable.
    #[error("program not found: {program}")]
    NotFound { program: String },
    /// The requested working directory does not exist.
    #[error("working directory not found: {path}")]
    CwdNotDir { path: String },
    /// The child could not start.
    #[error("spawn failed: {reason}")]
    SpawnFailed { reason: String },
    /// The child could not be reaped.
    #[error("wait failed: {reason}")]
    WaitFailed { reason: String },
}

/// Resolve `program` to a runnable path: a slash means a direct path, a
/// bare name means a `PATH` lookup of executable files.
fn resolve_program(program: &str) -> Result<PathBuf, TerminalError> {
    if program.is_empty() {
        return Err(TerminalError::EmptyProgram);
    }
    if program.contains('/') {
        let path = PathBuf::from(program);
        if is_runnable(&path) {
            return Ok(path);
        }
        return Err(TerminalError::NotFound {
            program: program.to_string(),
        });
    }
    let paths = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(program);
        if is_runnable(&candidate) {
            return Ok(candidate);
        }
    }
    Err(TerminalError::NotFound {
        program: program.to_string(),
    })
}

/// A path counts as runnable when it is a file with an execute bit.
/// Non-Unix platforms fall back to file existence.
fn is_runnable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Read a stream to the cap plus one byte, so callers can tell truncation
/// from an exactly-full read without keeping unbounded output.
fn read_capped(stream: &mut Option<impl std::io::Read>, limit: u64) -> (String, bool) {
    let Some(pipe) = stream.as_mut() else {
        return (String::new(), false);
    };
    let mut capped = pipe.take(limit.saturating_add(1));
    let mut bytes = Vec::new();
    if capped.read_to_end(&mut bytes).is_err() {
        return (String::new(), false);
    }
    let truncated = bytes.len() as u64 > limit;
    if truncated {
        bytes.truncate(limit as usize);
    }
    (String::from_utf8_lossy(&bytes).into_owned(), truncated)
}

/// Run one request synchronously: spawn, poll to the timeout, kill past it,
/// reap the status, and cap both streams.
///
/// Returns the outcome whenever a child ran — including timeout kills and
/// nonzero exits. Errors only when nothing ran at all.
pub fn run(request: &ExecRequest) -> Result<ExecOutcome, TerminalError> {
    let resolved = resolve_program(&request.program)?;
    if let Some(cwd) = &request.cwd {
        if !cwd.is_dir() {
            return Err(TerminalError::CwdNotDir {
                path: cwd.display().to_string(),
            });
        }
    }
    let mut child = std::process::Command::new(&resolved)
        .args(&request.args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .envs(request.env_add.iter().cloned())
        .current_dir(request.cwd.as_deref().unwrap_or_else(|| Path::new(".")))
        .spawn()
        .map_err(|e| TerminalError::SpawnFailed {
            reason: e.to_string(),
        })?;
    let start = Instant::now();
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) => {
                if start.elapsed() >= request.timeout {
                    let _ = child.kill();
                    break true;
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                return Err(TerminalError::WaitFailed {
                    reason: e.to_string(),
                });
            }
        }
    };
    let status = child.wait().map_err(|e| TerminalError::WaitFailed {
        reason: e.to_string(),
    })?;
    let (stdout, stdout_truncated) = read_capped(&mut child.stdout, request.output_limit);
    let (stderr, stderr_truncated) = read_capped(&mut child.stderr, request.output_limit);
    Ok(ExecOutcome {
        resolved,
        exit_code: status.code(),
        stdout,
        stdout_truncated,
        stderr,
        stderr_truncated,
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quick(program: &str, args: &[&str]) -> ExecOutcome {
        let request = ExecRequest::new(program, args.iter().map(|s| s.to_string()).collect());
        run(&request).unwrap()
    }

    #[test]
    fn echo_runs_and_reports_output() {
        let outcome = quick("/bin/echo", &["hello"]);
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(outcome.stdout, "hello\n");
        assert!(!outcome.stdout_truncated);
        assert!(!outcome.timed_out);
        assert!(outcome.resolved.is_absolute());
    }

    #[test]
    fn bare_names_resolve_via_path() {
        let outcome = quick("echo", &["hi"]);
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(outcome.stdout, "hi\n");
    }

    #[test]
    fn nonzero_exits_are_data_not_errors() {
        let outcome = quick("/usr/bin/false", &[]);
        assert_eq!(outcome.exit_code, Some(1));
        assert!(!outcome.timed_out);
    }

    #[test]
    fn no_shell_splitting_or_expansion() {
        // With a shell this would run `echo` with argument `hi`; direct
        // exec looks up the literal name and finds nothing.
        assert_eq!(
            run(&ExecRequest::new("echo hi", vec![])).unwrap_err(),
            TerminalError::NotFound {
                program: "echo hi".to_string(),
            }
        );
        // And metacharacters reach the program as data.
        let outcome = quick("/bin/echo", &["$HOME; rm -rf /"]);
        assert!(outcome.stdout.contains("$HOME; rm -rf /"));
    }

    #[test]
    fn timeout_kills_and_keeps_partial_evidence() {
        let mut request = ExecRequest::new("/bin/sleep", vec!["30".to_string()]);
        request.timeout = Duration::from_secs(1);
        let outcome = run(&request).unwrap();
        assert!(outcome.timed_out);
        // Killed by signal, so no exit code.
        assert_eq!(outcome.exit_code, None);
    }

    #[test]
    fn output_past_the_cap_is_cut_and_flagged() {
        let mut request = ExecRequest::new(
            "/bin/echo",
            vec!["hello world, this is longer than ten bytes".to_string()],
        );
        request.output_limit = 10;
        let outcome = run(&request).unwrap();
        assert!(outcome.stdout_truncated);
        assert_eq!(outcome.stdout.len(), 10);
        assert!(!outcome.stderr_truncated);
    }

    #[test]
    fn missing_program_and_directory_are_clean_errors() {
        assert_eq!(
            run(&ExecRequest::new("", vec![])).unwrap_err(),
            TerminalError::EmptyProgram
        );
        assert!(matches!(
            run(&ExecRequest::new("no-such-please-program", vec![])).unwrap_err(),
            TerminalError::NotFound { .. }
        ));
        let mut request = ExecRequest::new("/bin/echo", vec!["hi".to_string()]);
        request.cwd = Some(PathBuf::from("/no-such-please-dir"));
        assert!(matches!(
            run(&request).unwrap_err(),
            TerminalError::CwdNotDir { .. }
        ));
    }

    #[test]
    fn env_overrides_reach_the_child() {
        let mut request = ExecRequest::new("/usr/bin/env", vec![]);
        request
            .env_add
            .push(("PLEASE_TEST_MARKER".to_string(), "present".to_string()));
        let outcome = run(&request).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.stdout.contains("PLEASE_TEST_MARKER=present"));
    }

    #[test]
    fn working_directory_applies() {
        let mut request = ExecRequest::new("/bin/pwd", vec![]);
        request.cwd = Some(PathBuf::from("/tmp"));
        let outcome = run(&request).unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert!(outcome.stdout.contains("tmp"));
    }
}
