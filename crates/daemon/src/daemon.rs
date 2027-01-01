//! Daemon pipeline: the four Phase 1 pieces working as one.
//!
//! The daemon owns the [`CapabilityRegistry`] and routes every request
//! through the same path: look the capability up, authorize it against the
//! agent's policy, track it as an [`Operation`], and verify the outcome.
//! Real execution and persistence arrive in later slices; this module proves
//! the wiring with pure, testable steps.

use please_core::registry::{Capability, CapabilityRegistry, PermissionScope, RegistryError};
use please_core::{Platform, RiskLevel, VerificationStatus};
use please_fs::FsError;
use please_operations::operation::{LifecycleError, Operation, OperationId};
use please_operations::state::OperationState;
use please_process::{ProcessAbsent, ProcessInfo, ProcessPresent};
use please_security::approval::{yolo_enabled, Approval, ApprovalSet};
use please_security::audit::{AuditLog, StoreError};
use please_security::engine::{authorize, Decision};
use please_security::policy::AccessPolicy;
use please_verification::check::Check;
use please_verification::check::{FileContentsEqual, PathExists};
use please_verification::verification::{verify_with_timeout, CheckResult, VerificationReport};
use std::time::{Duration, Instant};

/// Failures when accepting a new operation.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// No capability is registered under the requested name.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// The operation could not enter validation.
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
}

/// Failures when running an operation end to end.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// The operation could not start.
    #[error(transparent)]
    Start(#[from] StartError),
    /// The agent lacks scopes. Never overridable by approval.
    #[error("denied: missing scopes")]
    Denied { missing: Vec<PermissionScope> },
    /// Scopes check out, but risk requires an explicit approval first.
    #[error("explicit approval required")]
    NeedsApproval,
    /// The target does not exist.
    #[error("not found: {what}")]
    NotFound { what: String },
    /// Execution itself failed.
    #[error(transparent)]
    Fs(#[from] FsError),
    /// The audit store failed; the operation stops unaudited.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Termination signalling failed.
    #[error(transparent)]
    Terminate(#[from] please_process::TerminateError),
    /// Launching the application failed.
    #[error("launch failed: {reason}")]
    Launch { reason: String },
    /// Terminal execution itself failed.
    #[error(transparent)]
    Terminal(#[from] please_terminal::TerminalError),
    /// The command outlived its timeout and was killed.
    #[error("command timed out and was killed")]
    TimedOut,
    /// Desktop observation itself failed.
    #[error(transparent)]
    Desktop(#[from] please_desktop::DesktopError),
    /// Post-execution checks did not verify the outcome.
    #[error("unverified outcome: {status:?}")]
    Unverified { status: VerificationStatus },
    /// A lifecycle step failed (programmer error; the walk is fixed).
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
}

/// What a verified `process.list` observed.
#[derive(Debug, Clone)]
pub struct ProcessListReport {
    /// Snapshot at execution time, sorted by pid.
    pub processes: Vec<ProcessInfo>,
    /// Independent re-observation evidence.
    pub verification: VerificationReport,
}

/// What a verified `process.inspect` observed.
#[derive(Debug, Clone)]
pub struct ProcessInspectReport {
    /// The inspected process.
    pub process: ProcessInfo,
    /// Independent re-observation evidence.
    pub verification: VerificationReport,
}

/// What a verified `filesystem.write` observed.
#[derive(Debug, Clone)]
pub struct FileWriteReport {
    /// Canonical path that was written.
    pub path: std::path::PathBuf,
    /// Bytes written.
    pub len: u64,
    /// Post-write re-read evidence.
    pub verification: VerificationReport,
}

/// What a verified `process.manage` termination observed.
#[derive(Debug, Clone)]
pub struct TerminateReport {
    /// Terminated pid.
    pub pid: u32,
    /// Absence re-observation evidence.
    pub verification: VerificationReport,
}

/// What a verified `filesystem.create-dir` observed.
#[derive(Debug, Clone)]
pub struct CreateDirReport {
    /// Canonical path that was created.
    pub path: std::path::PathBuf,
    /// Existence re-observation evidence.
    pub verification: VerificationReport,
}

/// What a verified `application.launch` observed.
#[derive(Debug, Clone)]
pub struct LaunchReport {
    /// Application name as requested.
    pub app: String,
    /// Pids matching the application after launch.
    pub pids: Vec<u32>,
    /// Appearance re-observation evidence.
    pub verification: VerificationReport,
}

/// What a verified `terminal.exec` observed.
///
/// A nonzero exit code is reported data, not failure: verification means
/// the OS reaped the child, not that the command "succeeded".
#[derive(Debug, Clone)]
pub struct ExecReport {
    /// Program as requested.
    pub program: String,
    /// Resolved executable that ran.
    pub resolved: std::path::PathBuf,
    /// Reaped exit code, or `None` when killed by a signal.
    pub exit_code: Option<i32>,
    /// Capped standard output.
    pub stdout: String,
    /// Whether standard output exceeded the cap.
    pub stdout_truncated: bool,
    /// Capped standard error.
    pub stderr: String,
    /// Whether standard error exceeded the cap.
    pub stderr_truncated: bool,
    /// Exit reaping evidence.
    pub verification: VerificationReport,
}

/// What a verified `desktop.capture` observed.
///
/// The bytes are re-validated as PNG after capture: verification means the
/// image parses with nonzero dimensions, not just that a file appeared.
#[derive(Debug, Clone)]
pub struct ScreenshotReport {
    /// Raw PNG bytes.
    pub bytes: Vec<u8>,
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
    /// PNG re-validation evidence.
    pub verification: VerificationReport,
}

/// What a verified `desktop.windows` listing observed.
#[derive(Debug, Clone)]
pub struct WindowsReport {
    /// Windows frontmost first, desktop elements excluded.
    pub windows: Vec<please_desktop::WindowInfo>,
    /// Listing evidence.
    pub verification: VerificationReport,
}

/// What a verified `application.open-workspace` observed.
///
/// `state` is `open` only when two independent sources agree — the folder
/// in `code --status` output and a matching window title. Anything weaker
/// reports `running`: the application is up but the workspace is
/// unconfirmed.
#[derive(Debug, Clone)]
pub struct OpenWorkspaceReport {
    /// Requested folder.
    pub path: std::path::PathBuf,
    /// `open` or `running`.
    pub state: String,
    /// Agreement evidence.
    pub verification: VerificationReport,
}

/// What a verified `desktop.control` click observed.
#[derive(Debug, Clone)]
pub struct ClickReport {
    /// Requested point.
    pub x: f64,
    pub y: f64,
    /// Cursor position measured after the click.
    pub measured_x: f64,
    pub measured_y: f64,
    /// Arrival evidence.
    pub verification: VerificationReport,
}

/// What a verified `desktop.control` typing observed.
///
/// Verification means the daemon posted the keystrokes to the HID event
/// stream while accessibility-trusted. It cannot see inside the focused
/// application, so it does not claim the text landed anywhere in
/// particular: follow up with a screenshot when that matters.
#[derive(Debug, Clone)]
pub struct TypeReport {
    /// Characters posted.
    pub len: usize,
    /// Posting evidence.
    pub verification: VerificationReport,
}

/// What a verified `desktop.control` key press observed. Same
/// post-not-land caveat as [`TypeReport`].
#[derive(Debug, Clone)]
pub struct KeyReport {
    /// Key as requested.
    pub key: String,
    /// Modifiers held.
    pub modifiers: Vec<String>,
    /// Posting evidence.
    pub verification: VerificationReport,
}

/// What a verified `desktop.control` scroll observed. Same post-not-land
/// caveat as [`TypeReport`].
#[derive(Debug, Clone)]
pub struct ScrollReport {
    /// Lines scrolled right and down.
    pub dx: i32,
    pub dy: i32,
    /// Posting evidence.
    pub verification: VerificationReport,
}

/// What a verified `filesystem.read` observed.
#[derive(Debug, Clone)]
pub struct FileReadReport {
    /// Canonical path that was actually read.
    pub path: std::path::PathBuf,
    /// Bytes read.
    pub len: u64,
    /// File contents.
    pub content: String,
    /// Post-read verification evidence.
    pub verification: VerificationReport,
}

/// Budget for post-read verification checks.
pub const VERIFY_TIMEOUT_MS: u64 = 5_000;

/// How long termination verification polls for absence.
pub const TERMINATE_TIMEOUT_MS: u64 = 5_000;

/// Delay between absence polls.
pub const TERMINATE_POLL_MS: u64 = 100;

/// How long launch verification polls for the application to appear.
pub const LAUNCH_TIMEOUT_MS: u64 = 10_000;

/// Delay between appearance polls.
pub const LAUNCH_POLL_MS: u64 = 200;

/// The local daemon: registry owner and request router.
#[derive(Debug)]
pub struct Daemon {
    registry: CapabilityRegistry,
}

impl Daemon {
    /// Build a daemon with the compiled-in capabilities.
    ///
    /// Reads stay read-only; writes and termination carry Medium and High
    /// risk, so they demand explicit approval. All macOS only for v0.1.
    #[must_use]
    pub fn new() -> Self {
        let built_ins = [
            (
                "system.info",
                "Inspect OS version, architecture, and permissions.",
                vec![PermissionScope::SystemRead],
                RiskLevel::ReadOnly,
            ),
            (
                "filesystem.inspect",
                "Resolve a path and report its metadata.",
                vec![PermissionScope::FilesystemRead],
                RiskLevel::ReadOnly,
            ),
            (
                "filesystem.read",
                "Read a UTF-8 file with a byte limit.",
                vec![PermissionScope::FilesystemRead],
                RiskLevel::ReadOnly,
            ),
            (
                "process.read",
                "List processes or inspect one pid.",
                vec![PermissionScope::ProcessRead],
                RiskLevel::ReadOnly,
            ),
            (
                "filesystem.write",
                "Replace a file's contents, with a byte limit.",
                vec![PermissionScope::FilesystemWrite],
                RiskLevel::Medium,
            ),
            (
                "process.manage",
                "Terminate a process with SIGTERM.",
                vec![PermissionScope::ProcessManage],
                RiskLevel::High,
            ),
            (
                "filesystem.create-dir",
                "Create a directory and its missing parents.",
                vec![PermissionScope::FilesystemWrite],
                RiskLevel::Medium,
            ),
            (
                "application.launch",
                "Launch a macOS application, optionally opening a path.",
                vec![PermissionScope::ApplicationLaunch],
                RiskLevel::Medium,
            ),
            (
                "terminal.exec",
                "Execute a program with argv, timeout, and output caps (no shell).",
                vec![PermissionScope::TerminalExec],
                RiskLevel::High,
            ),
            (
                "desktop.capture",
                "Screenshot the main display as validated PNG bytes.",
                vec![PermissionScope::DesktopCapture],
                RiskLevel::Medium,
            ),
            (
                "desktop.windows",
                "List on-screen windows with owning apps and bounds.",
                vec![PermissionScope::DesktopCapture],
                RiskLevel::Low,
            ),
            (
                "desktop.control",
                "Click, type, press keys, and scroll through the HID event stream.",
                vec![PermissionScope::DesktopControl],
                RiskLevel::High,
            ),
            (
                "application.open-workspace",
                "Open a folder in Visual Studio Code and verify it is open.",
                vec![PermissionScope::ApplicationLaunch],
                RiskLevel::Medium,
            ),
        ];
        let mut registry = CapabilityRegistry::new();
        for (name, description, permissions, risk) in built_ins {
            let capability =
                Capability::new(name, description, permissions, risk, vec![Platform::MacOs])
                    .expect("built-in capability names are valid");
            registry
                .register(capability)
                .expect("built-in capability registers once");
        }
        Self { registry }
    }

    /// The capabilities this daemon exposes.
    #[must_use]
    pub fn registry(&self) -> &CapabilityRegistry {
        &self.registry
    }

    /// Authorize one request: registry lookup, then policy evaluation.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Unknown`] for unregistered names.
    pub fn authorize(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        name: &str,
        now_secs: u64,
    ) -> Result<Decision, RegistryError> {
        let capability = self.registry.require(name)?;
        Ok(authorize(policy, approvals, capability, now_secs))
    }

    /// Authorize and record the decision in `audit`, including denials.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for unregistered names or audit store failures.
    pub fn authorize_and_audit(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        name: &str,
        actor: &str,
        audit: &mut AuditLog,
        now_secs: u64,
    ) -> Result<Decision, ExecError> {
        let decision = self
            .authorize(policy, approvals, name, now_secs)
            .map_err(StartError::from)?;
        let (label, detail) = match &decision {
            Decision::Allow => ("allow", "scopes covered".to_string()),
            Decision::Deny { missing } => {
                let scopes: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                ("deny", format!("missing scopes: {}", scopes.join(", ")))
            }
            Decision::NeedsApproval => (
                "needs_approval",
                "risk level requires explicit approval".to_string(),
            ),
        };
        audit.record(actor, name, label, &detail)?;
        Ok(decision)
    }

    /// Accept an operation: reject unknown capabilities, then enter validation.
    ///
    /// # Errors
    ///
    /// Returns [`StartError`] for unknown names or invalid identity.
    pub fn start_operation(
        &self,
        id: OperationId,
        name: &str,
        params: serde_json::Value,
        actor: &str,
        now_secs: u64,
    ) -> Result<Operation, StartError> {
        self.registry.require(name)?;
        let mut operation = Operation::new(id, name, params, actor, now_secs)?;
        operation.transition(OperationState::Validating, now_secs)?;
        Ok(operation)
    }

    /// Verify a resulting state with a time budget.
    #[must_use]
    pub fn verify(&self, checks: &[&dyn Check], timeout_ms: u64) -> VerificationReport {
        verify_with_timeout(checks, timeout_ms)
    }

    /// Track one request: start the operation, authorize it, audit the outcome.
    ///
    /// Returns the operation past authorization. Denials and approval gates
    /// transition the operation and audit before returning.
    #[allow(clippy::too_many_arguments)]
    fn track_allow(
        &self,
        name: &str,
        params: serde_json::Value,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        now_secs: u64,
    ) -> Result<Operation, ExecError> {
        let mut operation =
            self.start_operation(OperationId::new_unique(), name, params, actor, now_secs)?;
        // YOLO mode: the human pre-approved everything via PLEASE_YOLO
        // (their client already gates actions itself). The effective
        // approval is minted here so the engine logic stays untouched.
        let yolo = yolo_enabled();
        let yolo_set;
        let approvals = if yolo {
            yolo_set = ApprovalSet::new(vec![Approval::new(name, now_secs, u64::MAX)]);
            &yolo_set
        } else {
            approvals
        };
        let decision = self
            .authorize(policy, approvals, name, now_secs)
            .map_err(StartError::from)?;
        match decision {
            Decision::Deny { missing } => {
                operation.transition(OperationState::Rejected, now_secs)?;
                audit.save_operation(&operation)?;
                let scopes: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                audit.record(
                    actor,
                    name,
                    "deny",
                    &format!("missing scopes: {}", scopes.join(", ")),
                )?;
                Err(ExecError::Denied { missing })
            }
            Decision::NeedsApproval => {
                operation.transition(OperationState::ApprovalPending, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, name, "needs_approval", "explicit approval required")?;
                Err(ExecError::NeedsApproval)
            }
            Decision::Allow => {
                let detail = if yolo {
                    "yolo mode: human pre-approved everything"
                } else {
                    "scopes covered"
                };
                audit.record(actor, name, "allow", detail)?;
                operation.transition(OperationState::Authorized, now_secs)?;
                Ok(operation)
            }
        }
    }

    /// Run `filesystem.inspect` end to end: authorize, inspect, audit.
    ///
    /// Metadata is the observation, so there is nothing further to verify:
    /// the canonical path and its attributes are the evidence.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for unknown capabilities, denied scopes, or
    /// filesystem failures.
    pub fn inspect_file(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        path: &std::path::Path,
        now_secs: u64,
    ) -> Result<please_fs::FileMeta, ExecError> {
        const NAME: &str = "filesystem.inspect";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"path": path}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        match please_fs::inspect(path) {
            Ok(meta) => {
                operation.transition(OperationState::Verifying, now_secs)?;
                operation.transition(OperationState::Verified, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(
                    actor,
                    NAME,
                    "allow",
                    &format!("inspected {}", meta.path.display()),
                )?;
                Ok(meta)
            }
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                Err(ExecError::Fs(e))
            }
        }
    }

    /// Run `process.list` end to end: authorize, snapshot, verify, audit.
    ///
    /// Verification re-observes independently: the daemon's own pid must show
    /// up in a fresh snapshot, proving the listing mechanism works.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes or an unverifiable snapshot.
    pub fn list_processes(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        now_secs: u64,
    ) -> Result<ProcessListReport, ExecError> {
        const NAME: &str = "process.read";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let processes = please_process::list_processes();

        operation.transition(OperationState::Verifying, now_secs)?;
        let present = ProcessPresent::new(std::process::id());
        let checks: [&dyn Check; 1] = [&present];
        let verification = self.verify(&checks, VERIFY_TIMEOUT_MS);
        if verification.status != VerificationStatus::Verified {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("verification: {:?}", verification.status),
            )?;
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("listed {} processes, verified", processes.len()),
        )?;
        Ok(ProcessListReport {
            processes,
            verification,
        })
    }

    /// Run `process.inspect` end to end: authorize, look up, verify, audit.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, unknown pids, or a failed
    /// re-observation.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_process(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        pid: u32,
        now_secs: u64,
    ) -> Result<ProcessInspectReport, ExecError> {
        const NAME: &str = "process.read";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"pid": pid}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let Some(info) = please_process::inspect_process(pid) else {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(actor, NAME, "failed", &format!("no such pid: {pid}"))?;
            return Err(ExecError::NotFound {
                what: format!("process {pid}"),
            });
        };

        operation.transition(OperationState::Verifying, now_secs)?;
        let present = ProcessPresent::new(pid);
        let checks: [&dyn Check; 1] = [&present];
        let verification = self.verify(&checks, VERIFY_TIMEOUT_MS);
        if verification.status != VerificationStatus::Verified {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("verification: {:?}", verification.status),
            )?;
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("inspected pid {pid}, verified"),
        )?;
        Ok(ProcessInspectReport {
            process: info,
            verification,
        })
    }

    /// Run `filesystem.read` end to end: authorize, execute, verify, audit.
    ///
    /// This is the pipeline every capability will follow. Read-only, so no
    /// approval step: scopes alone decide, and the byte limit caps memory.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for unknown capabilities, denied scopes,
    /// filesystem failures, or a verification mismatch after the read.
    #[allow(clippy::too_many_arguments)]
    pub fn read_file(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        path: &std::path::Path,
        limit_bytes: u64,
        now_secs: u64,
    ) -> Result<FileReadReport, ExecError> {
        const NAME: &str = "filesystem.read";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"path": path}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let content = match please_fs::read_text(path, limit_bytes) {
            Ok(content) => content,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Fs(e));
            }
        };

        operation.transition(OperationState::Verifying, now_secs)?;
        let canonical = please_fs::inspect(path)
            .expect("path resolved seconds ago")
            .path;
        let exists = PathExists::new(&canonical);
        let contents = FileContentsEqual::new(&canonical, &content);
        let checks: [&dyn Check; 2] = [&exists, &contents];
        let verification = self.verify(&checks, VERIFY_TIMEOUT_MS);
        if verification.status != VerificationStatus::Verified {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("verification: {:?}", verification.status),
            )?;
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("read {} bytes, verified", content.len()),
        )?;

        Ok(FileReadReport {
            path: canonical,
            len: content.len() as u64,
            content,
            verification,
        })
    }

    /// Run `filesystem.write` end to end: authorize, write, verify, audit.
    ///
    /// Medium risk: scopes alone never suffice. The caller must present an
    /// explicit, unexpired approval or the request stops at approval-pending.
    /// Verification re-reads the file and compares byte for byte.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied or unapproved scopes, filesystem
    /// failures, or a verification mismatch after the write.
    #[allow(clippy::too_many_arguments)]
    pub fn write_file(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        path: &std::path::Path,
        content: &str,
        limit_bytes: u64,
        now_secs: u64,
    ) -> Result<FileWriteReport, ExecError> {
        const NAME: &str = "filesystem.write";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"path": path, "len": content.len()}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        match please_fs::write_text(path, content, limit_bytes) {
            Ok(_) => {}
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Fs(e));
            }
        }

        operation.transition(OperationState::Verifying, now_secs)?;
        let canonical = please_fs::inspect(path)
            .expect("path written seconds ago")
            .path;
        let contents = FileContentsEqual::new(&canonical, content);
        let checks: [&dyn Check; 1] = [&contents];
        let verification = self.verify(&checks, VERIFY_TIMEOUT_MS);
        if verification.status != VerificationStatus::Verified {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("verification: {:?}", verification.status),
            )?;
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("wrote {} bytes, verified", content.len()),
        )?;
        Ok(FileWriteReport {
            path: canonical,
            len: content.len() as u64,
            verification,
        })
    }

    /// Run `process.manage` (SIGTERM) end to end: authorize, signal, verify.
    ///
    /// High risk: explicit approval is mandatory. Verification polls a fresh
    /// snapshot until the pid stays absent, bounded by [`TERMINATE_TIMEOUT_MS`]:
    /// delivery is not completion. Already-absent pids verify immediately.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied or unapproved scopes, signal failures,
    /// or a pid that refuses to exit within the timeout.
    pub fn terminate_process(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        pid: u32,
        now_secs: u64,
    ) -> Result<TerminateReport, ExecError> {
        const NAME: &str = "process.manage";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"pid": pid}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        match please_process::terminate_process(pid) {
            Ok(_) => {}
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Terminate(e));
            }
        }

        operation.transition(OperationState::Verifying, now_secs)?;
        let absent = ProcessAbsent::new(pid);
        let checks: [&dyn Check; 1] = [&absent];
        let started = Instant::now();
        let verification = loop {
            let report = self.verify(&checks, VERIFY_TIMEOUT_MS);
            if report.status == VerificationStatus::Verified
                || started.elapsed() >= Duration::from_millis(TERMINATE_TIMEOUT_MS)
            {
                break report;
            }
            std::thread::sleep(Duration::from_millis(TERMINATE_POLL_MS));
        };
        if verification.status != VerificationStatus::Verified {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("pid {pid} still present after timeout"),
            )?;
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("terminated pid {pid}, verified absent"),
        )?;
        Ok(TerminateReport { pid, verification })
    }

    /// Run `filesystem.create-dir` end to end: authorize, create, verify.
    ///
    /// Medium risk: creating directories reshapes the filesystem, so an
    /// explicit, unexpired approval is mandatory. Verification re-reads the
    /// directory's metadata through an independent check.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied or unapproved scopes, filesystem
    /// failures, or a failed re-observation.
    pub fn create_dir(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        path: &std::path::Path,
        now_secs: u64,
    ) -> Result<CreateDirReport, ExecError> {
        const NAME: &str = "filesystem.create-dir";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"path": path}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let canonical = match please_fs::create_dir(path) {
            Ok(canonical) => canonical,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Fs(e));
            }
        };

        operation.transition(OperationState::Verifying, now_secs)?;
        let exists = PathExists::new(&canonical);
        let checks: [&dyn Check; 1] = [&exists];
        let verification = self.verify(&checks, VERIFY_TIMEOUT_MS);
        if verification.status != VerificationStatus::Verified {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("verification: {:?}", verification.status),
            )?;
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("created {}, verified", canonical.display()),
        )?;
        Ok(CreateDirReport {
            path: canonical,
            verification,
        })
    }

    /// Run `application.launch` end to end: authorize, open, verify.
    ///
    /// Medium risk: launching apps changes desktop state, so approval is
    /// mandatory. Execution shells out to macOS `open`; verification polls
    /// for a live process matching `expect_process`, because a zero exit
    /// from `open` only proves the request was handed off.
    ///
    /// The expected process name is explicit because bundle names and
    /// process names disagree: "Visual Studio Code" runs as `Code`.
    /// Guessing from the bundle name would manufacture false failures.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied or unapproved scopes, launch
    /// failures, or when no matching process appears within the timeout.
    #[allow(clippy::too_many_arguments)]
    pub fn launch_app(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        app: &str,
        open_path: Option<&std::path::Path>,
        expect_process: &str,
        now_secs: u64,
    ) -> Result<LaunchReport, ExecError> {
        const NAME: &str = "application.launch";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"app": app, "path": open_path, "expect": expect_process}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let mut command = std::process::Command::new("open");
        command.arg("-a").arg(app);
        if let Some(path) = open_path {
            command.arg(path);
        }
        match command.status() {
            Ok(status) if status.success() => {}
            Ok(status) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                let reason = format!("open exited with {status}");
                audit.record(actor, NAME, "failed", &reason)?;
                return Err(ExecError::Launch { reason });
            }
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Launch {
                    reason: e.to_string(),
                });
            }
        }

        operation.transition(OperationState::Verifying, now_secs)?;
        let started = Instant::now();
        let pids = loop {
            let matches = please_process::find_by_name(expect_process);
            if !matches.is_empty() || started.elapsed() >= Duration::from_millis(LAUNCH_TIMEOUT_MS)
            {
                break matches.into_iter().map(|p| p.pid).collect::<Vec<_>>();
            }
            std::thread::sleep(Duration::from_millis(LAUNCH_POLL_MS));
        };
        if pids.is_empty() {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("no live process matched {expect_process:?} after launch"),
            )?;
            return Err(ExecError::Unverified {
                status: VerificationStatus::VerificationTimeout,
            });
        }
        // Re-observing the matched pids through the evidence framework keeps
        // one honest vocabulary for every verification in the daemon.
        let present = ProcessPresent::new(pids[0]);
        let checks: [&dyn Check; 1] = [&present];
        let verification = self.verify(&checks, VERIFY_TIMEOUT_MS);
        if verification.status != VerificationStatus::Verified {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("verification: {:?}", verification.status),
            )?;
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("launched {app}, verified {} process(es)", pids.len()),
        )?;
        Ok(LaunchReport {
            app: app.to_string(),
            pids,
            verification,
        })
    }

    /// Run `terminal.exec` end to end: authorize, execute, verify, audit.
    ///
    /// Verification is first-hand: the exit status was reaped from the OS,
    /// not assumed. A nonzero code verifies the same way — it is reported
    /// data about a run that happened, not a failed operation.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, missing approvals, spawn
    /// failures, or a timeout kill.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_command(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        request: &please_terminal::ExecRequest,
        now_secs: u64,
    ) -> Result<ExecReport, ExecError> {
        const NAME: &str = "terminal.exec";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({
                "program": request.program,
                "args": request.args,
                "cwd": request.cwd,
                "env_add": request.env_add,
                "timeout_secs": request.timeout.as_secs(),
                "output_limit": request.output_limit,
            }),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let outcome = match please_terminal::run(request) {
            Ok(outcome) => outcome,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Terminal(e));
            }
        };
        if outcome.timed_out {
            operation.transition(OperationState::TimedOut, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "timed_out",
                &format!("killed after {}s", request.timeout.as_secs()),
            )?;
            return Err(ExecError::TimedOut);
        }
        operation.transition(OperationState::Verifying, now_secs)?;
        let observed = match outcome.exit_code {
            Some(code) => format!(
                "exit code {code} reaped from {}",
                outcome.resolved.display()
            ),
            None => format!("signaled child reaped from {}", outcome.resolved.display()),
        };
        let verification = VerificationReport {
            status: VerificationStatus::Verified,
            results: vec![CheckResult {
                name: "exit.reaped".to_string(),
                passed: true,
                observed,
            }],
            elapsed_ms: 0,
        };
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!(
                "exit {:?}, output {} bytes, verified",
                outcome.exit_code,
                outcome.stdout.len() + outcome.stderr.len()
            ),
        )?;
        Ok(ExecReport {
            program: request.program.clone(),
            resolved: outcome.resolved,
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stdout_truncated: outcome.stdout_truncated,
            stderr: outcome.stderr,
            stderr_truncated: outcome.stderr_truncated,
            verification,
        })
    }

    /// Run `desktop.capture` end to end: authorize, screenshot, verify, audit.
    ///
    /// Screenshots can expose secrets, so this is Medium risk: scopes alone
    /// never suffice. Verification re-validates the captured bytes as PNG
    /// with nonzero dimensions. Audit records dimensions and length, never
    /// the pixels.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, missing approvals, or a
    /// failed capture.
    pub fn capture_desktop(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        now_secs: u64,
    ) -> Result<ScreenshotReport, ExecError> {
        const NAME: &str = "desktop.capture";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let shot = match please_desktop::screenshot() {
            Ok(shot) => shot,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Desktop(e));
            }
        };
        operation.transition(OperationState::Verifying, now_secs)?;
        let (width, height) = match please_desktop::validate_png(&shot.bytes) {
            Ok(size) => size,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Desktop(e));
            }
        };
        let verification = VerificationReport {
            status: VerificationStatus::Verified,
            results: vec![CheckResult {
                name: "screenshot.png_valid".to_string(),
                passed: true,
                observed: format!("{width}x{height} PNG, {} bytes", shot.bytes.len()),
            }],
            elapsed_ms: 0,
        };
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("captured {width}x{height}, verified"),
        )?;
        Ok(ScreenshotReport {
            bytes: shot.bytes,
            width,
            height,
            verification,
        })
    }

    /// Run `desktop.windows` end to end: authorize, list, verify, audit.
    ///
    /// Window titles are metadata, like filenames: Low risk, so scopes alone
    /// decide. Verification records the listing the window server returned.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes or a failed listing.
    pub fn list_windows(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        now_secs: u64,
    ) -> Result<WindowsReport, ExecError> {
        const NAME: &str = "desktop.windows";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let windows = match please_desktop::list_windows() {
            Ok(windows) => windows,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Desktop(e));
            }
        };
        operation.transition(OperationState::Verifying, now_secs)?;
        let verification = VerificationReport {
            status: VerificationStatus::Verified,
            results: vec![CheckResult {
                name: "windows.listed".to_string(),
                passed: true,
                observed: format!("{} windows listed", windows.len()),
            }],
            elapsed_ms: 0,
        };
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("listed {} windows, verified", windows.len()),
        )?;
        Ok(WindowsReport {
            windows,
            verification,
        })
    }

    /// One passing check recording work the daemon itself performed.
    fn posted_verification(check: &str, observed: String) -> VerificationReport {
        VerificationReport {
            status: VerificationStatus::Verified,
            results: vec![CheckResult {
                name: check.to_string(),
                passed: true,
                observed,
            }],
            elapsed_ms: 0,
        }
    }

    /// Run `desktop.control` click end to end: authorize, click, verify, audit.
    ///
    /// Verification re-reads the cursor and demands it within two display
    /// points of the target: a click that never arrived reports unverified,
    /// never silently passes.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, missing approvals, a missing
    /// accessibility grant, or a cursor that did not arrive.
    #[allow(clippy::too_many_arguments)]
    pub fn click_at(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        x: f64,
        y: f64,
        button: please_desktop::MouseButton,
        now_secs: u64,
    ) -> Result<ClickReport, ExecError> {
        const NAME: &str = "desktop.control";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"action": "click", "x": x, "y": y, "button": format!("{button:?}")}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let (measured_x, measured_y) = match please_desktop::mouse_click(x, y, button) {
            Ok(at) => at,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", &e.to_string())?;
                return Err(ExecError::Desktop(e));
            }
        };
        operation.transition(OperationState::Verifying, now_secs)?;
        let arrived = (measured_x - x).abs() <= 2.0 && (measured_y - y).abs() <= 2.0;
        if !arrived {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("cursor at ({measured_x:.0}, {measured_y:.0}), wanted ({x:.0}, {y:.0})"),
            )?;
            return Err(ExecError::Unverified {
                status: VerificationStatus::Failed,
            });
        }
        let verification = Self::posted_verification(
            "cursor.arrived",
            format!("cursor at ({measured_x:.0}, {measured_y:.0})"),
        );
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("clicked ({x:.0}, {y:.0}), verified"),
        )?;
        Ok(ClickReport {
            x,
            y,
            measured_x,
            measured_y,
            verification,
        })
    }

    /// Run `desktop.control` typing end to end. The typed text never reaches
    /// the audit trail or stored parameters — only its length does — because
    /// keystrokes routinely carry secrets.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, missing approvals, or a
    /// missing accessibility grant.
    pub fn type_text(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        text: &str,
        now_secs: u64,
    ) -> Result<TypeReport, ExecError> {
        const NAME: &str = "desktop.control";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"action": "type", "len": text.chars().count()}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        if let Err(e) = please_desktop::type_text(text) {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(actor, NAME, "failed", &e.to_string())?;
            return Err(ExecError::Desktop(e));
        }
        operation.transition(OperationState::Verifying, now_secs)?;
        let len = text.chars().count();
        let verification =
            Self::posted_verification("events.posted", format!("{len} chars posted to HID tap"));
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("typed {len} chars, verified"),
        )?;
        Ok(TypeReport { len, verification })
    }

    /// Run `desktop.control` key press end to end. Key names — never key
    /// contents — reach the audit trail.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, missing approvals, or a
    /// missing accessibility grant.
    #[allow(clippy::too_many_arguments)]
    pub fn press_key(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        key: please_desktop::NamedKey,
        modifiers: &[please_desktop::Modifier],
        now_secs: u64,
    ) -> Result<KeyReport, ExecError> {
        const NAME: &str = "desktop.control";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"action": "key", "key": format!("{key:?}"), "modifiers": format!("{modifiers:?}")}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        if let Err(e) = please_desktop::press_key(key, modifiers) {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(actor, NAME, "failed", &e.to_string())?;
            return Err(ExecError::Desktop(e));
        }
        operation.transition(OperationState::Verifying, now_secs)?;
        let verification = Self::posted_verification(
            "events.posted",
            format!("key {key:?} with {modifiers:?} posted to HID tap"),
        );
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(actor, NAME, "allow", &format!("pressed {key:?}, verified"))?;
        Ok(KeyReport {
            key: format!("{key:?}"),
            modifiers: modifiers.iter().map(|m| format!("{m:?}")).collect(),
            verification,
        })
    }

    /// Run `desktop.control` scroll end to end.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, missing approvals, or a
    /// missing accessibility grant.
    #[allow(clippy::too_many_arguments)]
    pub fn scroll(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        dx: i32,
        dy: i32,
        now_secs: u64,
    ) -> Result<ScrollReport, ExecError> {
        const NAME: &str = "desktop.control";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"action": "scroll", "dx": dx, "dy": dy}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        if let Err(e) = please_desktop::scroll(dx, dy) {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(actor, NAME, "failed", &e.to_string())?;
            return Err(ExecError::Desktop(e));
        }
        operation.transition(OperationState::Verifying, now_secs)?;
        let verification = Self::posted_verification(
            "events.posted",
            format!("scroll ({dx}, {dy}) lines posted to HID tap"),
        );
        operation.transition(OperationState::Verified, now_secs)?;
        audit.save_operation(&operation)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("scrolled ({dx}, {dy}), verified"),
        )?;
        Ok(ScrollReport {
            dx,
            dy,
            verification,
        })
    }

    /// Run `application.open-workspace` end to end: detect the VS Code
    /// adapter, open the folder, and poll for agreement.
    ///
    /// # Errors
    ///
    /// Returns [`ExecError`] for denied scopes, missing approvals, a missing
    /// application or folder, a refused open, or a workspace that never
    /// confirms (partial when the app runs regardless).
    pub fn open_workspace(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        audit: &mut AuditLog,
        actor: &str,
        path: &std::path::Path,
        now_secs: u64,
    ) -> Result<OpenWorkspaceReport, ExecError> {
        use please_adapters::vscode;
        use please_adapters::Adapter as _;
        const NAME: &str = "application.open-workspace";
        let mut operation = self.track_allow(
            NAME,
            serde_json::json!({"action": "open", "path": path}),
            policy,
            approvals,
            audit,
            actor,
            now_secs,
        )?;
        operation.transition(OperationState::Executing, now_secs)?;
        let adapter = vscode::VsCodeAdapter;
        let Some(app) = adapter.detect() else {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(actor, NAME, "failed", "Visual Studio Code is not installed")?;
            return Err(ExecError::NotFound {
                what: "Visual Studio Code".to_string(),
            });
        };
        if !path.is_dir() {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("workspace not found: {}", path.display()),
            )?;
            return Err(ExecError::NotFound {
                what: path.display().to_string(),
            });
        }
        if let Err(e) = vscode::open_workspace(&app, path) {
            operation.transition(OperationState::Failed, now_secs)?;
            audit.save_operation(&operation)?;
            audit.record(actor, NAME, "failed", &e.to_string())?;
            return Err(ExecError::Launch {
                reason: e.to_string(),
            });
        }
        operation.transition(OperationState::Verifying, now_secs)?;
        let start = std::time::Instant::now();
        let state = loop {
            let running = !please_process::find_by_name(vscode::PROCESS_NAME).is_empty();
            let titles = please_desktop::list_windows()
                .map(|windows| {
                    windows
                        .iter()
                        .filter(|w| w.app == vscode::PROCESS_NAME)
                        .map(|w| w.title.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let state = vscode::query_workspace_state(&app, path, running, &titles);
            if state == vscode::WorkspaceState::Open
                || start.elapsed() >= std::time::Duration::from_millis(15_000)
            {
                break state;
            }
            std::thread::sleep(std::time::Duration::from_millis(1_000));
        };
        match state {
            vscode::WorkspaceState::Open => {
                let verification = Self::posted_verification(
                    "workspace.open",
                    format!(
                        "folder {} agreed by status and window title",
                        path.display()
                    ),
                );
                operation.transition(OperationState::Verified, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(
                    actor,
                    NAME,
                    "allow",
                    &format!("opened {}, verified", path.display()),
                )?;
                Ok(OpenWorkspaceReport {
                    path: path.to_path_buf(),
                    state: "open".to_string(),
                    verification,
                })
            }
            vscode::WorkspaceState::Running => {
                let verification = VerificationReport {
                    status: VerificationStatus::PartiallyVerified,
                    results: vec![CheckResult {
                        name: "workspace.open".to_string(),
                        passed: false,
                        observed: "application runs, folder unconfirmed by both sources"
                            .to_string(),
                    }],
                    elapsed_ms: 0,
                };
                operation.transition(OperationState::PartiallyCompleted, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(
                    actor,
                    NAME,
                    "allow",
                    &format!("opened {}, workspace unconfirmed", path.display()),
                )?;
                Ok(OpenWorkspaceReport {
                    path: path.to_path_buf(),
                    state: "running".to_string(),
                    verification,
                })
            }
            vscode::WorkspaceState::Absent => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.save_operation(&operation)?;
                audit.record(actor, NAME, "failed", "application did not stay running")?;
                Err(ExecError::Unverified {
                    status: VerificationStatus::Failed,
                })
            }
        }
    }

    /// Whether this machine is a platform the daemon supports.
    #[must_use]
    pub fn platform_status(&self) -> VerificationStatus {
        if please_core::OsInfo::current().is_supported() {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Unknown
        }
    }
}

impl Default for Daemon {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use please_fs::{DEFAULT_READ_LIMIT_BYTES, DEFAULT_WRITE_LIMIT_BYTES};
    use serde_json::json;

    fn reader_policy() -> AccessPolicy {
        AccessPolicy::new(vec![PermissionScope::SystemRead])
    }

    #[test]
    fn ships_with_read_and_write_capabilities() {
        let daemon = Daemon::new();
        assert_eq!(daemon.registry().len(), 13);
        for name in [
            "system.info",
            "filesystem.inspect",
            "filesystem.read",
            "process.read",
            "filesystem.write",
            "process.manage",
            "filesystem.create-dir",
            "application.launch",
            "terminal.exec",
            "desktop.capture",
            "desktop.windows",
            "desktop.control",
            "application.open-workspace",
        ] {
            assert!(daemon.registry().get(name).is_some(), "{name} missing");
        }
    }

    fn open_approvals(now: u64) -> ApprovalSet {
        use please_security::approval::Approval;
        ApprovalSet::new(vec![Approval::new("application.open-workspace", now, 300)])
    }

    #[test]
    fn open_workspace_needs_approval_before_detection() {
        // Approval gates before the adapter is even consulted, so no
        // application is ever touched: deterministic on any machine.
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::ApplicationLaunch]);
        let err = daemon
            .open_workspace(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "cli",
                std::path::Path::new("/tmp"),
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NeedsApproval));
    }

    #[test]
    fn open_workspace_denies_scopeless_agents() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
        let err = daemon
            .open_workspace(
                &policy,
                &open_approvals(1_000),
                &mut audit,
                "cli",
                std::path::Path::new("/tmp"),
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
    }

    #[test]
    fn open_workspace_rejects_missing_folders_without_launching() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::ApplicationLaunch]);
        let err = daemon
            .open_workspace(
                &policy,
                &open_approvals(1_000),
                &mut audit,
                "cli",
                std::path::Path::new("/no-such-please-workspace"),
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NotFound { .. }));
    }

    fn control_policy() -> AccessPolicy {
        AccessPolicy::new(vec![PermissionScope::DesktopControl])
    }

    fn control_approvals(now: u64) -> ApprovalSet {
        use please_security::approval::Approval;
        ApprovalSet::new(vec![Approval::new("desktop.control", now, 300)])
    }

    #[test]
    fn control_ops_need_approval_before_touching_hid() {
        // Approval gates before any event is built, so these run headless:
        // no trust check or cursor motion is ever reached.
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let none = ApprovalSet::none();
        assert!(matches!(
            daemon
                .click_at(
                    &control_policy(),
                    &none,
                    &mut audit,
                    "cli",
                    10.0,
                    10.0,
                    please_desktop::MouseButton::Left,
                    1_000
                )
                .unwrap_err(),
            ExecError::NeedsApproval
        ));
        assert!(matches!(
            daemon
                .type_text(&control_policy(), &none, &mut audit, "cli", "hi", 1_000)
                .unwrap_err(),
            ExecError::NeedsApproval
        ));
        assert!(matches!(
            daemon
                .press_key(
                    &control_policy(),
                    &none,
                    &mut audit,
                    "cli",
                    please_desktop::NamedKey::Enter,
                    &[],
                    1_000
                )
                .unwrap_err(),
            ExecError::NeedsApproval
        ));
        assert!(matches!(
            daemon
                .scroll(&control_policy(), &none, &mut audit, "cli", 0, 3, 1_000)
                .unwrap_err(),
            ExecError::NeedsApproval
        ));
    }

    #[test]
    fn control_denies_scopeless_agents_before_approval() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
        let err = daemon
            .click_at(
                &policy,
                &control_approvals(1_000),
                &mut audit,
                "cli",
                10.0,
                10.0,
                please_desktop::MouseButton::Left,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
    }

    fn desktop_policy() -> AccessPolicy {
        AccessPolicy::new(vec![PermissionScope::DesktopCapture])
    }

    fn screenshot_approvals(now: u64) -> ApprovalSet {
        use please_security::approval::Approval;
        ApprovalSet::new(vec![Approval::new("desktop.capture", now, 300)])
    }

    #[test]
    fn screenshot_needs_approval_before_capture() {
        // Approval gates before any pixel is touched, so this runs
        // headless: no display is ever needed to prove the gate.
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let err = daemon
            .capture_desktop(
                &desktop_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "cli",
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NeedsApproval));
    }

    #[test]
    fn screenshot_denies_scopeless_agents_before_approval() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
        let err = daemon
            .capture_desktop(
                &policy,
                &screenshot_approvals(1_000),
                &mut audit,
                "cli",
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
    }

    #[test]
    fn windows_list_runs_free_with_scopes() {
        // Needs a GUI session (the window server must answer).
        use please_core::VerificationStatus;
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let report = daemon
            .list_windows(
                &desktop_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "cli",
                1_000,
            )
            .unwrap();
        assert!(!report.windows.is_empty());
        assert_eq!(report.verification.status, VerificationStatus::Verified);
    }

    #[test]
    fn windows_deny_scopeless_agents() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
        let err = daemon
            .list_windows(&policy, &ApprovalSet::none(), &mut audit, "cli", 1_000)
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
    }

    fn exec_approvals(now: u64) -> ApprovalSet {
        use please_security::approval::Approval;
        ApprovalSet::new(vec![Approval::new("terminal.exec", now, 300)])
    }

    fn exec_policy() -> AccessPolicy {
        AccessPolicy::new(vec![PermissionScope::TerminalExec])
    }

    #[test]
    fn exec_needs_approval_then_verifies() {
        use please_core::VerificationStatus;
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let request = please_terminal::ExecRequest::new("/bin/echo", vec!["hi".to_string()]);
        let err = daemon
            .execute_command(
                &exec_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "cli",
                &request,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NeedsApproval));
        let report = daemon
            .execute_command(
                &exec_policy(),
                &exec_approvals(1_000),
                &mut audit,
                "cli",
                &request,
                1_000,
            )
            .unwrap();
        assert_eq!(report.exit_code, Some(0));
        assert_eq!(report.stdout, "hi\n");
        assert_eq!(report.verification.status, VerificationStatus::Verified);
        assert!(report
            .verification
            .results
            .iter()
            .any(|r| r.name == "exit.reaped" && r.passed));
    }

    #[test]
    fn exec_denies_scopeless_agents_before_approval() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
        let request = please_terminal::ExecRequest::new("/bin/echo", vec!["hi".to_string()]);
        let err = daemon
            .execute_command(
                &policy,
                &exec_approvals(1_000),
                &mut audit,
                "cli",
                &request,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
    }

    #[test]
    fn exec_reports_nonzero_and_missing_without_shell() {
        use please_core::VerificationStatus;
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let request = please_terminal::ExecRequest::new("/usr/bin/false", vec![]);
        let report = daemon
            .execute_command(
                &exec_policy(),
                &exec_approvals(1_000),
                &mut audit,
                "cli",
                &request,
                1_000,
            )
            .unwrap();
        assert_eq!(report.exit_code, Some(1));
        assert_eq!(report.verification.status, VerificationStatus::Verified);
        let request = please_terminal::ExecRequest::new("no-such-please-program", vec![]);
        let err = daemon
            .execute_command(
                &exec_policy(),
                &exec_approvals(1_000),
                &mut audit,
                "cli",
                &request,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Terminal(_)));
    }

    #[test]
    fn exec_timeout_kills_and_marks_timed_out() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let mut request = please_terminal::ExecRequest::new("/bin/sleep", vec!["30".to_string()]);
        request.timeout = std::time::Duration::from_secs(1);
        let err = daemon
            .execute_command(
                &exec_policy(),
                &exec_approvals(1_000),
                &mut audit,
                "cli",
                &request,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::TimedOut));
        assert!(audit.entries().iter().any(|e| e.decision == "timed_out"));
    }

    fn write_approvals(now: u64) -> ApprovalSet {
        use please_security::approval::Approval;
        ApprovalSet::new(vec![Approval::new("filesystem.write", now, 300)])
    }

    fn terminate_approvals(now: u64) -> ApprovalSet {
        use please_security::approval::Approval;
        ApprovalSet::new(vec![Approval::new("process.manage", now, 300)])
    }

    #[test]
    fn write_needs_approval_then_verifies() {
        use please_core::VerificationStatus;
        let _env = lock_env();
        let daemon = Daemon::new();
        let file = std::env::temp_dir().join(format!("please-write-{}", std::process::id()));
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemWrite]);
        let err = daemon
            .write_file(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                &file,
                "hello writes",
                DEFAULT_WRITE_LIMIT_BYTES,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NeedsApproval));
        assert!(!file.exists());
        let report = daemon
            .write_file(
                &policy,
                &write_approvals(1_000),
                &mut audit,
                "agent-a",
                &file,
                "hello writes",
                DEFAULT_WRITE_LIMIT_BYTES,
                1_000,
            )
            .unwrap();
        assert_eq!(report.len, 12);
        assert_eq!(report.verification.status, VerificationStatus::Verified);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello writes");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn write_denies_scopeless_agent_before_approval() {
        let daemon = Daemon::new();
        let file = std::env::temp_dir().join(format!("please-wdeny-{}", std::process::id()));
        let mut audit = AuditLog::new();
        let err = daemon
            .write_file(
                &AccessPolicy::default(),
                &write_approvals(1_000),
                &mut audit,
                "agent-a",
                &file,
                "nope",
                DEFAULT_WRITE_LIMIT_BYTES,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
        assert!(!file.exists());
    }

    #[test]
    fn terminate_needs_approval_then_verifies_absence() {
        use please_core::VerificationStatus;
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("sleep must exist");
        let pid = child.id();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::ProcessManage]);
        let err = daemon
            .terminate_process(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                pid,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NeedsApproval));
        let report = daemon
            .terminate_process(
                &policy,
                &terminate_approvals(1_000),
                &mut audit,
                "agent-a",
                pid,
                1_000,
            )
            .unwrap();
        assert_eq!(report.pid, pid);
        assert_eq!(report.verification.status, VerificationStatus::Verified);
        let _ = child.wait();
    }

    /// Serializes tests that depend on the absence or presence of
    /// `PLEASE_YOLO`. The variable is process-global, so parallel tests
    /// would otherwise observe each other's setup.
    static ENV_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_env() -> std::sync::MutexGuard<'static, ()> {
        ENV_GUARD.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Set PLEASE_YOLO for the duration of a test, restoring it after.
    struct YoloGuard {
        previous: Option<String>,
    }

    impl YoloGuard {
        fn on() -> Self {
            let previous = std::env::var("PLEASE_YOLO").ok();
            std::env::set_var("PLEASE_YOLO", "1");
            Self { previous }
        }
    }

    impl Drop for YoloGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var("PLEASE_YOLO", value),
                None => std::env::remove_var("PLEASE_YOLO"),
            }
        }
    }

    #[test]
    fn yolo_mode_allows_without_presented_approval() {
        use please_core::VerificationStatus;
        let _env = lock_env();
        let _guard = YoloGuard::on();
        let daemon = Daemon::new();
        let file = std::env::temp_dir().join(format!("please-yolo-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemWrite]);
        let report = daemon
            .write_file(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                &file,
                "yolo write",
                DEFAULT_WRITE_LIMIT_BYTES,
                1_000,
            )
            .unwrap();
        assert_eq!(report.verification.status, VerificationStatus::Verified);
        assert!(audit.entries().iter().any(|e| e.detail.contains("yolo")));
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn terminal_operations_persist_across_reopen() {
        use please_core::VerificationStatus;
        use please_operations::OperationState;
        let db = std::env::temp_dir().join(format!("please-ops-{}", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let file = std::env::temp_dir().join(format!("please-opswrite-{}", std::process::id()));
        {
            let daemon = Daemon::new();
            let mut audit = AuditLog::open_persistent(&db).unwrap();
            let policy = AccessPolicy::new(vec![PermissionScope::FilesystemWrite]);
            let report = daemon
                .write_file(
                    &policy,
                    &write_approvals(1_000),
                    &mut audit,
                    "agent-a",
                    &file,
                    "persist me",
                    DEFAULT_WRITE_LIMIT_BYTES,
                    1_000,
                )
                .unwrap();
            assert_eq!(report.verification.status, VerificationStatus::Verified);
        }
        {
            let audit = AuditLog::open_persistent(&db).unwrap();
            let operations = audit.load_operations().unwrap();
            assert_eq!(operations.len(), 1);
            assert_eq!(operations[0].capability, "filesystem.write");
            assert_eq!(operations[0].state, "verified");
            assert_eq!(operations[0].state_enum(), Some(OperationState::Verified));
            assert_eq!(operations[0].actor, "agent-a");
        }
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_file(&db).unwrap();
    }

    #[test]
    fn create_dir_needs_approval_then_verifies() {
        use please_core::VerificationStatus;
        let daemon = Daemon::new();
        let dir = std::env::temp_dir().join(format!("please-mkdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemWrite]);
        let err = daemon
            .create_dir(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                &dir,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NeedsApproval));
        assert!(!dir.exists());
        let approvals = ApprovalSet::new(vec![please_security::approval::Approval::new(
            "filesystem.create-dir",
            1_000,
            300,
        )]);
        let report = daemon
            .create_dir(&policy, &approvals, &mut audit, "agent-a", &dir, 1_000)
            .unwrap();
        assert!(report.path.is_dir());
        assert_eq!(report.verification.status, VerificationStatus::Verified);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn launch_needs_approval_and_rejects_unknown_apps() {
        let _env = lock_env();
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::ApplicationLaunch]);
        let err = daemon
            .launch_app(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                "No Such App XYZ",
                None,
                "No Such Process XYZ",
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NeedsApproval));
        let approvals = ApprovalSet::new(vec![please_security::approval::Approval::new(
            "application.launch",
            1_000,
            300,
        )]);
        let err = daemon
            .launch_app(
                &policy,
                &approvals,
                &mut audit,
                "agent-a",
                "No Such App XYZ",
                None,
                "No Such Process XYZ",
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Launch { .. }));
    }

    #[test]
    fn terminate_unknown_pid_verifies_immediately() {
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::ProcessManage]);
        let report = daemon
            .terminate_process(
                &policy,
                &terminate_approvals(1_000),
                &mut audit,
                "agent-a",
                u32::MAX,
                1_000,
            )
            .unwrap();
        assert_eq!(report.pid, u32::MAX);
    }

    #[test]
    fn authorizes_known_capability() {
        let daemon = Daemon::new();
        let decision = daemon
            .authorize(&reader_policy(), &ApprovalSet::none(), "system.info", 0)
            .unwrap();
        assert_eq!(decision, Decision::Allow);
    }

    #[test]
    fn unknown_capability_is_an_error() {
        let daemon = Daemon::new();
        assert!(matches!(
            daemon.authorize(&reader_policy(), &ApprovalSet::none(), "nope.missing", 0),
            Err(RegistryError::Unknown { .. })
        ));
    }

    #[test]
    fn audit_records_allow_and_deny() {
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        daemon
            .authorize_and_audit(
                &reader_policy(),
                &ApprovalSet::none(),
                "system.info",
                "agent-a",
                &mut audit,
                0,
            )
            .unwrap();
        let empty = AccessPolicy::default();
        daemon
            .authorize_and_audit(
                &empty,
                &ApprovalSet::none(),
                "system.info",
                "agent-a",
                &mut audit,
                0,
            )
            .unwrap();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit.entries()[0].decision, "allow");
        assert_eq!(audit.entries()[1].decision, "deny");
    }

    #[test]
    fn start_operation_enters_validating() {
        let daemon = Daemon::new();
        let op = daemon
            .start_operation(OperationId(1), "system.info", json!({}), "agent-a", 1_000)
            .unwrap();
        assert_eq!(op.state(), OperationState::Validating);
        assert_eq!(op.history().len(), 2);
    }

    #[test]
    fn platform_reports_supported_on_macos() {
        use please_core::VerificationStatus;
        let daemon = Daemon::new();
        assert_eq!(daemon.platform_status(), VerificationStatus::Verified);
    }

    #[test]
    fn read_file_end_to_end_verifies() {
        use please_core::VerificationStatus;
        let daemon = Daemon::new();
        let file = std::env::temp_dir().join(format!("please-e2e-{}", std::process::id()));
        std::fs::write(&file, "hello please").unwrap();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemRead]);
        let report = daemon
            .read_file(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                &file,
                DEFAULT_READ_LIMIT_BYTES,
                1_000,
            )
            .unwrap();
        assert_eq!(report.content, "hello please");
        assert_eq!(report.len, 12);
        assert_eq!(report.verification.status, VerificationStatus::Verified);
        assert!(audit.len() >= 2);
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn read_file_denies_scopeless_agent() {
        let daemon = Daemon::new();
        let file = std::env::temp_dir().join(format!("please-deny-{}", std::process::id()));
        std::fs::write(&file, "secret").unwrap();
        let mut audit = AuditLog::new();
        let err = daemon
            .read_file(
                &AccessPolicy::default(),
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                &file,
                DEFAULT_READ_LIMIT_BYTES,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
        assert_eq!(audit.entries().last().unwrap().decision, "deny");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn read_file_reports_missing_files() {
        use please_fs::FsError;
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemRead]);
        let err = daemon
            .read_file(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                &std::env::temp_dir().join(format!("please-gone-{}", std::process::id())),
                DEFAULT_READ_LIMIT_BYTES,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Fs(FsError::NotFound { .. })));
    }

    #[test]
    fn inspect_file_end_to_end() {
        let daemon = Daemon::new();
        let dir = std::env::temp_dir().join(format!("please-inspect-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemRead]);
        let meta = daemon
            .inspect_file(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                &dir,
                1_000,
            )
            .unwrap();
        assert!(meta.is_dir);
        assert!(audit.len() >= 2);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn inspect_file_denies_scopeless_agent() {
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let err = daemon
            .inspect_file(
                &AccessPolicy::default(),
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                std::path::Path::new("/tmp"),
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
    }

    #[test]
    fn list_processes_end_to_end_verifies() {
        use please_core::VerificationStatus;
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::ProcessRead]);
        let report = daemon
            .list_processes(&policy, &ApprovalSet::none(), &mut audit, "agent-a", 1_000)
            .unwrap();
        assert!(!report.processes.is_empty());
        assert!(report.processes.iter().any(|p| p.pid == std::process::id()));
        assert_eq!(report.verification.status, VerificationStatus::Verified);
    }

    #[test]
    fn list_processes_denies_scopeless_agent() {
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let err = daemon
            .list_processes(
                &AccessPolicy::default(),
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::Denied { .. }));
    }

    #[test]
    fn inspect_process_round_trips_and_rejects_unknown() {
        let daemon = Daemon::new();
        let mut audit = AuditLog::new();
        let policy = AccessPolicy::new(vec![PermissionScope::ProcessRead]);
        let own = std::process::id();
        let report = daemon
            .inspect_process(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                own,
                1_000,
            )
            .unwrap();
        assert_eq!(report.process.pid, own);
        let err = daemon
            .inspect_process(
                &policy,
                &ApprovalSet::none(),
                &mut audit,
                "agent-a",
                u32::MAX,
                1_000,
            )
            .unwrap_err();
        assert!(matches!(err, ExecError::NotFound { .. }));
    }

    #[test]
    fn start_operation_rejects_unknown() {
        let daemon = Daemon::new();
        assert!(matches!(
            daemon.start_operation(OperationId(1), "nope.missing", json!({}), "agent-a", 0),
            Err(StartError::Registry(_))
        ));
    }
}
