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
use please_security::approval::ApprovalSet;
use please_security::audit::AuditLog;
use please_security::engine::{authorize, Decision};
use please_security::policy::AccessPolicy;
use please_verification::check::Check;
use please_verification::check::{FileContentsEqual, PathExists};
use please_verification::verification::{verify_with_timeout, VerificationReport};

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
    /// Execution itself failed.
    #[error(transparent)]
    Fs(#[from] FsError),
    /// Post-execution checks did not verify the outcome.
    #[error("unverified outcome: {status:?}")]
    Unverified { status: VerificationStatus },
    /// A lifecycle step failed (programmer error; the walk is fixed).
    #[error(transparent)]
    Lifecycle(#[from] LifecycleError),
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

/// The local daemon: registry owner and request router.
#[derive(Debug)]
pub struct Daemon {
    registry: CapabilityRegistry,
}

impl Daemon {
    /// Build a daemon with the compiled-in capabilities.
    ///
    /// Read-only inspection first: `system.info`, `filesystem.inspect`,
    /// `filesystem.read`. All macOS only for v0.1.
    #[must_use]
    pub fn new() -> Self {
        let built_ins = [
            (
                "system.info",
                "Inspect OS version, architecture, and permissions.",
                vec![PermissionScope::SystemRead],
            ),
            (
                "filesystem.inspect",
                "Resolve a path and report its metadata.",
                vec![PermissionScope::FilesystemRead],
            ),
            (
                "filesystem.read",
                "Read a UTF-8 file with a byte limit.",
                vec![PermissionScope::FilesystemRead],
            ),
        ];
        let mut registry = CapabilityRegistry::new();
        for (name, description, permissions) in built_ins {
            let capability = Capability::new(
                name,
                description,
                permissions,
                RiskLevel::ReadOnly,
                vec![Platform::MacOs],
            )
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
    /// Returns [`RegistryError::Unknown`] for unregistered names.
    pub fn authorize_and_audit(
        &self,
        policy: &AccessPolicy,
        approvals: &ApprovalSet,
        name: &str,
        actor: &str,
        audit: &mut AuditLog,
        now_secs: u64,
    ) -> Result<Decision, RegistryError> {
        let decision = self.authorize(policy, approvals, name, now_secs)?;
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
        audit.record(actor, name, label, &detail);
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
        match self
            .authorize(policy, approvals, NAME, now_secs)
            .map_err(StartError::from)?
        {
            Decision::Deny { missing } => {
                let scopes: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                audit.record(
                    actor,
                    NAME,
                    "deny",
                    &format!("missing scopes: {}", scopes.join(", ")),
                );
                return Err(ExecError::Denied { missing });
            }
            Decision::NeedsApproval => {
                audit.record(actor, NAME, "needs_approval", "explicit approval required");
                return Err(ExecError::NeedsApproval);
            }
            Decision::Allow => {}
        }
        audit.record(actor, NAME, "allow", "scopes covered");
        match please_fs::inspect(path) {
            Ok(meta) => {
                audit.record(
                    actor,
                    NAME,
                    "allow",
                    &format!("inspected {}", meta.path.display()),
                );
                Ok(meta)
            }
            Err(e) => {
                audit.record(actor, NAME, "failed", &e.to_string());
                Err(ExecError::Fs(e))
            }
        }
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
        let mut operation = self.start_operation(
            OperationId::new_unique(),
            NAME,
            serde_json::json!({"path": path}),
            actor,
            now_secs,
        )?;

        let decision = self
            .authorize(policy, approvals, NAME, now_secs)
            .map_err(StartError::from)?;
        match decision {
            Decision::Deny { missing } => {
                operation.transition(OperationState::Rejected, now_secs)?;
                let scopes: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                audit.record(
                    actor,
                    NAME,
                    "deny",
                    &format!("missing scopes: {}", scopes.join(", ")),
                );
                return Err(ExecError::Denied { missing });
            }
            Decision::NeedsApproval => {
                operation.transition(OperationState::ApprovalPending, now_secs)?;
                audit.record(actor, NAME, "needs_approval", "explicit approval required");
                return Err(ExecError::NeedsApproval);
            }
            Decision::Allow => {}
        }
        audit.record(actor, NAME, "allow", "scopes covered");

        operation.transition(OperationState::Authorized, now_secs)?;
        operation.transition(OperationState::Executing, now_secs)?;
        let content = match please_fs::read_text(path, limit_bytes) {
            Ok(content) => content,
            Err(e) => {
                operation.transition(OperationState::Failed, now_secs)?;
                audit.record(actor, NAME, "failed", &e.to_string());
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
            audit.record(
                actor,
                NAME,
                "failed",
                &format!("verification: {:?}", verification.status),
            );
            return Err(ExecError::Unverified {
                status: verification.status,
            });
        }
        operation.transition(OperationState::Verified, now_secs)?;
        audit.record(
            actor,
            NAME,
            "allow",
            &format!("read {} bytes, verified", content.len()),
        );

        Ok(FileReadReport {
            path: canonical,
            len: content.len() as u64,
            content,
            verification,
        })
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
    use please_fs::DEFAULT_READ_LIMIT_BYTES;
    use serde_json::json;

    fn reader_policy() -> AccessPolicy {
        AccessPolicy::new(vec![PermissionScope::SystemRead])
    }

    #[test]
    fn ships_with_read_only_capabilities() {
        let daemon = Daemon::new();
        assert_eq!(daemon.registry().len(), 3);
        for name in ["system.info", "filesystem.inspect", "filesystem.read"] {
            assert!(daemon.registry().get(name).is_some(), "{name} missing");
        }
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
    fn start_operation_rejects_unknown() {
        let daemon = Daemon::new();
        assert!(matches!(
            daemon.start_operation(OperationId(1), "nope.missing", json!({}), "agent-a", 0),
            Err(StartError::Registry(_))
        ));
    }
}
