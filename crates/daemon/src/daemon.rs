//! Daemon pipeline: the four Phase 1 pieces working as one.
//!
//! The daemon owns the [`CapabilityRegistry`] and routes every request
//! through the same path: look the capability up, authorize it against the
//! agent's policy, track it as an [`Operation`], and verify the outcome.
//! Real execution and persistence arrive in later slices; this module proves
//! the wiring with pure, testable steps.

use please_core::registry::{Capability, CapabilityRegistry, PermissionScope, RegistryError};
use please_core::{Platform, RiskLevel, VerificationStatus};
use please_operations::operation::{LifecycleError, Operation, OperationId};
use please_operations::state::OperationState;
use please_security::approval::ApprovalSet;
use please_security::audit::AuditLog;
use please_security::engine::{authorize, Decision};
use please_security::policy::AccessPolicy;
use please_verification::check::Check;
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

/// The local daemon: registry owner and request router.
#[derive(Debug)]
pub struct Daemon {
    registry: CapabilityRegistry,
}

impl Daemon {
    /// Build a daemon with the compiled-in capabilities.
    ///
    /// `system.info` is the first: read-only OS inspection, macOS only.
    #[must_use]
    pub fn new() -> Self {
        let system_info = Capability::new(
            "system.info",
            "Inspect OS version, architecture, and permissions.",
            vec![PermissionScope::SystemRead],
            RiskLevel::ReadOnly,
            vec![Platform::MacOs],
        )
        .expect("built-in capability names are valid");
        let mut registry = CapabilityRegistry::new();
        registry
            .register(system_info)
            .expect("built-in capability registers once");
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
    use serde_json::json;

    fn reader_policy() -> AccessPolicy {
        AccessPolicy::new(vec![PermissionScope::SystemRead])
    }

    #[test]
    fn ships_with_system_info() {
        let daemon = Daemon::new();
        assert!(daemon.registry().get("system.info").is_some());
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
    fn start_operation_rejects_unknown() {
        let daemon = Daemon::new();
        assert!(matches!(
            daemon.start_operation(OperationId(1), "nope.missing", json!({}), "agent-a", 0),
            Err(StartError::Registry(_))
        ));
    }
}
