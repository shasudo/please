//! Authorization decisions: scopes first, approval when risk demands it.
//!
//! Rules, from the threat model:
//!
//! - Missing scopes always deny, whatever the risk. A compromised agent with
//!   legitimate permissions still cannot reach beyond them.
//! - Read-only and low-risk operations run on scopes alone.
//! - Medium risk and above additionally require a live, capability-bound
//!   approval. The agent cannot approve itself: approvals arrive with the
//!   request from whoever is authorized to grant them.
//!
//! # Example
//!
//! ```
//! use please_core::registry::{Capability, PermissionScope};
//! use please_core::{Platform, RiskLevel};
//! use please_security::engine::{authorize, Decision};
//! use please_security::policy::AccessPolicy;
//! use please_security::approval::ApprovalSet;
//!
//! let capability = Capability::new(
//!     "system.info",
//!     "Inspect OS state.",
//!     vec![PermissionScope::SystemRead],
//!     RiskLevel::ReadOnly,
//!     vec![Platform::MacOs],
//! )
//! .unwrap();
//! let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
//!
//! assert_eq!(
//!     authorize(&policy, &ApprovalSet::none(), &capability, 0),
//!     Decision::Allow
//! );
//! ```

use please_core::registry::{Capability, PermissionScope};
use please_core::RiskLevel;

use crate::approval::ApprovalSet;
use crate::policy::AccessPolicy;

/// The outcome of evaluating one operation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Scopes (and approval, where required) check out.
    Allow,
    /// Scopes are missing. Never overridable by an approval.
    Deny { missing: Vec<PermissionScope> },
    /// Scopes check out, but risk requires an explicit approval first.
    NeedsApproval,
}

/// Evaluate one request at time `now_secs`.
///
/// Pure function: no clock reads, no I/O, so every path is unit-testable.
#[must_use]
pub fn authorize(
    policy: &AccessPolicy,
    approvals: &ApprovalSet,
    capability: &Capability,
    now_secs: u64,
) -> Decision {
    let missing = policy.missing_for(capability);
    if !missing.is_empty() {
        return Decision::Deny { missing };
    }
    match capability.risk() {
        RiskLevel::ReadOnly | RiskLevel::Low => Decision::Allow,
        RiskLevel::Medium | RiskLevel::High | RiskLevel::Critical => {
            if approvals.valid_for(capability.name(), now_secs) {
                Decision::Allow
            } else {
                Decision::NeedsApproval
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::Approval;
    use please_core::Platform;

    fn capability(name: &str, scopes: Vec<PermissionScope>, risk: RiskLevel) -> Capability {
        Capability::new(name, "test op", scopes, risk, vec![Platform::MacOs]).unwrap()
    }

    #[test]
    fn read_only_runs_on_scopes_alone() {
        let op = capability(
            "system.info",
            vec![PermissionScope::SystemRead],
            RiskLevel::ReadOnly,
        );
        let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
        assert_eq!(
            authorize(&policy, &ApprovalSet::none(), &op, 0),
            Decision::Allow
        );
    }

    #[test]
    fn missing_scopes_deny_and_name_the_gap() {
        let op = capability(
            "filesystem.write",
            vec![PermissionScope::FilesystemWrite],
            RiskLevel::High,
        );
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemRead]);
        assert_eq!(
            authorize(&policy, &ApprovalSet::none(), &op, 0),
            Decision::Deny {
                missing: vec![PermissionScope::FilesystemWrite]
            }
        );
    }

    #[test]
    fn medium_risk_needs_approval() {
        let op = capability(
            "filesystem.write",
            vec![PermissionScope::FilesystemWrite],
            RiskLevel::Medium,
        );
        let policy = AccessPolicy::new(vec![PermissionScope::FilesystemWrite]);
        assert_eq!(
            authorize(&policy, &ApprovalSet::none(), &op, 1_000),
            Decision::NeedsApproval
        );
        let approvals = ApprovalSet::new(vec![Approval::new("filesystem.write", 1_000, 60)]);
        assert_eq!(authorize(&policy, &approvals, &op, 1_030), Decision::Allow);
        assert_eq!(
            authorize(&policy, &approvals, &op, 2_000),
            Decision::NeedsApproval
        );
    }

    #[test]
    fn approval_cannot_override_missing_scopes() {
        let op = capability(
            "security.manage",
            vec![PermissionScope::SecurityManage],
            RiskLevel::Critical,
        );
        let policy = AccessPolicy::new(vec![PermissionScope::SystemRead]);
        let approvals = ApprovalSet::new(vec![Approval::new("security.manage", 1_000, 3_600)]);
        assert!(matches!(
            authorize(&policy, &approvals, &op, 1_000),
            Decision::Deny { .. }
        ));
    }
}
