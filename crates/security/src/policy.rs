//! Least-privilege access policy: which permission scopes an agent holds.
//!
//! The policy only answers "is this agent granted these scopes". Risk-based
//! approval lives in [`crate::engine`]; audit evidence in [`crate::audit`].

use std::collections::HashSet;

use please_core::registry::{Capability, PermissionScope};

/// The scopes granted to one agent for one session.
///
/// Default-deny: an empty policy grants nothing.
#[derive(Debug, Clone, Default)]
pub struct AccessPolicy {
    granted: HashSet<PermissionScope>,
}

impl AccessPolicy {
    /// Grant exactly these scopes, nothing more.
    #[must_use]
    pub fn new(granted: Vec<PermissionScope>) -> Self {
        Self {
            granted: granted.into_iter().collect(),
        }
    }

    /// Whether every scope in `scopes` is granted.
    #[must_use]
    pub fn covers(&self, scopes: &[PermissionScope]) -> bool {
        scopes.iter().all(|s| self.granted.contains(s))
    }

    /// Scopes `capability` needs that this policy does not grant, in stable order.
    #[must_use]
    pub fn missing_for(&self, capability: &Capability) -> Vec<PermissionScope> {
        let mut missing: Vec<PermissionScope> = capability
            .required_permissions()
            .iter()
            .filter(|s| !self.granted.contains(s))
            .copied()
            .collect();
        missing.sort_by_key(|s| s.as_str());
        missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use please_core::{Platform, RiskLevel};

    fn reader() -> Capability {
        Capability::new(
            "filesystem.read",
            "Read a file.",
            vec![PermissionScope::FilesystemRead],
            RiskLevel::Low,
            vec![Platform::MacOs],
        )
        .unwrap()
    }

    #[test]
    fn empty_policy_grants_nothing() {
        let policy = AccessPolicy::default();
        assert!(!policy.covers(&[PermissionScope::SystemRead]));
        assert_eq!(
            policy.missing_for(&reader()),
            vec![PermissionScope::FilesystemRead]
        );
    }

    #[test]
    fn granted_scopes_cover_capability() {
        let policy = AccessPolicy::new(vec![
            PermissionScope::FilesystemRead,
            PermissionScope::SystemRead,
        ]);
        assert!(policy.covers(&[PermissionScope::FilesystemRead]));
        assert!(policy.missing_for(&reader()).is_empty());
    }
}
