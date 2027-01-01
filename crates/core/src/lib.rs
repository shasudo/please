//! PLEASE core contracts: operations, permissions, verification statuses.
//! Phase 1 will grow this into the capability registry and operation lifecycle.

pub mod registry;
pub mod system;

pub use system::{OsInfo, Platform};

/// Risk level for an operation, from the product spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    ReadOnly,
    Low,
    Medium,
    High,
    Critical,
}

/// Verification outcome. Never report success without evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum VerificationStatus {
    Verified,
    Failed,
    PartiallyVerified,
    Unknown,
    VerificationTimeout,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_levels_are_distinct() {
        assert_ne!(RiskLevel::ReadOnly, RiskLevel::Critical);
    }
}
