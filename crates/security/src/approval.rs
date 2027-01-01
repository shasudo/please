//! Explicit approvals for sensitive operations.
//!
//! An approval is bound to one capability name and expires after a TTL, so a
//! compromised agent cannot reuse yesterday's "yes" for today's destructive
//! action. Time is passed in as unix seconds to keep evaluation pure and
//! trivially testable.

/// Whether the human pre-approved everything via the `PLEASE_YOLO` variable.
///
/// YOLO mode exists for clients that already gate every action themselves
/// (their own "yolo" switch): the daemon cannot tell "user said yes" from
/// "client auto-approved", so it trusts this explicit variable instead of
/// asking per operation. Every YOLO decision is still audited as such, so the
/// trail shows what ran pre-approved. Reads `PLEASE_YOLO`; `1`, `true`, or
/// `yes` in any case enable it. Anything else, including unset, means ask.
#[must_use]
pub fn yolo_enabled() -> bool {
    std::env::var("PLEASE_YOLO")
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Seconds since the unix epoch. `u64::MAX` means "no clock available".
#[must_use]
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

/// One human (or policy) approval for one capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    capability: String,
    approved_at: u64,
    ttl_secs: u64,
}

impl Approval {
    /// Approve `capability` for `ttl_secs` seconds from `approved_at`.
    #[must_use]
    pub fn new(capability: &str, approved_at: u64, ttl_secs: u64) -> Self {
        Self {
            capability: capability.to_string(),
            approved_at,
            ttl_secs,
        }
    }

    /// Whether this approval covers `name` at time `now_secs`.
    ///
    /// Approvals from the future (clock skew) never count.
    #[must_use]
    pub fn is_valid_for(&self, name: &str, now_secs: u64) -> bool {
        self.capability == name
            && now_secs >= self.approved_at
            && now_secs.saturating_sub(self.approved_at) <= self.ttl_secs
    }
}

/// The set of approvals presented with one operation request.
#[derive(Debug, Clone, Default)]
pub struct ApprovalSet {
    approvals: Vec<Approval>,
}

impl ApprovalSet {
    /// No approvals presented.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn new(approvals: Vec<Approval>) -> Self {
        Self { approvals }
    }

    /// Whether any approval covers `name` at time `now_secs`.
    #[must_use]
    pub fn valid_for(&self, name: &str, now_secs: u64) -> bool {
        self.approvals
            .iter()
            .any(|a| a.is_valid_for(name, now_secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_covers_name_within_ttl() {
        let approval = Approval::new("filesystem.write", 1_000, 60);
        assert!(approval.is_valid_for("filesystem.write", 1_000));
        assert!(approval.is_valid_for("filesystem.write", 1_060));
        assert!(!approval.is_valid_for("filesystem.write", 1_061));
    }

    #[test]
    fn approval_is_bound_to_one_capability() {
        let approval = Approval::new("filesystem.write", 1_000, 3_600);
        assert!(!approval.is_valid_for("filesystem.read", 1_000));
    }

    #[test]
    fn future_approvals_never_count() {
        let approval = Approval::new("filesystem.write", 2_000, 3_600);
        assert!(!approval.is_valid_for("filesystem.write", 1_000));
    }

    #[test]
    fn yolo_flag_is_opt_in() {
        std::env::remove_var("PLEASE_YOLO");
        assert!(!yolo_enabled());
        for value in ["1", "true", "YES", "Yes"] {
            std::env::set_var("PLEASE_YOLO", value);
            assert!(yolo_enabled(), "{value} should enable YOLO");
        }
        for value in ["0", "false", "no", ""] {
            std::env::set_var("PLEASE_YOLO", value);
            assert!(!yolo_enabled(), "{value} should not enable YOLO");
        }
        std::env::remove_var("PLEASE_YOLO");
    }
}
