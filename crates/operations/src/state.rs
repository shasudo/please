//! Lifecycle states and the legal transitions between them.
//!
//! The state machine is the daemon's shared language for tracking work: every
//! interface (MCP, CLI, REST) reports the same states, and illegal jumps are
//! rejected rather than silently accepted.

/// Where one operation stands in its lifecycle, from the product spec.
///
/// Terminal states accept no further transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    Created,
    Validating,
    Authorized,
    ApprovalPending,
    Executing,
    Verifying,
    Verified,
    Failed,
    Recovery,
    ReVerifying,
    Cancelled,
    TimedOut,
    Rejected,
    PartiallyCompleted,
    Unknown,
}

impl OperationState {
    /// States from which no transition is legal.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Verified
                | Self::Rejected
                | Self::Cancelled
                | Self::TimedOut
                | Self::PartiallyCompleted
                | Self::Unknown
        )
    }

    /// Whether moving from `self` to `next` is a legal lifecycle step.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (_, Self::Created) => false,
            (Self::Created, Self::Validating | Self::Cancelled | Self::Rejected) => true,
            (
                Self::Validating,
                Self::Authorized
                | Self::ApprovalPending
                | Self::Rejected
                | Self::Cancelled
                | Self::TimedOut,
            ) => true,
            (Self::Authorized, Self::Executing | Self::Cancelled | Self::TimedOut) => true,
            (
                Self::ApprovalPending,
                Self::Authorized | Self::Cancelled | Self::Rejected | Self::TimedOut,
            ) => true,
            (
                Self::Executing,
                Self::Verifying | Self::Failed | Self::Cancelled | Self::TimedOut,
            ) => true,
            (
                Self::Verifying | Self::ReVerifying,
                Self::Verified | Self::Failed | Self::PartiallyCompleted,
            ) => true,
            (Self::Failed, Self::Recovery | Self::Cancelled) => true,
            (Self::Recovery, Self::ReVerifying | Self::Cancelled) => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_is_legal() {
        use OperationState::*;
        let walk = [Validating, Authorized, Executing, Verifying, Verified];
        let mut state = Created;
        for next in walk {
            assert!(state.can_transition_to(next), "{state:?} -> {next:?}");
            state = next;
        }
        assert!(state.is_terminal());
    }

    #[test]
    fn approval_flow_is_legal() {
        use OperationState::*;
        assert!(Validating.can_transition_to(ApprovalPending));
        assert!(ApprovalPending.can_transition_to(Authorized));
    }

    #[test]
    fn recovery_flow_is_legal() {
        use OperationState::*;
        assert!(Executing.can_transition_to(Failed));
        assert!(Failed.can_transition_to(Recovery));
        assert!(Recovery.can_transition_to(ReVerifying));
        assert!(ReVerifying.can_transition_to(Verified));
    }

    #[test]
    fn illegal_jumps_are_rejected() {
        use OperationState::*;
        assert!(!Created.can_transition_to(Executing));
        assert!(!Created.can_transition_to(Created));
        assert!(!Executing.can_transition_to(Authorized));
        assert!(!Verified.can_transition_to(Failed));
        assert!(!Cancelled.can_transition_to(Validating));
    }
}
