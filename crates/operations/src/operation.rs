//! Tracked operations: identity, parameters, state, and history.
//!
//! An operation is the unit the daemon authorizes, executes, verifies, and
//! audits. Timestamps ride along as explicit arguments so every transition is
//! a pure, unit-testable step.
//!
//! # Example
//!
//! ```
//! use please_operations::operation::{Operation, OperationId};
//! use please_operations::state::OperationState;
//! use serde_json::json;
//!
//! let mut op = Operation::new(
//!     OperationId::new_unique(),
//!     "system.info",
//!     json!({}),
//!     "agent-a",
//!     1_000,
//! )
//! .unwrap();
//!
//! for next in [
//!     OperationState::Validating,
//!     OperationState::Authorized,
//!     OperationState::Executing,
//!     OperationState::Verifying,
//!     OperationState::Verified,
//! ] {
//!     op.transition(next, 1_001).unwrap();
//! }
//! assert_eq!(op.state(), OperationState::Verified);
//! ```

use std::sync::atomic::{AtomicU64, Ordering};

use crate::state::OperationState;

/// Unique operation identifier, for tracking, cancellation, and audit joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationId(pub u64);

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl OperationId {
    /// Mint a fresh identifier. Starts at 1; 0 is reserved for tests.
    #[must_use]
    pub fn new_unique() -> Self {
        Self(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

/// One recorded state change, with the time it took effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Transition {
    pub to: OperationState,
    pub at: u64,
}

/// Lifecycle failures: bad input or an illegal state jump.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LifecycleError {
    /// The capability name was empty.
    #[error("capability name must not be empty")]
    EmptyCapability,
    /// The requesting actor was empty; audit needs an identity.
    #[error("actor must not be empty")]
    EmptyActor,
    /// The requested jump is not a legal lifecycle step.
    #[error("illegal transition from {from:?} to {to:?}")]
    IllegalTransition {
        from: OperationState,
        to: OperationState,
    },
}

/// One operation under management.
#[derive(Debug, Clone)]
pub struct Operation {
    id: OperationId,
    capability: String,
    params: serde_json::Value,
    actor: String,
    state: OperationState,
    created_at: u64,
    updated_at: u64,
    history: Vec<Transition>,
}

impl Operation {
    /// Begin tracking an operation in [`OperationState::Created`].
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::EmptyCapability`] or
    /// [`LifecycleError::EmptyActor`] when identity is missing.
    pub fn new(
        id: OperationId,
        capability: &str,
        params: serde_json::Value,
        actor: &str,
        now_secs: u64,
    ) -> Result<Self, LifecycleError> {
        if capability.is_empty() {
            return Err(LifecycleError::EmptyCapability);
        }
        if actor.is_empty() {
            return Err(LifecycleError::EmptyActor);
        }
        Ok(Self {
            id,
            capability: capability.to_string(),
            params,
            actor: actor.to_string(),
            state: OperationState::Created,
            created_at: now_secs,
            updated_at: now_secs,
            history: vec![Transition {
                to: OperationState::Created,
                at: now_secs,
            }],
        })
    }

    /// Move to `next` if the jump is legal, stamping time and history.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::IllegalTransition`] for jumps outside the
    /// state machine, including any move out of a terminal state.
    pub fn transition(
        &mut self,
        next: OperationState,
        now_secs: u64,
    ) -> Result<(), LifecycleError> {
        if !self.state.can_transition_to(next) {
            return Err(LifecycleError::IllegalTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        self.updated_at = now_secs;
        self.history.push(Transition {
            to: next,
            at: now_secs,
        });
        Ok(())
    }

    #[must_use]
    pub fn id(&self) -> OperationId {
        self.id
    }

    #[must_use]
    pub fn capability(&self) -> &str {
        &self.capability
    }

    #[must_use]
    pub fn params(&self) -> &serde_json::Value {
        &self.params
    }

    #[must_use]
    pub fn actor(&self) -> &str {
        &self.actor
    }

    #[must_use]
    pub fn state(&self) -> OperationState {
        self.state
    }

    #[must_use]
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    #[must_use]
    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }

    /// Every state entered, oldest first, starting with `Created`.
    #[must_use]
    pub fn history(&self) -> &[Transition] {
        &self.history
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn op() -> Operation {
        Operation::new(OperationId(0), "system.info", json!({}), "agent-a", 1_000).unwrap()
    }

    #[test]
    fn new_operation_starts_created_with_history() {
        let op = op();
        assert_eq!(op.state(), OperationState::Created);
        assert_eq!(op.created_at(), 1_000);
        assert_eq!(
            op.history(),
            &[Transition {
                to: OperationState::Created,
                at: 1_000
            }]
        );
    }

    #[test]
    fn missing_identity_is_rejected() {
        assert_eq!(
            Operation::new(OperationId(0), "", json!({}), "agent-a", 0).unwrap_err(),
            LifecycleError::EmptyCapability
        );
        assert_eq!(
            Operation::new(OperationId(0), "system.info", json!({}), "", 0).unwrap_err(),
            LifecycleError::EmptyActor
        );
    }

    #[test]
    fn illegal_jump_reports_both_states() {
        let mut op = op();
        assert_eq!(
            op.transition(OperationState::Executing, 1_001).unwrap_err(),
            LifecycleError::IllegalTransition {
                from: OperationState::Created,
                to: OperationState::Executing,
            }
        );
        assert_eq!(op.state(), OperationState::Created);
    }

    #[test]
    fn terminal_states_are_frozen() {
        let mut op = op();
        for next in [
            OperationState::Validating,
            OperationState::Authorized,
            OperationState::Executing,
            OperationState::Verifying,
            OperationState::Verified,
        ] {
            op.transition(next, 1_001).unwrap();
        }
        assert!(op.transition(OperationState::Failed, 1_002).is_err());
        assert_eq!(op.history().len(), 6);
    }

    #[test]
    fn cancel_from_executing() {
        let mut op = op();
        for next in [
            OperationState::Validating,
            OperationState::Authorized,
            OperationState::Executing,
            OperationState::Cancelled,
        ] {
            op.transition(next, 1_001).unwrap();
        }
        assert_eq!(op.state(), OperationState::Cancelled);
        assert_eq!(op.updated_at(), 1_001);
    }
}
