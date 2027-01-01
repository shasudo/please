//! PLEASE operation lifecycle: tracking, cancellation, timeouts, retries.
//!
//! Every operation moves through one shared state machine, so agents, logs,
//! and auditors all see the same story. Illegal jumps are rejected; terminal
//! states are frozen.

pub mod operation;
pub mod state;
pub mod store;

pub use operation::{LifecycleError, Operation, OperationId, Transition};
pub use state::OperationState;
pub use store::{
    ensure_schema, load_operations, save_operation, OperationStoreError, StoredOperation,
};
