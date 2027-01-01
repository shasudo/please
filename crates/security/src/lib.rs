//! PLEASE security engine: least-privilege policy, explicit approval, audit.
//!
//! Authorization is enforced here, independently of whatever any agent
//! claims. Agents present requests; this engine decides.

pub mod approval;
pub mod audit;
pub mod engine;
pub mod policy;

pub use approval::{now_unix_secs, Approval, ApprovalSet};
pub use audit::{AuditEntry, AuditLog, StoreError};
pub use engine::{authorize, Decision};
pub use policy::AccessPolicy;
