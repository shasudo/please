//! PLEASE outcome verification: inspect resulting state, compare with expected.
//!
//! Never report success because a command exited 0. Run checks, keep the
//! evidence, and name the status honestly — including `unknown` when there
//! is no evidence either way.

pub mod check;
pub mod verification;

pub use check::{Check, CheckOutcome, FileContentsEqual, PathExists, OBSERVED_CONTENT_LIMIT};
pub use verification::{verify, verify_with_timeout, CheckResult, VerificationReport};
