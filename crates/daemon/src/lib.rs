//! PLEASE daemon library: registry, policy, lifecycle, and verification wired.
//!
//! The `pleased` binary in `main.rs` is a thin entry point over [`Daemon`].

pub mod daemon;

pub use daemon::{Daemon, ExecError, FileReadReport, StartError, VERIFY_TIMEOUT_MS};
