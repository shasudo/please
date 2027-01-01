//! PLEASE daemon library: registry, policy, lifecycle, and verification wired.
//!
//! The `pleased` binary in `main.rs` is a thin entry point over [`Daemon`].

pub mod daemon;

pub use daemon::{
    Daemon, ExecError, FileReadReport, FileWriteReport, ProcessInspectReport, ProcessListReport,
    StartError, TerminateReport, TERMINATE_POLL_MS, TERMINATE_TIMEOUT_MS, VERIFY_TIMEOUT_MS,
};
