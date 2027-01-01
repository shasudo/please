//! PLEASE daemon library: registry, policy, lifecycle, and verification wired.
//!
//! The `pleased` binary in `main.rs` is a thin entry point over [`Daemon`].

pub mod daemon;

pub use daemon::{
    CreateDirReport, Daemon, ExecError, FileReadReport, FileWriteReport, LaunchReport,
    ProcessInspectReport, ProcessListReport, StartError, TerminateReport, LAUNCH_POLL_MS,
    LAUNCH_TIMEOUT_MS, TERMINATE_POLL_MS, TERMINATE_TIMEOUT_MS, VERIFY_TIMEOUT_MS,
};
