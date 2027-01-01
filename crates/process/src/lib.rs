//! Read-only process inspection: snapshots, lookups, and a presence check.
//!
//! The backend is `sysinfo`, which reads the OS process table directly — no
//! shell-outs, no text parsing. Each call takes a fresh snapshot, so callers
//! always see current state, and verification re-observes independently.

use please_verification::check::{Check, CheckOutcome};

/// What one snapshot observed about one process.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub memory_bytes: u64,
}

/// Expect a pid to exist right now. Used to verify process snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessPresent {
    pid: u32,
}

impl ProcessPresent {
    #[must_use]
    pub fn new(pid: u32) -> Self {
        Self { pid }
    }
}

impl Check for ProcessPresent {
    fn name(&self) -> &str {
        "process.present"
    }

    fn run(&self) -> CheckOutcome {
        match inspect_process(self.pid) {
            Some(info) => CheckOutcome {
                passed: true,
                observed: format!("pid {} present ({})", self.pid, info.name),
            },
            None => CheckOutcome {
                passed: false,
                observed: format!("pid {} absent", self.pid),
            },
        }
    }
}

/// A fresh system handle, or `None` when the OS table cannot be read.
///
/// An empty process list therefore means "snapshot failed", never "no
/// processes exist".
fn fresh_system() -> Option<sysinfo::System> {
    sysinfo::System::new().ok()
}

/// Fresh snapshot of every visible process, sorted by pid.
#[must_use]
pub fn list_processes() -> Vec<ProcessInfo> {
    let Some(mut system) = fresh_system() else {
        return Vec::new();
    };
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut processes: Vec<ProcessInfo> =
        system.processes().values().map(ProcessInfo::from).collect();
    processes.sort_by_key(|p| p.pid);
    processes
}

/// Fresh lookup of one pid, or `None` when it does not exist.
#[must_use]
pub fn inspect_process(pid: u32) -> Option<ProcessInfo> {
    let mut system = fresh_system()?;
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    system
        .process(sysinfo::Pid::from_u32(pid))
        .map(ProcessInfo::from)
}

impl From<&sysinfo::Process> for ProcessInfo {
    fn from(process: &sysinfo::Process) -> Self {
        Self {
            pid: process.pid().as_u32(),
            name: process.name().to_string_lossy().into_owned(),
            exe: process.exe().map(|exe| exe.display().to_string()),
            memory_bytes: process.memory(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_is_visible() {
        let own = std::process::id();
        let info = inspect_process(own).expect("test runner must see itself");
        assert_eq!(info.pid, own);
        assert!(!info.name.is_empty());
    }

    #[test]
    fn unknown_pid_is_absent() {
        assert_eq!(inspect_process(u32::MAX), None);
    }

    #[test]
    fn list_is_sorted_and_non_empty() {
        let processes = list_processes();
        assert!(!processes.is_empty());
        let mut pids: Vec<u32> = processes.iter().map(|p| p.pid).collect();
        let mut sorted = pids.clone();
        sorted.sort_unstable();
        assert_eq!(pids, sorted);
        pids.sort_unstable();
        pids.dedup();
        assert_eq!(pids.len(), processes.len());
    }

    #[test]
    fn presence_check_passes_for_self_and_fails_for_unknown() {
        assert!(ProcessPresent::new(std::process::id()).run().passed);
        assert!(!ProcessPresent::new(u32::MAX).run().passed);
    }
}
