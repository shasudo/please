//! Read-only process inspection: snapshots, lookups, and a presence check.
//!
//! The backend is `sysinfo`, which reads the OS process table directly — no
//! shell-outs, no text parsing. Each call takes a fresh snapshot, so callers
//! always see current state, and verification re-observes independently.

use please_verification::check::{Check, CheckOutcome};

/// What one snapshot observed about one process.
///
/// `args` is the full command line: it distinguishes same-name processes
/// (a workspace path in an editor's argv, a script behind an interpreter)
/// where name and exe alone cannot.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub args: Vec<String>,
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

/// Whether a snapshot entry counts as a live process.
///
/// Zombies hold no resources: only an un-reaped exit code waiting on its
/// parent. Reporting them absent keeps `inspect`, `list`, and termination
/// verification consistent with each other.
fn is_live(process: &sysinfo::Process) -> bool {
    !matches!(process.status(), sysinfo::ProcessStatus::Zombie)
}

/// Fresh snapshot of every live process, sorted by pid.
#[must_use]
pub fn list_processes() -> Vec<ProcessInfo> {
    let Some(mut system) = fresh_system() else {
        return Vec::new();
    };
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut processes: Vec<ProcessInfo> = system
        .processes()
        .values()
        .filter(|p| is_live(p))
        .map(ProcessInfo::from)
        .collect();
    processes.sort_by_key(|p| p.pid);
    processes
}

/// Fresh lookup of one pid, or `None` when it is absent or a zombie.
#[must_use]
pub fn inspect_process(pid: u32) -> Option<ProcessInfo> {
    let mut system = fresh_system()?;
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    system
        .process(sysinfo::Pid::from_u32(pid))
        .filter(|p| is_live(p))
        .map(ProcessInfo::from)
}

/// Live processes whose name contains `query`, case-insensitively, sorted by
/// pid. Used to confirm an expected application actually started.
#[must_use]
pub fn find_by_name(query: &str) -> Vec<ProcessInfo> {
    let needle = query.to_lowercase();
    let mut matches: Vec<ProcessInfo> = list_processes()
        .into_iter()
        .filter(|p| p.name.to_lowercase().contains(&needle))
        .collect();
    matches.sort_by_key(|p| p.pid);
    matches
}

/// Outcome of asking the OS to terminate a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminateOutcome {
    /// SIGTERM was delivered; the process is exiting.
    Signalled,
    /// Nothing to do: the pid was already absent.
    AlreadyGone,
}

/// Failures when signalling a process.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TerminateError {
    /// The OS refused to deliver the signal (permissions, protected process).
    #[error("signal delivery failed for pid {pid}")]
    SignalFailed { pid: u32 },
}

/// Ask the OS to terminate `pid` with SIGTERM.
///
/// Idempotent: an already-absent pid reports [`TerminateOutcome::AlreadyGone`]
/// instead of erroring, so retries and double approvals are safe.
///
/// # Errors
///
/// Returns [`TerminateError::SignalFailed`] when the signal cannot be
/// delivered. Delivery is not completion: use [`ProcessAbsent`] to verify.
pub fn terminate_process(pid: u32) -> Result<TerminateOutcome, TerminateError> {
    let mut system = match fresh_system() {
        Some(system) => system,
        None => {
            return Err(TerminateError::SignalFailed { pid });
        }
    };
    system.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let Some(process) = system
        .process(sysinfo::Pid::from_u32(pid))
        .filter(|p| is_live(p))
    else {
        return Ok(TerminateOutcome::AlreadyGone);
    };
    match process.kill_with(sysinfo::Signal::Term) {
        Some(true) => Ok(TerminateOutcome::Signalled),
        _ => Err(TerminateError::SignalFailed { pid }),
    }
}

/// Expect a pid to stay absent. Verifies termination and failed lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessAbsent {
    pid: u32,
}

impl ProcessAbsent {
    #[must_use]
    pub fn new(pid: u32) -> Self {
        Self { pid }
    }
}

impl Check for ProcessAbsent {
    fn name(&self) -> &str {
        "process.absent"
    }

    fn run(&self) -> CheckOutcome {
        match inspect_process(self.pid) {
            None => CheckOutcome {
                passed: true,
                observed: format!("pid {} absent", self.pid),
            },
            Some(info) => CheckOutcome {
                passed: false,
                observed: format!("pid {} still present ({})", self.pid, info.name),
            },
        }
    }
}

impl From<&sysinfo::Process> for ProcessInfo {
    fn from(process: &sysinfo::Process) -> Self {
        Self {
            pid: process.pid().as_u32(),
            name: process.name().to_string_lossy().into_owned(),
            exe: process.exe().map(|exe| exe.display().to_string()),
            args: process
                .cmd()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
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

    #[test]
    fn terminate_signals_and_is_idempotent() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("sleep must exist");
        let pid = child.id();
        assert_eq!(terminate_process(pid).unwrap(), TerminateOutcome::Signalled);
        // Wait until the OS reports it gone (bounded): signal delivery is
        // not completion.
        let mut gone = false;
        for _ in 0..100 {
            if ProcessAbsent::new(pid).run().passed {
                gone = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(gone, "sleep did not exit after SIGTERM");
        assert_eq!(
            terminate_process(pid).unwrap(),
            TerminateOutcome::AlreadyGone
        );
        let _ = child.wait();
        assert!(ProcessAbsent::new(pid).run().passed);
    }

    #[test]
    fn finds_own_process_by_name_fragment() {
        let own = std::process::id();
        let info = inspect_process(own).unwrap();
        let fragment: String = info.name.chars().take(4).collect();
        let found = find_by_name(&fragment);
        assert!(found.iter().any(|p| p.pid == own));
        assert!(find_by_name("definitely-not-a-real-process-xyz").is_empty());
    }

    #[test]
    fn terminate_unknown_pid_is_already_gone() {
        assert_eq!(
            terminate_process(u32::MAX).unwrap(),
            TerminateOutcome::AlreadyGone
        );
    }
}
