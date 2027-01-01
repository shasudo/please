//! PLEASE CLI: manual debugging, scripting, and testing.
//!
//! A read-only tool for v0.1. It grants itself only inspection scopes, and
//! every request still travels the daemon pipeline: authorize, execute,
//! verify, audit. Failures exit nonzero with the reason on stderr.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use please_core::registry::PermissionScope;
use please_daemon::Daemon;
use please_fs::DEFAULT_READ_LIMIT_BYTES;
use please_security::approval::{now_unix_secs, ApprovalSet};
use please_security::audit::AuditLog;
use please_security::policy::AccessPolicy;

/// Operate this machine through the PLEASE pipeline.
#[derive(Parser, Debug)]
#[command(
    name = "please",
    version,
    about = "Local-first computer-control infrastructure"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Inspect the machine.
    System {
        #[command(subcommand)]
        action: SystemAction,
    },
    /// Filesystem inspection.
    Fs {
        #[command(subcommand)]
        action: FsAction,
    },
    /// Process inspection.
    Process {
        #[command(subcommand)]
        action: ProcessAction,
    },
}

#[derive(Subcommand, Debug)]
enum SystemAction {
    /// Print OS platform, release, and architecture.
    Info,
}

#[derive(Subcommand, Debug)]
enum ProcessAction {
    /// List visible processes.
    List,
    /// Inspect one pid.
    Inspect {
        /// Process id to inspect.
        pid: u32,
    },
}

#[derive(Subcommand, Debug)]
enum FsAction {
    /// Resolve a path and print its metadata.
    Inspect {
        /// Path to inspect.
        path: PathBuf,
    },
    /// Print a UTF-8 file's contents.
    Read {
        /// Path to read.
        path: PathBuf,
        /// Maximum bytes to read.
        #[arg(long, default_value_t = DEFAULT_READ_LIMIT_BYTES)]
        limit_bytes: u64,
    },
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        eprintln!("please: {error}");
        std::process::exit(1);
    }
}

/// Print the process table. A closed pipe (e.g. `| head`) ends output quietly
/// instead of panicking: a truncated listing is still a successful listing.
fn write_process_table(processes: &[please_process::ProcessInfo]) {
    use std::io::Write as _;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if writeln!(out, "{:>8} {:>10}  NAME", "PID", "MEM-MB").is_err() {
        return;
    }
    for process in processes {
        if writeln!(
            out,
            "{:>8} {:>10.1}  {}",
            process.pid,
            process.memory_bytes as f64 / 1_048_576.0,
            process.name
        )
        .is_err()
        {
            return;
        }
    }
}

/// Scopes this CLI grants itself: inspection only, never mutation.
fn read_only_policy() -> AccessPolicy {
    AccessPolicy::new(vec![
        PermissionScope::SystemRead,
        PermissionScope::FilesystemRead,
        PermissionScope::ProcessRead,
    ])
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let daemon = Daemon::new();
    let policy = read_only_policy();
    let approvals = ApprovalSet::none();
    let mut audit = AuditLog::new();
    let now = now_unix_secs();

    match cli.command {
        Command::System {
            action: SystemAction::Info,
        } => {
            let info = please_core::OsInfo::current();
            println!("platform:  {:?}", info.platform);
            println!("release:   {}", info.release);
            println!("arch:      {}", info.arch);
            println!("supported: {}", info.is_supported());
        }
        Command::Fs {
            action: FsAction::Inspect { path },
        } => {
            let meta = daemon.inspect_file(&policy, &approvals, &mut audit, "cli", &path, now)?;
            let kind = if meta.is_dir { "dir" } else { "file" };
            println!("path: {}", meta.path.display());
            println!("kind: {kind}");
            println!("size: {} bytes", meta.len);
        }
        Command::Fs {
            action: FsAction::Read { path, limit_bytes },
        } => {
            let report = daemon.read_file(
                &policy,
                &approvals,
                &mut audit,
                "cli",
                &path,
                limit_bytes,
                now,
            )?;
            // Closed pipes end output quietly, like the process table below.
            use std::io::Write as _;
            let _ = write!(std::io::stdout().lock(), "{}", report.content);
        }
        Command::Process {
            action: ProcessAction::List,
        } => {
            let report = daemon.list_processes(&policy, &approvals, &mut audit, "cli", now)?;
            write_process_table(&report.processes);
        }
        Command::Process {
            action: ProcessAction::Inspect { pid },
        } => {
            let report =
                daemon.inspect_process(&policy, &approvals, &mut audit, "cli", pid, now)?;
            println!("pid:    {}", report.process.pid);
            println!("name:   {}", report.process.name);
            println!(
                "exe:    {}",
                report.process.exe.as_deref().unwrap_or("(unknown)")
            );
            println!("memory: {} bytes", report.process.memory_bytes);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_system_info() {
        let cli = Cli::try_parse_from(["please", "system", "info"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::System {
                action: SystemAction::Info
            }
        ));
    }

    #[test]
    fn parses_fs_inspect() {
        let cli = Cli::try_parse_from(["please", "fs", "inspect", "/tmp"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Fs {
                action: FsAction::Inspect { .. }
            }
        ));
    }

    #[test]
    fn read_limit_defaults_to_one_mib() {
        let cli = Cli::try_parse_from(["please", "fs", "read", "/tmp/a.txt"]).unwrap();
        match cli.command {
            Command::Fs {
                action: FsAction::Read { limit_bytes, .. },
            } => assert_eq!(limit_bytes, DEFAULT_READ_LIMIT_BYTES),
            _ => panic!("wrong subcommand"),
        }
    }

    #[test]
    fn parses_process_commands() {
        let cli = Cli::try_parse_from(["please", "process", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Process {
                action: ProcessAction::List
            }
        ));
        let cli = Cli::try_parse_from(["please", "process", "inspect", "1"]).unwrap();
        match cli.command {
            Command::Process {
                action: ProcessAction::Inspect { pid },
            } => assert_eq!(pid, 1),
            _ => panic!("wrong subcommand"),
        }
    }

    #[test]
    fn read_only_policy_covers_inspection() {
        let policy = read_only_policy();
        assert!(policy.covers(&[PermissionScope::SystemRead]));
        assert!(policy.covers(&[PermissionScope::FilesystemRead]));
        assert!(policy.covers(&[PermissionScope::ProcessRead]));
        assert!(!policy.covers(&[PermissionScope::FilesystemWrite]));
    }
}
