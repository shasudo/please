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
}

#[derive(Subcommand, Debug)]
enum SystemAction {
    /// Print OS platform, release, and architecture.
    Info,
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

/// Scopes this CLI grants itself: inspection only, never mutation.
fn read_only_policy() -> AccessPolicy {
    AccessPolicy::new(vec![
        PermissionScope::SystemRead,
        PermissionScope::FilesystemRead,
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
            print!("{}", report.content);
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
    fn read_only_policy_covers_inspection() {
        let policy = read_only_policy();
        assert!(policy.covers(&[PermissionScope::SystemRead]));
        assert!(policy.covers(&[PermissionScope::FilesystemRead]));
        assert!(!policy.covers(&[PermissionScope::FilesystemWrite]));
    }
}
