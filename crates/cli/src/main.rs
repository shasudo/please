//! PLEASE CLI: manual debugging, scripting, and testing.
//!
//! Every request travels the daemon pipeline: authorize, execute, verify,
//! audit. Reads run on inspection scopes; writes and termination additionally
//! need `--approve`, which records the invoking human's explicit approval.
//! Failures exit nonzero with the reason on stderr.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

mod setup;
use please_core::registry::PermissionScope;
use please_daemon::Daemon;
use please_fs::{DEFAULT_READ_LIMIT_BYTES, DEFAULT_WRITE_LIMIT_BYTES};
use please_security::approval::{now_unix_secs, Approval, ApprovalSet};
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
    /// SQLite file for the durable audit log. Without it, audit entries live
    /// only for the duration of the command.
    #[arg(long, global = true)]
    audit_db: Option<PathBuf>,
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
    /// Application control.
    App {
        #[command(subcommand)]
        action: AppAction,
    },
    /// Controlled program execution.
    Terminal {
        #[command(subcommand)]
        action: TerminalAction,
    },
    /// Desktop observation (macOS window server).
    Desktop {
        #[command(subcommand)]
        action: DesktopAction,
    },
    /// Stored operation history. Needs --audit-db: the file that holds them.
    Operations {
        #[command(subcommand)]
        action: OperationAction,
    },
    /// Install binaries and register the MCP server with detected clients.
    Setup {
        /// Grant agents standing approval (PLEASE_YOLO=1) in client configs.
        #[arg(long)]
        yolo: bool,
        /// Print the plan without changing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Check installation and client registrations, with repairs.
    Doctor,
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
    /// Terminate one pid with SIGTERM (needs --approve).
    Terminate {
        /// Process id to terminate.
        pid: u32,
        /// I, the human running this, approve this high-risk operation.
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AppAction {
    /// Launch a macOS application, optionally opening a path (needs --approve).
    Launch {
        /// Application name, as shown in /Applications.
        app: String,
        /// Path to open in the application.
        path: Option<PathBuf>,
        /// Process name to verify, since bundles and processes disagree
        /// ("Visual Studio Code" runs as `Code`).
        #[arg(long)]
        expect: String,
        /// I, the human running this, approve this medium-risk operation.
        #[arg(long)]
        approve: bool,
    },
    /// Open a folder in Visual Studio Code and verify it (needs --approve).
    Open {
        /// Folder to open. Must exist.
        path: PathBuf,
        /// I, the human running this, approve this medium-risk operation.
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Subcommand, Debug)]
enum TerminalAction {
    /// Execute a program with argv (no shell), a timeout, and output caps
    /// (needs --approve).
    Exec {
        /// Executable name or path. No shell: metacharacters are data.
        program: String,
        /// Arguments passed untouched to the executable.
        args: Vec<String>,
        /// Working directory. Must exist.
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Wall-clock budget in seconds (1-600). The child is killed past it.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        /// Extra KEY=VALUE pairs layered over the inherited environment.
        /// Repeatable.
        #[arg(long = "env")]
        env: Vec<String>,
        /// I, the human running this, approve this high-risk operation.
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Subcommand, Debug)]
enum DesktopAction {
    /// Screenshot the main display to a PNG file (needs --approve).
    Screenshot {
        /// Where to write the PNG. Defaults to a temp file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// I, the human running this, approve this medium-risk operation.
        /// Screenshots can expose secrets.
        #[arg(long)]
        approve: bool,
    },
    /// List on-screen windows with owning apps and bounds.
    Windows,
    /// Move to a point and click (needs --approve).
    Click {
        /// Target x in display points.
        x: f64,
        /// Target y in display points.
        y: f64,
        /// Which button: left or right.
        #[arg(long, default_value = "left")]
        button: String,
        /// I, the human running this, approve this high-risk operation.
        #[arg(long)]
        approve: bool,
    },
    /// Type text into the focused application (needs --approve).
    Type {
        /// Words are joined with spaces, so quoting is optional.
        text: Vec<String>,
        /// I, the human running this, approve this high-risk operation.
        #[arg(long)]
        approve: bool,
    },
    /// Press a key with optional modifiers (needs --approve).
    Key {
        /// Key name: one character, or enter, escape, tab, f1-f12, arrows...
        key: String,
        /// Modifiers held: cmd, shift, alt, ctrl. Repeatable.
        #[arg(long = "modifier")]
        modifiers: Vec<String>,
        /// I, the human running this, approve this high-risk operation.
        #[arg(long)]
        approve: bool,
    },
    /// Scroll lines at the cursor (needs --approve).
    Scroll {
        /// Lines down (negative scrolls up).
        dy: i32,
        /// Lines right (negative scrolls left).
        #[arg(long, default_value_t = 0)]
        dx: i32,
        /// I, the human running this, approve this high-risk operation.
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Subcommand, Debug)]
enum OperationAction {
    /// List stored operations, oldest first.
    List,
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
    /// Replace a file's contents (needs --approve).
    Write {
        /// Path to write.
        path: PathBuf,
        /// New contents.
        content: String,
        /// Maximum bytes to write.
        #[arg(long, default_value_t = DEFAULT_WRITE_LIMIT_BYTES)]
        limit_bytes: u64,
        /// I, the human running this, approve this medium-risk operation.
        #[arg(long)]
        approve: bool,
    },
    /// Create a directory and its missing parents (needs --approve).
    Mkdir {
        /// Path to create.
        path: PathBuf,
        /// I, the human running this, approve this medium-risk operation.
        #[arg(long)]
        approve: bool,
    },
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        eprintln!("please: {error}");
        std::process::exit(1);
    }
}

/// Shorten a label to `width` characters for table output.
fn truncate(text: &str, width: usize) -> String {
    if text.chars().count() > width {
        format!(
            "{}..",
            text.chars()
                .take(width.saturating_sub(2))
                .collect::<String>()
        )
    } else {
        text.to_string()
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

/// Scopes this CLI grants itself: the full v0.1 set. Writes and termination
/// still stop without an explicit per-command `--approve`.
fn full_policy() -> AccessPolicy {
    AccessPolicy::new(vec![
        PermissionScope::SystemRead,
        PermissionScope::FilesystemRead,
        PermissionScope::ProcessRead,
        PermissionScope::FilesystemWrite,
        PermissionScope::ProcessManage,
        PermissionScope::ApplicationLaunch,
        PermissionScope::TerminalExec,
        PermissionScope::DesktopCapture,
        PermissionScope::DesktopControl,
    ])
}

/// Approval the invoking human grants with `--approve`, good for five minutes.
fn human_approval(capability: &str, approve: bool, now: u64) -> ApprovalSet {
    if approve {
        ApprovalSet::new(vec![Approval::new(capability, now, 300)])
    } else {
        ApprovalSet::none()
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let daemon = Daemon::new();
    let policy = full_policy();
    let none = ApprovalSet::none();
    let mut audit = match &cli.audit_db {
        Some(path) => AuditLog::open_persistent(path)?,
        None => AuditLog::new(),
    };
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
            println!("yolo:      {}", please_security::approval::yolo_enabled());
        }
        Command::Fs {
            action: FsAction::Inspect { path },
        } => {
            let meta = daemon.inspect_file(&policy, &none, &mut audit, "cli", &path, now)?;
            let kind = if meta.is_dir { "dir" } else { "file" };
            println!("path: {}", meta.path.display());
            println!("kind: {kind}");
            println!("size: {} bytes", meta.len);
        }
        Command::Fs {
            action: FsAction::Read { path, limit_bytes },
        } => {
            let report =
                daemon.read_file(&policy, &none, &mut audit, "cli", &path, limit_bytes, now)?;
            // Closed pipes end output quietly, like the process table below.
            use std::io::Write as _;
            let _ = write!(std::io::stdout().lock(), "{}", report.content);
        }
        Command::Process {
            action: ProcessAction::List,
        } => {
            let report = daemon.list_processes(&policy, &none, &mut audit, "cli", now)?;
            write_process_table(&report.processes);
        }
        Command::Process {
            action: ProcessAction::Inspect { pid },
        } => {
            let report = daemon.inspect_process(&policy, &none, &mut audit, "cli", pid, now)?;
            println!("pid:    {}", report.process.pid);
            println!("name:   {}", report.process.name);
            println!(
                "exe:    {}",
                report.process.exe.as_deref().unwrap_or("(unknown)")
            );
            println!("memory: {} bytes", report.process.memory_bytes);
        }
        Command::Fs {
            action:
                FsAction::Write {
                    path,
                    content,
                    limit_bytes,
                    approve,
                },
        } => {
            let approvals = human_approval("filesystem.write", approve, now);
            let report = daemon.write_file(
                &policy,
                &approvals,
                &mut audit,
                "cli",
                &path,
                &content,
                limit_bytes,
                now,
            )?;
            println!("wrote {} bytes to {}", report.len, report.path.display());
        }
        Command::Process {
            action: ProcessAction::Terminate { pid, approve },
        } => {
            let approvals = human_approval("process.manage", approve, now);
            let report =
                daemon.terminate_process(&policy, &approvals, &mut audit, "cli", pid, now)?;
            println!(
                "terminated pid {}, {:?}",
                report.pid, report.verification.status
            );
        }
        Command::Fs {
            action: FsAction::Mkdir { path, approve },
        } => {
            let approvals = human_approval("filesystem.create-dir", approve, now);
            let report = daemon.create_dir(&policy, &approvals, &mut audit, "cli", &path, now)?;
            println!("created {}", report.path.display());
        }
        Command::App {
            action:
                AppAction::Launch {
                    app,
                    path,
                    expect,
                    approve,
                },
        } => {
            let approvals = human_approval("application.launch", approve, now);
            let report = daemon.launch_app(
                &policy,
                &approvals,
                &mut audit,
                "cli",
                &app,
                path.as_deref(),
                &expect,
                now,
            )?;
            println!("launched {app}, pids: {:?}", report.pids);
        }
        Command::App {
            action: AppAction::Open { path, approve },
        } => {
            let approvals = human_approval("application.open-workspace", approve, now);
            let report =
                daemon.open_workspace(&policy, &approvals, &mut audit, "cli", &path, now)?;
            println!("opened {} ({})", report.path.display(), report.state);
        }
        Command::Setup { yolo, dry_run } => {
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .map_err(|_| anyhow::anyhow!("HOME is not set"))?;
            let exe = std::env::current_exe()?;
            let exe_dir = exe
                .parent()
                .ok_or_else(|| anyhow::anyhow!("current executable has no parent directory"))?;
            for line in setup::run_setup(
                &home,
                exe_dir,
                &setup::RealRunner,
                &setup::SetupOptions { yolo },
                dry_run,
            )? {
                println!("{line}");
            }
        }
        Command::Doctor => {
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .map_err(|_| anyhow::anyhow!("HOME is not set"))?;
            let want_yolo = please_security::approval::yolo_enabled();
            let mut failed = 0;
            for check in setup::run_doctor(&home, &setup::RealRunner, want_yolo) {
                println!(
                    "{}  {:<8} {}",
                    check.status.label(),
                    check.name,
                    check.detail
                );
                if let Some(fix) = &check.fix {
                    println!("           fix: {fix}");
                }
                if check.status == setup::Status::Fail {
                    failed += 1;
                }
            }
            if failed > 0 {
                anyhow::bail!("{failed} check(s) need attention");
            }
        }
        Command::Terminal {
            action:
                TerminalAction::Exec {
                    program,
                    args,
                    cwd,
                    timeout_secs,
                    env,
                    approve,
                },
        } => {
            if timeout_secs == 0 || timeout_secs > please_terminal::MAX_TIMEOUT_SECS {
                anyhow::bail!(
                    "timeout_secs must be 1..={}",
                    please_terminal::MAX_TIMEOUT_SECS
                );
            }
            let mut env_add = Vec::new();
            for pair in &env {
                let (key, value) = pair
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("env must be KEY=VALUE, got {pair:?}"))?;
                if key.is_empty() {
                    anyhow::bail!("env must be KEY=VALUE, got {pair:?}");
                }
                env_add.push((key.to_string(), value.to_string()));
            }
            let approvals = human_approval("terminal.exec", approve, now);
            let request = please_terminal::ExecRequest {
                program: program.clone(),
                args,
                cwd,
                env_add,
                timeout: std::time::Duration::from_secs(timeout_secs),
                output_limit: please_terminal::OUTPUT_LIMIT_BYTES,
            };
            let report =
                daemon.execute_command(&policy, &approvals, &mut audit, "cli", &request, now)?;
            println!(
                "exit: {}",
                report
                    .exit_code
                    .map_or("(signaled)".to_string(), |code| code.to_string())
            );
            if report.stdout_truncated || report.stderr_truncated {
                println!("(output truncated to the per-stream cap)");
            }
            use std::io::Write as _;
            let _ = write!(std::io::stdout().lock(), "{}", report.stdout);
            if !report.stderr.is_empty() {
                eprintln!("stderr:\n{}", report.stderr);
            }
        }
        Command::Desktop {
            action: DesktopAction::Screenshot { out, approve },
        } => {
            let approvals = human_approval("desktop.capture", approve, now);
            let report = daemon.capture_desktop(&policy, &approvals, &mut audit, "cli", now)?;
            let path = out.unwrap_or_else(|| {
                std::env::temp_dir().join(format!("please-screenshot-{now}.png"))
            });
            std::fs::write(&path, &report.bytes)?;
            println!(
                "captured {}x{} PNG ({} bytes) to {}",
                report.width,
                report.height,
                report.bytes.len(),
                path.display()
            );
        }
        Command::Desktop {
            action:
                DesktopAction::Click {
                    x,
                    y,
                    button,
                    approve,
                },
        } => {
            let button = match button.as_str() {
                "left" => please_desktop::MouseButton::Left,
                "right" => please_desktop::MouseButton::Right,
                other => anyhow::bail!("button must be left or right, got {other:?}"),
            };
            let approvals = human_approval("desktop.control", approve, now);
            let report =
                daemon.click_at(&policy, &approvals, &mut audit, "cli", x, y, button, now)?;
            println!(
                "clicked ({x:.0}, {y:.0}), cursor at ({:.0}, {:.0})",
                report.measured_x, report.measured_y
            );
        }
        Command::Desktop {
            action: DesktopAction::Type { text, approve },
        } => {
            let text = text.join(" ");
            let approvals = human_approval("desktop.control", approve, now);
            let report = daemon.type_text(&policy, &approvals, &mut audit, "cli", &text, now)?;
            println!("typed {} chars", report.len);
        }
        Command::Desktop {
            action:
                DesktopAction::Key {
                    key,
                    modifiers,
                    approve,
                },
        } => {
            let key = please_desktop::parse_key(&key)?;
            let mut parsed = Vec::new();
            for modifier in &modifiers {
                parsed.push(please_desktop::parse_modifier(modifier)?);
            }
            let approvals = human_approval("desktop.control", approve, now);
            daemon.press_key(&policy, &approvals, &mut audit, "cli", key, &parsed, now)?;
            println!("pressed {key:?}");
        }
        Command::Desktop {
            action: DesktopAction::Scroll { dy, dx, approve },
        } => {
            let approvals = human_approval("desktop.control", approve, now);
            daemon.scroll(&policy, &approvals, &mut audit, "cli", dx, dy, now)?;
            println!("scrolled ({dx}, {dy})");
        }
        Command::Desktop {
            action: DesktopAction::Windows,
        } => {
            let report = daemon.list_windows(&policy, &none, &mut audit, "cli", now)?;
            println!("{:>8}  {:<20} {:<40} BOUNDS", "ID", "APP", "TITLE");
            for window in &report.windows {
                let mut title = window.title.replace('\n', " ");
                if title.chars().count() > 38 {
                    title = format!("{}..", title.chars().take(36).collect::<String>());
                }
                println!(
                    "{:>8}  {:<20} {:<40} {}x{} @ {},{}",
                    window.id,
                    truncate(&window.app, 20),
                    title,
                    window.width as i64,
                    window.height as i64,
                    window.x as i64,
                    window.y as i64
                );
            }
        }
        Command::Operations {
            action: OperationAction::List,
        } => {
            if cli.audit_db.is_none() {
                anyhow::bail!("operations list needs --audit-db <path>: that file holds them");
            }
            let operations = audit.load_operations()?;
            println!("{:>6}  {:<20} {:<8} ACTOR", "ID", "CAPABILITY", "STATE");
            for operation in &operations {
                println!(
                    "{:>6}  {:<20} {:<8} {}",
                    operation.id, operation.capability, operation.state, operation.actor
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_global_audit_db_flag() {
        let cli = Cli::try_parse_from(["please", "--audit-db", "/tmp/audit.db", "system", "info"])
            .unwrap();
        assert_eq!(cli.audit_db, Some(PathBuf::from("/tmp/audit.db")));
        let cli = Cli::try_parse_from(["please", "system", "info"]).unwrap();
        assert_eq!(cli.audit_db, None);
    }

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
    fn parses_operations_list() {
        let cli = Cli::try_parse_from(["please", "operations", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Operations {
                action: OperationAction::List
            }
        ));
    }

    #[test]
    fn parses_setup_and_doctor() {
        let cli = Cli::try_parse_from(["please", "setup", "--yolo", "--dry-run"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Setup {
                yolo: true,
                dry_run: true
            }
        ));
        let cli = Cli::try_parse_from(["please", "setup"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Setup {
                yolo: false,
                dry_run: false
            }
        ));
        let cli = Cli::try_parse_from(["please", "doctor"]).unwrap();
        assert!(matches!(cli.command, Command::Doctor));
    }

    #[test]
    fn parses_terminal_exec() {
        let cli = Cli::try_parse_from([
            "please",
            "terminal",
            "exec",
            "echo",
            "hi",
            "--cwd",
            "/tmp",
            "--timeout-secs",
            "10",
            "--env",
            "FOO=bar",
            "--approve",
        ])
        .unwrap();
        match cli.command {
            Command::Terminal {
                action:
                    TerminalAction::Exec {
                        program,
                        args,
                        cwd,
                        timeout_secs,
                        env,
                        approve,
                    },
            } => {
                assert_eq!(program, "echo");
                assert_eq!(args, vec!["hi".to_string()]);
                assert_eq!(cwd, Some(PathBuf::from("/tmp")));
                assert_eq!(timeout_secs, 10);
                assert_eq!(env, vec!["FOO=bar".to_string()]);
                assert!(approve);
            }
            _ => panic!("wrong subcommand"),
        }
    }

    #[test]
    fn parses_desktop_commands() {
        let cli = Cli::try_parse_from([
            "please",
            "desktop",
            "screenshot",
            "--out",
            "/tmp/s.png",
            "--approve",
        ])
        .unwrap();
        match cli.command {
            Command::Desktop {
                action: DesktopAction::Screenshot { out, approve },
            } => {
                assert_eq!(out, Some(PathBuf::from("/tmp/s.png")));
                assert!(approve);
            }
            _ => panic!("wrong subcommand"),
        }
        let cli = Cli::try_parse_from(["please", "desktop", "windows"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Desktop {
                action: DesktopAction::Windows
            }
        ));
    }

    #[test]
    fn parses_desktop_control_commands() {
        let cli =
            Cli::try_parse_from(["please", "desktop", "click", "10", "20", "--approve"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Desktop {
                action: DesktopAction::Click { approve: true, .. }
            }
        ));
        let cli = Cli::try_parse_from(["please", "desktop", "type", "hello", "world"]).unwrap();
        match cli.command {
            Command::Desktop {
                action: DesktopAction::Type { text, approve },
            } => {
                assert_eq!(text, vec!["hello".to_string(), "world".to_string()]);
                assert!(!approve);
            }
            _ => panic!("wrong subcommand"),
        }
        let cli = Cli::try_parse_from([
            "please",
            "desktop",
            "key",
            "c",
            "--modifier",
            "cmd",
            "--approve",
        ])
        .unwrap();
        match cli.command {
            Command::Desktop {
                action:
                    DesktopAction::Key {
                        key,
                        modifiers,
                        approve,
                    },
            } => {
                assert_eq!(key, "c");
                assert_eq!(modifiers, vec!["cmd".to_string()]);
                assert!(approve);
            }
            _ => panic!("wrong subcommand"),
        }
        let cli = Cli::try_parse_from(["please", "desktop", "scroll", "3", "--approve"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Desktop {
                action: DesktopAction::Scroll { dy: 3, .. }
            }
        ));
    }

    #[test]
    fn truncate_shortens_labels() {
        assert_eq!(truncate("Code", 20), "Code");
        assert_eq!(
            truncate("averylongapplicationname", 20),
            "averylongapplicati.."
        );
    }

    #[test]
    fn parses_app_open() {
        let cli = Cli::try_parse_from(["please", "app", "open", "/tmp", "--approve"]).unwrap();
        match cli.command {
            Command::App {
                action: AppAction::Open { path, approve },
            } => {
                assert_eq!(path, PathBuf::from("/tmp"));
                assert!(approve);
            }
            _ => panic!("wrong subcommand"),
        }
    }

    #[test]
    fn parses_mkdir_and_app_launch() {
        let cli = Cli::try_parse_from(["please", "fs", "mkdir", "/tmp/x", "--approve"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Fs {
                action: FsAction::Mkdir { approve: true, .. }
            }
        ));
        let cli = Cli::try_parse_from([
            "please",
            "app",
            "launch",
            "TextEdit",
            "/tmp/a.txt",
            "--expect",
            "TextEdit",
            "--approve",
        ])
        .unwrap();
        match cli.command {
            Command::App {
                action:
                    AppAction::Launch {
                        app,
                        path,
                        expect,
                        approve,
                    },
            } => {
                assert_eq!(app, "TextEdit");
                assert_eq!(path, Some(PathBuf::from("/tmp/a.txt")));
                assert_eq!(expect, "TextEdit");
                assert!(approve);
            }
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
    fn parses_write_and_terminate_with_approve() {
        let cli = Cli::try_parse_from(["please", "fs", "write", "/tmp/a.txt", "hi", "--approve"])
            .unwrap();
        match cli.command {
            Command::Fs {
                action:
                    FsAction::Write {
                        approve,
                        limit_bytes,
                        ..
                    },
            } => {
                assert!(approve);
                assert_eq!(limit_bytes, DEFAULT_WRITE_LIMIT_BYTES);
            }
            _ => panic!("wrong subcommand"),
        }
        let cli = Cli::try_parse_from(["please", "fs", "write", "/tmp/a.txt", "hi"]).unwrap();
        match cli.command {
            Command::Fs {
                action: FsAction::Write { approve, .. },
            } => assert!(!approve),
            _ => panic!("wrong subcommand"),
        }
        let cli =
            Cli::try_parse_from(["please", "process", "terminate", "99", "--approve"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Process {
                action: ProcessAction::Terminate {
                    pid: 99,
                    approve: true
                }
            }
        ));
    }

    #[test]
    fn full_policy_covers_v1_scopes_but_not_security() {
        let policy = full_policy();
        assert!(policy.covers(&[PermissionScope::SystemRead]));
        assert!(policy.covers(&[PermissionScope::FilesystemRead]));
        assert!(policy.covers(&[PermissionScope::ProcessRead]));
        assert!(policy.covers(&[PermissionScope::FilesystemWrite]));
        assert!(policy.covers(&[PermissionScope::ProcessManage]));
        assert!(policy.covers(&[PermissionScope::ApplicationLaunch]));
        assert!(policy.covers(&[PermissionScope::TerminalExec]));
        assert!(policy.covers(&[PermissionScope::DesktopCapture]));
        assert!(policy.covers(&[PermissionScope::DesktopControl]));
        assert!(!policy.covers(&[PermissionScope::SecurityManage]));
    }

    #[test]
    fn human_approval_is_bound_and_absent_by_default() {
        let granted = human_approval("filesystem.write", true, 1_000);
        assert!(granted.valid_for("filesystem.write", 1_000));
        assert!(!granted.valid_for("process.manage", 1_000));
        assert!(
            !human_approval("filesystem.write", false, 1_000).valid_for("filesystem.write", 1_000)
        );
    }
}
