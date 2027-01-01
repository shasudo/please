//! Visual Studio Code adapter: the reference [`Adapter`](super::Adapter)
//! implementation.
//!
//! Detection reads the filesystem and, at most, one short `code --version`
//! probe. Opening uses the `code` CLI, falling back to `open -a` on macOS.
//! Verification never trusts the launch alone: it matches the folder name
//! in `code --status` output *and* in the window titles, because either
//! source alone can lie (a renamed window, a stale status section).

use super::{Adapter, AdapterError, InstalledApp};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const ADAPTER_ID: &str = "vscode";
pub const ADAPTER_VERSION: &str = "0.1.0";
pub const APP_NAME: &str = "Visual Studio Code";
pub const BUNDLE_NAME: &str = "Visual Studio Code.app";
pub const CLI_NAME: &str = "code";
/// Process name of the running application (the bundle runs as `Code`).
pub const PROCESS_NAME: &str = "Code";

/// Seconds to wait for `code <path>` to hand off to the running instance.
pub const OPEN_TIMEOUT_SECS: u64 = 30;
/// Seconds to wait for `code --status`, which queries a live instance.
pub const STATUS_TIMEOUT_SECS: u64 = 10;
/// Seconds to wait for `code --version`, which needs no instance.
const VERSION_TIMEOUT_SECS: u64 = 5;

/// Whether the requested folder is observably open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceState {
    /// Two independent sources agree: the folder is open.
    Open,
    /// The application runs but the folder is unconfirmed.
    Running,
    /// The application is not running.
    Absent,
}

/// The VS Code adapter.
pub struct VsCodeAdapter;

impl Adapter for VsCodeAdapter {
    fn id(&self) -> &'static str {
        ADAPTER_ID
    }

    fn display_name(&self) -> &'static str {
        APP_NAME
    }

    fn adapter_version(&self) -> &'static str {
        ADAPTER_VERSION
    }

    fn supported_platforms(&self) -> Vec<please_core::Platform> {
        vec![please_core::Platform::MacOs]
    }

    fn detect(&self) -> Option<InstalledApp> {
        detect_in(
            &default_app_dirs(),
            &std::env::var_os("PATH").unwrap_or_default(),
        )
    }
}

/// Where macOS keeps applications: system-wide, then per-user.
fn default_app_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join("Applications"));
    }
    dirs
}

/// Find the bundle and CLI under explicit roots. Pure input in, no ambient
/// reads, so tests script the whole filesystem.
pub fn detect_in(app_dirs: &[PathBuf], path_var: &OsStr) -> Option<InstalledApp> {
    let path = app_dirs
        .iter()
        .map(|dir| dir.join(BUNDLE_NAME))
        .find(|bundle| bundle.is_dir())?;
    let cli = std::env::split_paths(path_var)
        .map(|dir| dir.join(CLI_NAME))
        .find(|candidate| is_executable(candidate));
    let version = cli.as_ref().and_then(|cli| cli_version(cli));
    Some(InstalledApp {
        adapter_id: ADAPTER_ID.to_string(),
        name: APP_NAME.to_string(),
        version,
        path,
        cli,
    })
}

/// Runnable file: exists with an execute bit (Unix) or any file elsewhere.
fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// First line of `code --version`, or `None` on any failure.
fn cli_version(cli: &Path) -> Option<String> {
    let request = please_terminal::ExecRequest {
        program: cli.to_string_lossy().into_owned(),
        args: vec!["--version".to_string()],
        cwd: None,
        env_add: vec![],
        timeout: Duration::from_secs(VERSION_TIMEOUT_SECS),
        output_limit: 1024,
    };
    let outcome = please_terminal::run(&request).ok()?;
    if outcome.exit_code != Some(0) {
        return None;
    }
    parse_version(&outcome.stdout)
}

/// First non-empty output line.
fn parse_version(output: &str) -> Option<String> {
    output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

/// Decide from two independent observations plus whether the application
/// runs at all. Both sources must name the folder for [`WorkspaceState::Open`]:
/// either alone degrades to [`WorkspaceState::Running`], and a stopped
/// application is [`WorkspaceState::Absent`] no matter what stale text says.
pub fn workspace_state(
    status_output: Option<&str>,
    code_window_titles: &[String],
    folder_name: &str,
    code_running: bool,
) -> WorkspaceState {
    let status_match = status_output.is_some_and(|output| {
        output.lines().any(|line| {
            let line = line.trim().trim_start_matches('|').trim();
            line == format!("Folder ({folder_name})")
                || line.starts_with(&format!("Folder ({folder_name}):"))
                || line == format!("Workspace ({folder_name})")
                || line.starts_with(&format!("Workspace ({folder_name}):"))
        })
    });
    let title_match = code_window_titles
        .iter()
        .any(|title| title == folder_name || title == &format!("{folder_name} \u{25cf}"));
    if !code_running {
        return WorkspaceState::Absent;
    }
    if status_match && title_match {
        WorkspaceState::Open
    } else {
        WorkspaceState::Running
    }
}

/// Ask the application to open `path`, via the CLI or `open -a` fallback.
/// A nonzero handoff is a refusal, not a success.
pub fn open_workspace(app: &InstalledApp, path: &Path) -> Result<(), AdapterError> {
    if let Some(cli) = &app.cli {
        let request = please_terminal::ExecRequest {
            program: cli.to_string_lossy().into_owned(),
            args: vec![path.to_string_lossy().into_owned()],
            cwd: None,
            env_add: vec![],
            timeout: Duration::from_secs(OPEN_TIMEOUT_SECS),
            output_limit: 4096,
        };
        let outcome = please_terminal::run(&request).map_err(|e| AdapterError::LaunchFailed {
            reason: e.to_string(),
        })?;
        if outcome.timed_out {
            return Err(AdapterError::LaunchFailed {
                reason: "opening timed out".to_string(),
            });
        }
        if outcome.exit_code != Some(0) {
            return Err(AdapterError::LaunchFailed {
                reason: format!("exit {:?}: {}", outcome.exit_code, outcome.stderr.trim()),
            });
        }
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let request = please_terminal::ExecRequest {
            program: "/usr/bin/open".to_string(),
            args: vec![
                "-a".to_string(),
                app.path.to_string_lossy().into_owned(),
                path.to_string_lossy().into_owned(),
            ],
            cwd: None,
            env_add: vec![],
            timeout: Duration::from_secs(OPEN_TIMEOUT_SECS),
            output_limit: 4096,
        };
        let outcome = please_terminal::run(&request).map_err(|e| AdapterError::LaunchFailed {
            reason: e.to_string(),
        })?;
        if outcome.exit_code != Some(0) || outcome.timed_out {
            return Err(AdapterError::LaunchFailed {
                reason: "open -a did not hand off".to_string(),
            });
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(AdapterError::UnsupportedPlatform {
            adapter: ADAPTER_ID.to_string(),
        })
    }
}

/// Query the live application: run `code --status` when Code runs and match
/// the folder in its output. Status failures degrade to
/// [`WorkspaceState::Running`], never to a claimed open.
pub fn query_workspace_state(
    app: &InstalledApp,
    path: &Path,
    code_running: bool,
    code_window_titles: &[String],
) -> WorkspaceState {
    let Some(folder) = path.file_name().and_then(|n| n.to_str()) else {
        return if code_running {
            WorkspaceState::Running
        } else {
            WorkspaceState::Absent
        };
    };
    if !code_running {
        return WorkspaceState::Absent;
    }
    let status = app.cli.as_ref().and_then(|cli| {
        let request = please_terminal::ExecRequest {
            program: cli.to_string_lossy().into_owned(),
            args: vec!["--status".to_string()],
            cwd: None,
            env_add: vec![],
            timeout: Duration::from_secs(STATUS_TIMEOUT_SECS),
            output_limit: 1024 * 1024,
        };
        let outcome = please_terminal::run(&request).ok()?;
        if outcome.exit_code != Some(0) || outcome.timed_out {
            return None;
        }
        Some(outcome.stdout)
    });
    workspace_state(status.as_deref(), code_window_titles, folder, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("please-vscode-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_cli(dir: &Path, body: &str) -> PathBuf {
        let cli = dir.join("bin").join(CLI_NAME);
        std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
        std::fs::write(&cli, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        cli
    }

    fn path_var(dir: &Path) -> OsString {
        OsString::from(dir.join("bin").to_string_lossy().into_owned())
    }

    #[test]
    fn detect_finds_bundle_cli_and_version() {
        let root = scratch("detect");
        let apps = root.join("Applications");
        std::fs::create_dir_all(apps.join(BUNDLE_NAME)).unwrap();
        let cli = fake_cli(&root, "#!/bin/sh\necho \"9.9.9-test\"\n");
        let found = detect_in(std::slice::from_ref(&apps), &path_var(&root)).unwrap();
        assert_eq!(found.adapter_id, ADAPTER_ID);
        assert_eq!(found.name, APP_NAME);
        assert_eq!(found.version.as_deref(), Some("9.9.9-test"));
        assert_eq!(found.cli.as_deref(), Some(cli.as_path()));
        assert!(detect_in(&[], &path_var(&root)).is_none());
        assert!(
            detect_in(std::slice::from_ref(&apps), &OsString::from("/no-such-dir"))
                .unwrap()
                .cli
                .is_none()
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn version_parses_first_line() {
        assert_eq!(parse_version("1.2.3\nabc\n"), Some("1.2.3".to_string()));
        assert_eq!(parse_version("\n  \n"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn workspace_state_needs_both_sources() {
        let status = "|  Window (my-project)\n|    Folder (my-project): more than 1 files\n";
        let titles = vec!["my-project".to_string()];
        assert_eq!(
            workspace_state(Some(status), &titles, "my-project", true),
            WorkspaceState::Open
        );
        assert_eq!(
            workspace_state(Some(status), &[], "my-project", true),
            WorkspaceState::Running
        );
        assert_eq!(
            workspace_state(None, &titles, "my-project", true),
            WorkspaceState::Running
        );
        assert_eq!(
            workspace_state(Some(status), &titles, "other", true),
            WorkspaceState::Running
        );
        assert_eq!(
            workspace_state(Some(status), &titles, "my-project", false),
            WorkspaceState::Absent
        );
        assert_eq!(
            workspace_state(None, &[], "my-project", false),
            WorkspaceState::Absent
        );
    }

    #[test]
    fn open_refusal_is_an_error() {
        let app = InstalledApp {
            adapter_id: ADAPTER_ID.to_string(),
            name: APP_NAME.to_string(),
            version: None,
            path: PathBuf::from("/Applications/Visual Studio Code.app"),
            cli: Some(PathBuf::from("/bin/false")),
        };
        assert!(matches!(
            open_workspace(&app, Path::new("/tmp")),
            Err(AdapterError::LaunchFailed { .. })
        ));
    }
}
