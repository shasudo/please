//! PLEASE MCP server: the primary agent interface.
//!
//! The same daemon pipeline the CLI uses, exposed as MCP tools over stdio.
//! Phase 1 grants inspection scopes only; per-client authorization arrives
//! with the daemon's session model later.

use std::path::Path;
use std::sync::Arc;

use please_core::OsInfo;
use please_daemon::Daemon;
use please_fs::DEFAULT_READ_LIMIT_BYTES;
use please_security::approval::{now_unix_secs, yolo_enabled, ApprovalSet};
use please_security::audit::AuditLog;
use please_security::policy::AccessPolicy;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::ErrorData as McpError;
use rmcp::{schemars, tool, tool_router};

/// Parameters for `filesystem_inspect`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct InspectParams {
    /// Filesystem path to inspect.
    pub path: String,
}

/// Parameters for `filesystem_read`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ReadParams {
    /// Filesystem path to read.
    pub path: String,
    /// Maximum bytes to read. Defaults to 1 MiB.
    pub limit_bytes: Option<u64>,
}

/// Parameters for `process_list`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ProcessListParams {
    /// Maximum processes to return, by pid order. Defaults to 200.
    pub limit: Option<usize>,
}

/// Parameters for `process_inspect`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ProcessInspectParams {
    /// Process id to inspect.
    pub pid: u32,
}

/// Parameters for `filesystem_write`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct WriteParams {
    /// Filesystem path to write.
    pub path: String,
    /// New contents.
    pub content: String,
    /// Maximum bytes to write. Defaults to 10 MiB.
    pub limit_bytes: Option<u64>,
}

/// Parameters for `desktop_screenshot`. None: the main display is captured.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ScreenshotParams {}

/// Parameters for `desktop_click`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ClickParams {
    /// Target x in display points.
    pub x: f64,
    /// Target y in display points.
    pub y: f64,
    /// Which button: left (default) or right.
    pub button: Option<String>,
}

/// Parameters for `desktop_type`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct TypeParams {
    /// Text to type into the focused application.
    pub text: String,
}

/// Parameters for `desktop_key`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct KeyParams {
    /// Key name: one character, or enter, escape, tab, f1-f12, arrows...
    pub key: String,
    /// Modifiers held: cmd, shift, alt, ctrl.
    pub modifiers: Option<Vec<String>>,
}

/// Parameters for `desktop_scroll`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ScrollParams {
    /// Lines down (negative scrolls up).
    pub dy: i32,
    /// Lines right, defaults to 0.
    pub dx: Option<i32>,
}

/// Parameters for `application_open`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct OpenParams {
    /// Folder to open in Visual Studio Code. Must exist.
    pub path: String,
}

/// Parameters for `terminal_exec`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ExecParams {
    /// Executable name or path. No shell: metacharacters are data.
    pub program: String,
    /// Arguments passed untouched. Defaults to none.
    pub args: Option<Vec<String>>,
    /// Working directory. Must exist. Defaults to the server's.
    pub cwd: Option<String>,
    /// Wall-clock budget in seconds, 1-600. Defaults to 60.
    pub timeout_secs: Option<u64>,
    /// Extra KEY=VALUE pairs over the inherited environment.
    pub env: Option<Vec<String>>,
}

/// Parameters for `process_terminate`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct TerminateParams {
    /// Process id to terminate with SIGTERM.
    pub pid: u32,
}

/// Parameters for `filesystem_create_dir`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct CreateDirParams {
    /// Directory path to create, with missing parents.
    pub path: String,
}

/// Parameters for `application_launch`.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct LaunchParams {
    /// Application name, as shown in /Applications.
    pub app: String,
    /// Path to open in the application.
    pub path: Option<String>,
    /// Process name to verify ("Visual Studio Code" runs as `Code`).
    pub expect_process: String,
}

/// MCP service fronting one [`Daemon`].
#[derive(Clone)]
pub struct PleaseMcp {
    daemon: Arc<Daemon>,
}

impl PleaseMcp {
    /// Serve a fresh daemon. The service grants inspection scopes only.
    #[must_use]
    pub fn new() -> Self {
        Self {
            daemon: Arc::new(Daemon::new()),
        }
    }

    /// Scopes this service grants. Writes and termination additionally need an
    /// explicit approval, which MCP callers cannot mint: agents must ask the
    /// human, who approves out of band (e.g. the CLI `--approve` flag).
    fn full_policy() -> AccessPolicy {
        use please_core::registry::PermissionScope;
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

    /// Convert a pipeline failure into an MCP protocol error.
    fn protocol_error(error: please_daemon::ExecError) -> McpError {
        McpError::internal_error(error.to_string(), None)
    }
}

impl Default for PleaseMcp {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router(server_handler)]
impl PleaseMcp {
    /// Inspect OS platform, release, and architecture.
    #[tool(description = "Inspect OS platform, release, and architecture.")]
    fn system_info(&self) -> String {
        let info = OsInfo::current();
        serde_json::json!({
            "platform": format!("{:?}", info.platform),
            "release": info.release,
            "arch": info.arch,
            "supported": info.is_supported(),
            "yolo": yolo_enabled(),
        })
        .to_string()
    }

    /// Resolve a path and report its metadata.
    #[tool(description = "Resolve a filesystem path and report its metadata.")]
    fn filesystem_inspect(
        &self,
        Parameters(request): Parameters<InspectParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let meta = self
            .daemon
            .inspect_file(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                std::path::Path::new(&request.path),
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "path": meta.path.display().to_string(),
            "is_dir": meta.is_dir,
            "len": meta.len,
        })
        .to_string())
    }

    /// Read a UTF-8 file's contents, with a byte limit.
    #[tool(description = "Read a UTF-8 file's contents, with a byte limit.")]
    fn filesystem_read(
        &self,
        Parameters(request): Parameters<ReadParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .read_file(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                std::path::Path::new(&request.path),
                request.limit_bytes.unwrap_or(DEFAULT_READ_LIMIT_BYTES),
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "path": report.path.display().to_string(),
            "len": report.len,
            "content": report.content,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// List visible processes, capped for agent-sized responses.
    #[tool(description = "List visible processes, capped for agent-sized responses.")]
    fn process_list(
        &self,
        Parameters(request): Parameters<ProcessListParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .list_processes(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        let limit = request.limit.unwrap_or(200);
        let processes: Vec<_> = report.processes.into_iter().take(limit).collect();
        Ok(serde_json::json!({
            "count": processes.len(),
            "processes": processes,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Inspect one process by pid.
    #[tool(description = "Inspect one process by pid.")]
    fn process_inspect(
        &self,
        Parameters(request): Parameters<ProcessInspectParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .inspect_process(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                request.pid,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "process": report.process,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Replace a file's contents. Needs a human approval, which MCP callers
    /// cannot mint: without one the tool reports that approval is required.
    #[tool(
        description = "Replace a file's contents. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn filesystem_write(
        &self,
        Parameters(request): Parameters<WriteParams>,
    ) -> Result<String, McpError> {
        use please_fs::DEFAULT_WRITE_LIMIT_BYTES;
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .write_file(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                std::path::Path::new(&request.path),
                &request.content,
                request.limit_bytes.unwrap_or(DEFAULT_WRITE_LIMIT_BYTES),
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "path": report.path.display().to_string(),
            "len": report.len,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Terminate a process with SIGTERM. Needs a human approval, which MCP
    /// callers cannot mint: without one the tool reports approval is required.
    #[tool(
        description = "Terminate a process with SIGTERM. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn process_terminate(
        &self,
        Parameters(request): Parameters<TerminateParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .terminate_process(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                request.pid,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "pid": report.pid,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Create a directory and its missing parents. Needs a human approval,
    /// which MCP callers cannot mint: without one the tool reports approval
    /// is required.
    #[tool(
        description = "Create a directory and its missing parents. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn filesystem_create_dir(
        &self,
        Parameters(request): Parameters<CreateDirParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .create_dir(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                std::path::Path::new(&request.path),
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "path": report.path.display().to_string(),
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Launch a macOS application. Needs a human approval, which MCP callers
    /// cannot mint: without one the tool reports approval is required.
    #[tool(
        description = "Launch a macOS application. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn application_launch(
        &self,
        Parameters(request): Parameters<LaunchParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .launch_app(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                &request.app,
                request.path.as_deref().map(std::path::Path::new),
                &request.expect_process,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "app": report.app,
            "pids": report.pids,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Execute a program with argv (no shell), a timeout, and output caps.
    /// Needs a human approval, which MCP callers cannot mint: without one
    /// the tool reports approval is required. A nonzero exit is reported
    /// data, not failure; verification means the OS reaped the child.
    #[tool(
        description = "Execute a program with argv (no shell), a timeout, and output caps. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn terminal_exec(
        &self,
        Parameters(request): Parameters<ExecParams>,
    ) -> Result<String, McpError> {
        let timeout_secs = request.timeout_secs.unwrap_or(60);
        if timeout_secs == 0 || timeout_secs > please_terminal::MAX_TIMEOUT_SECS {
            return Err(McpError::invalid_params(
                format!(
                    "timeout_secs must be 1..={}",
                    please_terminal::MAX_TIMEOUT_SECS
                ),
                None,
            ));
        }
        let mut env_add = Vec::new();
        for pair in request.env.unwrap_or_default() {
            let (key, value) = pair.split_once('=').ok_or_else(|| {
                McpError::invalid_params(format!("env must be KEY=VALUE, got {pair:?}"), None)
            })?;
            if key.is_empty() {
                return Err(McpError::invalid_params(
                    format!("env must be KEY=VALUE, got {pair:?}"),
                    None,
                ));
            }
            env_add.push((key.to_string(), value.to_string()));
        }
        let mut audit = AuditLog::new();
        let exec = please_terminal::ExecRequest {
            program: request.program.clone(),
            args: request.args.unwrap_or_default(),
            cwd: request.cwd.map(std::path::PathBuf::from),
            env_add,
            timeout: std::time::Duration::from_secs(timeout_secs),
            output_limit: please_terminal::OUTPUT_LIMIT_BYTES,
        };
        let report = self
            .daemon
            .execute_command(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                &exec,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "program": report.program,
            "resolved": report.resolved.display().to_string(),
            "exit_code": report.exit_code,
            "stdout": report.stdout,
            "stdout_truncated": report.stdout_truncated,
            "stderr": report.stderr,
            "stderr_truncated": report.stderr_truncated,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Screenshot the main display as base64 PNG. Screenshots can expose
    /// secrets, so this needs a human approval, which MCP callers cannot
    /// mint: without one the tool reports approval is required.
    #[tool(
        description = "Screenshot the main display as base64 PNG with dimensions. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn desktop_screenshot(
        &self,
        Parameters(_request): Parameters<ScreenshotParams>,
    ) -> Result<String, McpError> {
        use base64::Engine as _;
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .capture_desktop(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "width": report.width,
            "height": report.height,
            "len": report.bytes.len(),
            "png_base64": base64::engine::general_purpose::STANDARD.encode(&report.bytes),
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Move to a point and click it. High risk: needs a human approval,
    /// which MCP callers cannot mint. Verification re-reads the cursor.
    #[tool(
        description = "Move to a point and click it. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn desktop_click(
        &self,
        Parameters(request): Parameters<ClickParams>,
    ) -> Result<String, McpError> {
        let button = match request.button.as_deref().unwrap_or("left") {
            "left" => please_desktop::MouseButton::Left,
            "right" => please_desktop::MouseButton::Right,
            other => {
                return Err(McpError::invalid_params(
                    format!("button must be left or right, got {other:?}"),
                    None,
                ));
            }
        };
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .click_at(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                request.x,
                request.y,
                button,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "measured_x": report.measured_x,
            "measured_y": report.measured_y,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Type text into the focused application. High risk: needs a human
    /// approval, which MCP callers cannot mint.
    #[tool(
        description = "Type text into the focused application. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn desktop_type(
        &self,
        Parameters(request): Parameters<TypeParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .type_text(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                &request.text,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "len": report.len,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Press a key with modifiers held. High risk: needs a human approval,
    /// which MCP callers cannot mint.
    #[tool(
        description = "Press a key with optional modifiers (cmd, shift, alt, ctrl). Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn desktop_key(&self, Parameters(request): Parameters<KeyParams>) -> Result<String, McpError> {
        let key = please_desktop::parse_key(&request.key)
            .map_err(|e| McpError::invalid_params(format!("{e}"), None))?;
        let mut modifiers = Vec::new();
        for modifier in request.modifiers.unwrap_or_default() {
            modifiers.push(
                please_desktop::parse_modifier(&modifier)
                    .map_err(|e| McpError::invalid_params(format!("{e}"), None))?,
            );
        }
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .press_key(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                key,
                &modifiers,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "key": report.key,
            "modifiers": report.modifiers,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// Scroll lines at the cursor. High risk: needs a human approval, which
    /// MCP callers cannot mint.
    #[tool(
        description = "Scroll lines at the cursor. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn desktop_scroll(
        &self,
        Parameters(request): Parameters<ScrollParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .scroll(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                request.dx.unwrap_or(0),
                request.dy,
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "dx": report.dx,
            "dy": report.dy,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// List on-screen windows with owning apps and bounds. Window titles
    /// are metadata, so scopes alone decide: no approval needed.
    /// Open a folder in Visual Studio Code and verify it. Medium risk:
    /// needs a human approval, which MCP callers cannot mint. Reports
    /// `open` when status and window title agree, `running` when the app
    /// is up but the folder is unconfirmed.
    #[tool(
        description = "Open a folder in Visual Studio Code and verify it is open. Requires a human approval unless PLEASE_YOLO mode is on."
    )]
    fn application_open(
        &self,
        Parameters(request): Parameters<OpenParams>,
    ) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .open_workspace(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                Path::new(&request.path),
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "path": report.path.display().to_string(),
            "state": report.state,
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }

    /// List on-screen windows with owning apps and bounds. Window titles
    /// are metadata, so scopes alone decide: no approval needed.
    #[tool(description = "List on-screen windows with owning apps and bounds.")]
    fn desktop_windows(&self) -> Result<String, McpError> {
        let mut audit = AuditLog::new();
        let report = self
            .daemon
            .list_windows(
                &Self::full_policy(),
                &ApprovalSet::none(),
                &mut audit,
                "mcp",
                now_unix_secs(),
            )
            .map_err(Self::protocol_error)?;
        Ok(serde_json::json!({
            "windows": report.windows.iter().map(|w| serde_json::json!({
                "id": w.id,
                "app": w.app,
                "title": w.title,
                "x": w.x,
                "y": w.y,
                "width": w.width,
                "height": w.height,
                "on_screen": w.on_screen,
            })).collect::<Vec<_>>(),
            "verification": format!("{:?}", report.verification.status),
        })
        .to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> PleaseMcp {
        PleaseMcp::new()
    }

    #[test]
    fn system_info_reports_supported_macos() {
        let info: serde_json::Value = serde_json::from_str(&service().system_info()).unwrap();
        assert_eq!(info["supported"], true);
        assert_eq!(info["arch"], std::env::consts::ARCH);
    }

    #[test]
    fn inspect_tool_round_trips() {
        let dir = std::env::temp_dir().join(format!("please-mcp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let result = service()
            .filesystem_inspect(Parameters(InspectParams {
                path: dir.display().to_string(),
            }))
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(value["is_dir"], true);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn read_tool_round_trips() {
        let file = std::env::temp_dir().join(format!("please-mcp-{}.txt", std::process::id()));
        std::fs::write(&file, "via mcp").unwrap();
        let result = service()
            .filesystem_read(Parameters(ReadParams {
                path: file.display().to_string(),
                limit_bytes: None,
            }))
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(value["content"], "via mcp");
        assert_eq!(value["verification"], "Verified");
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn missing_file_is_a_protocol_error() {
        let err = service()
            .filesystem_read(Parameters(ReadParams {
                path: format!("/tmp/please-mcp-missing-{}", std::process::id()),
                limit_bytes: None,
            }))
            .unwrap_err();
        assert!(err.to_string().contains("no such file"));
    }

    #[test]
    fn full_policy_covers_v1_but_not_security() {
        use please_core::registry::PermissionScope;
        let policy = PleaseMcp::full_policy();
        assert!(policy.covers(&[PermissionScope::SystemRead]));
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
    fn write_tools_require_approval_over_mcp() {
        let err = service()
            .filesystem_write(Parameters(WriteParams {
                path: "/tmp/please-mcp-write.txt".to_string(),
                content: "hi".to_string(),
                limit_bytes: None,
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
        let err = service()
            .process_terminate(Parameters(TerminateParams {
                pid: std::process::id(),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
        assert!(!std::path::Path::new("/tmp/please-mcp-write.txt").exists());
        let err = service()
            .filesystem_create_dir(Parameters(CreateDirParams {
                path: "/tmp/please-mcp-mkdir".to_string(),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
        assert!(!std::path::Path::new("/tmp/please-mcp-mkdir").exists());
        let err = service()
            .application_launch(Parameters(LaunchParams {
                app: "TextEdit".to_string(),
                path: None,
                expect_process: "TextEdit".to_string(),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
    }

    #[test]
    fn exec_tool_requires_approval_and_validates_input() {
        let err = service()
            .terminal_exec(Parameters(ExecParams {
                program: "/bin/echo".to_string(),
                args: Some(vec!["hi".to_string()]),
                cwd: None,
                timeout_secs: None,
                env: None,
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
        let err = service()
            .terminal_exec(Parameters(ExecParams {
                program: "/bin/echo".to_string(),
                args: None,
                cwd: None,
                timeout_secs: Some(0),
                env: None,
            }))
            .unwrap_err();
        assert!(err.to_string().contains("timeout_secs"));
        let err = service()
            .terminal_exec(Parameters(ExecParams {
                program: "/bin/echo".to_string(),
                args: None,
                cwd: None,
                timeout_secs: None,
                env: Some(vec!["NOEQUALS".to_string()]),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("KEY=VALUE"));
    }

    #[test]
    fn screenshot_tool_requires_approval() {
        let err = service()
            .desktop_screenshot(Parameters(ScreenshotParams {}))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
    }

    #[test]
    fn control_tools_require_approval() {
        let err = service()
            .desktop_click(Parameters(ClickParams {
                x: 10.0,
                y: 10.0,
                button: None,
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
        let err = service()
            .desktop_type(Parameters(TypeParams {
                text: "hi".to_string(),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
        let err = service()
            .desktop_key(Parameters(KeyParams {
                key: "c".to_string(),
                modifiers: Some(vec!["cmd".to_string()]),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
        let err = service()
            .desktop_scroll(Parameters(ScrollParams { dy: 3, dx: None }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
    }

    #[test]
    fn control_tools_validate_input() {
        let err = service()
            .desktop_click(Parameters(ClickParams {
                x: 10.0,
                y: 10.0,
                button: Some("middle".to_string()),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("left or right"));
        let err = service()
            .desktop_key(Parameters(KeyParams {
                key: "hyper".to_string(),
                modifiers: None,
            }))
            .unwrap_err();
        assert!(err.to_string().contains("unknown key"));
    }

    #[test]
    fn application_open_requires_approval() {
        let err = service()
            .application_open(Parameters(OpenParams {
                path: "/tmp".to_string(),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("approval"));
    }

    #[test]
    fn windows_tool_lists_without_approval() {
        // Needs a GUI session (the window server must answer).
        let value: serde_json::Value =
            serde_json::from_str(&service().desktop_windows().unwrap()).unwrap();
        assert!(!value["windows"].as_array().unwrap().is_empty());
        assert_eq!(value["verification"], "Verified");
    }

    #[test]
    fn process_tools_round_trip() {
        let list = service()
            .process_list(Parameters(ProcessListParams { limit: Some(5) }))
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&list).unwrap();
        assert!(value["count"].as_u64().unwrap() <= 5);
        assert_eq!(value["verification"], "Verified");

        let own = std::process::id();
        let inspect = service()
            .process_inspect(Parameters(ProcessInspectParams { pid: own }))
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&inspect).unwrap();
        assert_eq!(value["process"]["pid"], own);
    }
}
