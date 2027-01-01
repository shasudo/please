//! First-run onboarding: `please setup` and `please doctor`.
//!
//! A new user should not have to learn per-client MCP registration syntax.
//! Setup installs both binaries to a stable user path and registers the MCP
//! server with every detected agent client; doctor re-checks that state and
//! prints the exact repair for anything stale. Decisions are pure functions
//! over explicit inputs, so tests cover them without side effects.

use std::path::{Path, PathBuf};

/// MCP server name used in every client.
pub const SERVER_NAME: &str = "please";
/// Binary names setup installs.
pub const CLI_BIN_NAME: &str = "please";
pub const MCP_BIN_NAME: &str = "please-mcp";

/// Stable home for the installed binaries: `~/.local/bin`. Client configs
/// point here instead of `target/debug`, so rebuilds never break them.
pub fn stable_dir(home: &Path) -> PathBuf {
    home.join(".local").join("bin")
}

/// Codex's user-level MCP configuration file.
pub fn codex_config(home: &Path) -> PathBuf {
    home.join(".codex").join("config.toml")
}

/// One shell invocation, captured for planning.
pub struct RunOutput {
    pub success: bool,
    pub stdout: String,
}

#[cfg(test)]
impl RunOutput {
    pub fn ok(stdout: &str) -> Self {
        Self {
            success: true,
            stdout: stdout.to_string(),
        }
    }

    pub fn failed(stdout: &str) -> Self {
        Self {
            success: false,
            stdout: stdout.to_string(),
        }
    }
}

/// Runs client CLIs. A trait (not bare `Command`) so tests script responses
/// without spawning processes.
pub trait Runner {
    /// Returns `None` when the program cannot be started (not installed).
    fn run(&self, program: &str, args: &[&str]) -> Option<RunOutput>;
}

/// Runs real subprocesses.
pub struct RealRunner;

impl Runner for RealRunner {
    fn run(&self, program: &str, args: &[&str]) -> Option<RunOutput> {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .ok()?;
        Some(RunOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        })
    }
}

/// What setup decided for one client.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientPlan {
    /// Already correct; carries the human-readable state shown to the user.
    Ready(String),
    /// Needs (re-)registration by setup.
    Register,
    /// Client is not installed; setup skips it.
    Missing,
    /// Installed, but setup cannot safely repair it; carries the manual
    /// commands for the user.
    Manual(String),
}

/// Read a `key=value` field out of `mcp get` output, which renders
/// tab-separated pairs on one line. Reads to the next tab or newline, so
/// values are never confused with neighboring fields.
fn get_field<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    let start = stdout.find(prefix.as_str())? + prefix.len();
    let rest = &stdout[start..];
    let end = rest
        .find(['\t', '\n'])
        .map(|index| start + index)
        .unwrap_or(stdout.len());
    Some(rest[..end - start].trim())
}

/// Decide the Muse registration from `muse mcp get please`.
///
/// Setup converges to the requested YOLO state exactly: with `yolo`, the
/// registration must carry `PLEASE_YOLO`; without it, a leftover variable is
/// removed. Re-registration is a safe remove-plus-add, verified by hand.
pub fn muse_plan(get: Option<RunOutput>, server: &Path, yolo: bool) -> ClientPlan {
    let output = match get {
        Some(output) => output,
        None => return ClientPlan::Missing,
    };
    if !output.success {
        return ClientPlan::Register;
    }
    let command = get_field(&output.stdout, "command");
    let env = get_field(&output.stdout, "env").unwrap_or("");
    let path_ok = command.is_some_and(|current| Path::new(current) == server);
    let yolo_ok = env.contains("PLEASE_YOLO") == yolo;
    if path_ok && yolo_ok {
        let env_state = if env.is_empty() {
            "no env".to_string()
        } else {
            format!("env: {env}")
        };
        ClientPlan::Ready(format!("registered at {} ({env_state})", server.display()))
    } else {
        ClientPlan::Register
    }
}

/// Whether an `mcp list` output names exactly our server: the first
/// whitespace-separated field of any line, stripped of surrounding
/// punctuation, equals `please`. A server literally named `please-mcp`
/// never matches.
fn lists_server(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|field| field.trim_matches(|c: char| !c.is_alphanumeric()) == SERVER_NAME)
    })
}

/// Decide the Claude Code registration from `claude mcp list` and, when
/// listed, `claude mcp get please`.
///
/// Setup only auto-registers absent servers. A stale entry is reported with
/// manual commands, because the exact `remove` scoping is not verified here
/// and guessing it in shipped code would be worse than asking.
pub fn claude_plan(
    list: Option<RunOutput>,
    get: Option<RunOutput>,
    server: &Path,
    yolo: bool,
) -> ClientPlan {
    let list = match list {
        Some(list) => list,
        None => return ClientPlan::Missing,
    };
    if !list.success {
        return ClientPlan::Manual(
            "`claude mcp list` failed; check the CLI, then register manually \
             (see `please setup --dry-run` output in the README)"
                .to_string(),
        );
    }
    if !lists_server(&list.stdout) {
        return ClientPlan::Register;
    }
    let get = match get {
        Some(get) => get,
        None => {
            return ClientPlan::Manual(
                "already listed, but `claude mcp get please` failed; verify it \
                 points at the stable path, or remove and re-add it"
                    .to_string(),
            );
        }
    };
    if !get.success {
        return ClientPlan::Manual(
            "already listed, but `claude mcp get please` failed; verify it \
             points at the stable path, or remove and re-add it"
                .to_string(),
        );
    }
    match muse_plan(Some(get), server, yolo) {
        ClientPlan::Ready(state) => ClientPlan::Ready(state),
        _ => ClientPlan::Manual(format!(
            "registered, but stale; run `claude mcp remove please --scope user`, then \
             `claude mcp add --scope user please {}-- {}`",
            if yolo { "--env PLEASE_YOLO=1 " } else { "" },
            server.display(),
        )),
    }
}

/// Parsed `[mcp_servers.please]` section of a Codex config file.
#[derive(Debug, PartialEq, Eq)]
pub struct CodexEntry {
    pub command: Option<String>,
    pub yolo: bool,
}

/// Does this config line set `key` (ignoring indentation, not comments)?
fn is_key(line: &str, key: &str) -> bool {
    line.trim_start()
        .strip_prefix(key)
        .is_some_and(|rest| rest.trim_start().starts_with('='))
}

/// Strip one layer of surrounding double quotes from a TOML basic string.
fn unquote(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(value)
}

/// Parse the please section out of a Codex `config.toml`.
pub fn codex_entry(content: &str) -> Option<CodexEntry> {
    let mut entry = None;
    let mut section = "";
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            if section == "[mcp_servers.please]" {
                entry = Some(CodexEntry {
                    command: None,
                    yolo: false,
                });
            }
            continue;
        }
        let Some(current) = entry.as_mut() else {
            continue;
        };
        if section == "[mcp_servers.please]" && is_key(line, "command") {
            current.command = line.split_once('=').map(|(_, v)| unquote(v).to_string());
        } else if section == "[mcp_servers.please.env]" && is_key(line, "PLEASE_YOLO") {
            current.yolo = line.split_once('=').is_some_and(|(_, v)| {
                matches!(unquote(v).to_lowercase().as_str(), "1" | "true" | "yes")
            });
        }
    }
    entry
}

/// Decide the Codex registration. The config file is ours to manage, so any
/// mismatch is a [`ClientPlan::Register`]; a missing file counts as missing
/// only when the CLI is absent too, otherwise setup creates it.
pub fn codex_plan(
    content: Option<&str>,
    cli_present: bool,
    server: &Path,
    yolo: bool,
) -> ClientPlan {
    let Some(content) = content else {
        return if cli_present {
            ClientPlan::Register
        } else {
            ClientPlan::Missing
        };
    };
    match codex_entry(content) {
        Some(entry)
            if entry.command.as_deref() == Some(server.to_str().unwrap_or(""))
                && entry.yolo == yolo =>
        {
            ClientPlan::Ready(format!("registered at {}", server.display()))
        }
        _ => ClientPlan::Register,
    }
}

/// Split config text into preamble lines plus `(header, body)` sections.
fn split_sections(content: &str) -> (Vec<String>, Vec<(String, Vec<String>)>) {
    let mut preamble = Vec::new();
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            sections.push((trimmed.to_string(), Vec::new()));
        } else if let Some((_, body)) = sections.last_mut() {
            body.push(line.to_string());
        } else {
            preamble.push(line.to_string());
        }
    }
    (preamble, sections)
}

/// Is this body empty apart from blanks and comments?
fn body_is_empty(body: &[String]) -> bool {
    body.iter().all(|line| {
        let trimmed = line.trim();
        trimmed.is_empty() || trimmed.starts_with('#')
    })
}

/// Rewrite (or append) the please section to converge on `server` and `yolo`,
/// preserving every other server, comment, and blank line.
pub fn upsert_codex(existing: &str, server: &Path, yolo: bool) -> String {
    let (preamble, mut sections) = split_sections(existing);
    let command_line = format!("command = \"{}\"", server.display());
    let please = sections
        .iter_mut()
        .find(|(header, _)| header == "[mcp_servers.please]");
    match please {
        Some((_, body)) => {
            if let Some(line) = body.iter_mut().find(|line| is_key(line, "command")) {
                *line = command_line;
            } else {
                body.push(command_line);
            }
        }
        None => sections.push(("[mcp_servers.please]".to_string(), vec![command_line])),
    }
    if yolo {
        match sections
            .iter_mut()
            .find(|(header, _)| header == "[mcp_servers.please.env]")
        {
            Some((_, body)) => {
                if let Some(line) = body.iter_mut().find(|line| is_key(line, "PLEASE_YOLO")) {
                    *line = "PLEASE_YOLO = \"1\"".to_string();
                } else {
                    body.push("PLEASE_YOLO = \"1\"".to_string());
                }
            }
            None => sections.push((
                "[mcp_servers.please.env]".to_string(),
                vec!["PLEASE_YOLO = \"1\"".to_string()],
            )),
        }
    } else if let Some(index) = sections
        .iter()
        .position(|(header, _)| header == "[mcp_servers.please.env]")
    {
        let body: Vec<String> = sections[index]
            .1
            .iter()
            .filter(|line| !is_key(line, "PLEASE_YOLO"))
            .cloned()
            .collect();
        if body_is_empty(&body) {
            sections.remove(index);
        } else {
            sections[index].1 = body;
        }
    }
    for (_, body) in sections.iter_mut() {
        while body.last().is_some_and(|line| line.trim().is_empty()) {
            body.pop();
        }
    }
    let mut rendered = preamble.join("\n");
    for (header, body) in &sections {
        if !rendered.is_empty() {
            rendered.push('\n');
        }
        rendered.push_str(header);
        for line in body {
            rendered.push('\n');
            rendered.push_str(line);
        }
        rendered.push('\n');
    }
    if rendered.is_empty() {
        return String::new();
    }
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

/// Options for [`run_setup`].
pub struct SetupOptions {
    /// Grant agents standing approval by writing `PLEASE_YOLO=1` into each
    /// client registration. Explicit because it trades per-operation approval
    /// for client-gated trust; every YOLO decision is still audited.
    pub yolo: bool,
}

/// Whether two paths name the same file. Copying a file onto itself
/// truncates it to zero bytes, so setup must never do that: re-running an
/// installed binary would destroy the install.
fn same_file(first: &Path, second: &Path) -> bool {
    match (first.canonicalize(), second.canonicalize()) {
        (Ok(canonical_first), Ok(canonical_second)) => canonical_first == canonical_second,
        _ => false,
    }
}

/// Ad-hoc sign one installed binary. Unsigned-then-copied binaries can carry
/// stale kernel validation state; a fresh signature after install keeps
/// macOS from SIGKILLing the server on launch. Best effort: without
/// developer tools there is nothing to sign with, and the copy still runs.
#[cfg(target_os = "macos")]
fn adhoc_sign(path: &Path) {
    let _ = std::process::Command::new("codesign")
        .args(["--force", "--sign", "-", "--timestamp=none"])
        .arg(path)
        .output();
}

/// Copy both binaries from the build directory into the stable directory.
/// A binary already living at the destination is left alone.
///
/// Replacement is always remove-then-copy, never truncate-in-place: the
/// kernel caches code-validation state per file, and rewriting bytes under
/// a validated mapping permanently taints it (later execs die with
/// SIGKILL). A fresh inode starts clean.
fn install_binaries(exe_dir: &Path, to_dir: &Path) -> anyhow::Result<PathBuf> {
    let server_source = exe_dir.join(MCP_BIN_NAME);
    if !server_source.is_file() {
        anyhow::bail!(
            "built server binary not found at {}: run `cargo build` first",
            server_source.display()
        );
    }
    std::fs::create_dir_all(to_dir)?;
    for name in [CLI_BIN_NAME, MCP_BIN_NAME] {
        let source = exe_dir.join(name);
        let destination = to_dir.join(name);
        if same_file(&source, &destination) {
            continue;
        }
        if destination.exists() {
            std::fs::remove_file(&destination)?;
        }
        std::fs::copy(&source, &destination)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o755))?;
        }
        #[cfg(target_os = "macos")]
        adhoc_sign(&destination);
    }
    Ok(to_dir.join(MCP_BIN_NAME))
}

/// Install binaries, then converge every detected client on the stable
/// server path and the requested YOLO state. Returns the log shown to the
/// user. With `dry_run`, nothing is created, copied, or registered.
pub fn run_setup(
    home: &Path,
    exe_dir: &Path,
    runner: &dyn Runner,
    options: &SetupOptions,
    dry_run: bool,
) -> anyhow::Result<Vec<String>> {
    let to_dir = stable_dir(home);
    let server_source = exe_dir.join(MCP_BIN_NAME);
    if !server_source.is_file() {
        anyhow::bail!(
            "built server binary not found at {}: run `cargo build` first",
            server_source.display()
        );
    }
    let server = to_dir.join(MCP_BIN_NAME);
    let mut log = vec![];
    if dry_run {
        log.push(format!(
            "would install {CLI_BIN_NAME} and {MCP_BIN_NAME} to {}",
            to_dir.display()
        ));
    } else {
        install_binaries(exe_dir, &to_dir)?;
        log.push(format!("installed binaries to {}", to_dir.display()));
    }

    // Muse owns its config format via its CLI: remove, then add, ignoring a
    // missing entry on the way out.
    match muse_plan(
        runner.run("muse", &["mcp", "get", SERVER_NAME]),
        &server,
        options.yolo,
    ) {
        ClientPlan::Ready(state) => log.push(format!("muse: already {state}")),
        ClientPlan::Missing => log.push("muse: CLI not found, skipped".to_string()),
        ClientPlan::Register => {
            let mut args = vec!["mcp", "add", SERVER_NAME];
            if options.yolo {
                args.extend(["-e", "PLEASE_YOLO=1"]);
            }
            args.extend(["--user", "--"]);
            let command = server.to_string_lossy().into_owned();
            if dry_run {
                log.push(format!("would register muse at {}", server.display()));
            } else {
                let _ = runner.run("muse", &["mcp", "remove", SERVER_NAME, "--user"]);
                let mut owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
                owned.push(command);
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                match runner.run("muse", &refs) {
                    Some(output) if output.success => {
                        log.push(format!("muse: registered at {}", server.display()));
                    }
                    _ => {
                        anyhow::bail!("muse registration failed; re-run with --dry-run to inspect")
                    }
                }
            }
        }
        ClientPlan::Manual(hint) => log.push(format!("muse: {hint}")),
    }

    // Claude Code: only add absent servers; a stale entry gets manual
    // commands (see `claude_plan`).
    match claude_plan(
        runner.run("claude", &["mcp", "list"]),
        runner.run("claude", &["mcp", "get", SERVER_NAME]),
        &server,
        options.yolo,
    ) {
        ClientPlan::Ready(state) => log.push(format!("claude: already {state}")),
        ClientPlan::Missing => log.push("claude: CLI not found, skipped".to_string()),
        ClientPlan::Register => {
            if dry_run {
                log.push(format!("would register claude at {}", server.display()));
            } else {
                let mut owned = vec![
                    "mcp".to_string(),
                    "add".to_string(),
                    "--scope".to_string(),
                    "user".to_string(),
                    SERVER_NAME.to_string(),
                ];
                if options.yolo {
                    owned.push("--env".to_string());
                    owned.push("PLEASE_YOLO=1".to_string());
                }
                owned.push("--".to_string());
                owned.push(server.to_string_lossy().into_owned());
                let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
                match runner.run("claude", &refs) {
                    Some(output) if output.success => {
                        log.push(format!("claude: registered at {}", server.display()));
                    }
                    _ => anyhow::bail!(
                        "claude registration failed; register manually with \
                         `claude mcp add --scope user please -- {}`",
                        server.display()
                    ),
                }
            }
        }
        ClientPlan::Manual(hint) => log.push(format!("claude: {hint}")),
    }

    // Codex owns a TOML file, which setup edits directly.
    let config = codex_config(home);
    let content = std::fs::read_to_string(&config).ok();
    let cli_present = runner.run("codex", &["--version"]).is_some();
    match codex_plan(content.as_deref(), cli_present, &server, options.yolo) {
        ClientPlan::Ready(state) => log.push(format!("codex: already {state}")),
        ClientPlan::Missing => log.push("codex: not detected, skipped".to_string()),
        ClientPlan::Register => {
            if dry_run {
                log.push(format!(
                    "would write {} with command {}",
                    config.display(),
                    server.display()
                ));
            } else {
                let next = upsert_codex(content.as_deref().unwrap_or(""), &server, options.yolo);
                if let Some(parent) = config.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&config, next)?;
                log.push(format!("codex: registered in {}", config.display()));
            }
        }
        ClientPlan::Manual(hint) => log.push(format!("codex: {hint}")),
    }

    if !dry_run {
        let on_path = std::env::var("PATH")
            .map(|path| path.split(':').any(|dir| Path::new(dir) == to_dir))
            .unwrap_or(false);
        if !on_path {
            log.push(format!(
                "note: {} is not on PATH; add it to run `please` anywhere",
                to_dir.display()
            ));
        }
    }
    Ok(log)
}

/// Minimal MCP handshake over any byte streams: send `initialize`, expect a
/// result carrying `serverInfo`. Pure IO, so tests script both sides.
pub fn handshake<R: std::io::BufRead, W: std::io::Write>(reader: &mut R, writer: &mut W) -> bool {
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "doctor",
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "please-doctor", "version": "0"},
        },
    });
    if writeln!(writer, "{request}").is_err() || writer.flush().is_err() {
        return false;
    }
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(&line)
        .map(|value| value.pointer("/result/serverInfo/name").is_some())
        .unwrap_or(false)
}

/// Spawn the installed server and handshake it, with a timeout. Proves the
/// binary clients launch actually answers, instead of dying on arrival.
pub fn probe_server(server: &Path) -> bool {
    let mut child = match std::process::Command::new(server)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return false,
    };
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let (done, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ok = match (stdin, stdout) {
            (Some(mut writer), Some(out)) => {
                let mut reader = std::io::BufReader::new(out);
                handshake(&mut reader, &mut writer)
            }
            _ => false,
        };
        let _ = done.send(ok);
    });
    let ok = answered
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or(false);
    let _ = child.kill();
    let _ = child.wait();
    ok
}

/// One doctor finding.
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
    pub fix: Option<String>,
}

/// Check outcome: pass, informational skip, or fail with a repair.
#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Info,
    Fail,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::Pass => "ok  ",
            Status::Info => "info",
            Status::Fail => "fix ",
        }
    }
}

fn client_check(name: &str, plan: ClientPlan, describe_want: &str) -> Check {
    match plan {
        ClientPlan::Ready(state) => Check {
            name: name.to_string(),
            status: Status::Pass,
            detail: state,
            fix: None,
        },
        ClientPlan::Missing => Check {
            name: name.to_string(),
            status: Status::Info,
            detail: "not installed, skipped".to_string(),
            fix: None,
        },
        ClientPlan::Register => Check {
            name: name.to_string(),
            status: Status::Fail,
            detail: describe_want.to_string(),
            fix: Some("run `please setup` (add `--yolo` for YOLO clients)".to_string()),
        },
        ClientPlan::Manual(hint) => Check {
            name: name.to_string(),
            status: Status::Fail,
            detail: hint,
            fix: None,
        },
    }
}

/// Re-check installation and client registrations against the wanted YOLO
/// state. Callers pass what this process sees (`PLEASE_YOLO`), so a shell
/// that says YOLO with client configs that do not is reported, not silently
/// accepted.
pub fn run_doctor(home: &Path, runner: &dyn Runner, yolo: bool) -> Vec<Check> {
    let mut checks = vec![];
    let to_dir = stable_dir(home);
    let server = to_dir.join(MCP_BIN_NAME);
    /// A binary counts only when it exists and is non-empty: a zero-byte
    /// file means a truncated install, which must fail loudly, not pass.
    fn binary_ok(path: &Path) -> bool {
        std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0)
    }
    let binaries_ok = binary_ok(&to_dir.join(CLI_BIN_NAME)) && binary_ok(&server);
    checks.push(if binaries_ok {
        Check {
            name: "binaries".to_string(),
            status: Status::Pass,
            detail: format!("installed at {}", to_dir.display()),
            fix: None,
        }
    } else {
        Check {
            name: "binaries".to_string(),
            status: Status::Fail,
            detail: format!("{} is missing binaries or they are empty", to_dir.display()),
            fix: Some("run `please setup` from a fresh build".to_string()),
        }
    });

    if binaries_ok {
        checks.push(if probe_server(&server) {
            Check {
                name: "server".to_string(),
                status: Status::Pass,
                detail: "installed server answers MCP initialize".to_string(),
                fix: None,
            }
        } else {
            Check {
                name: "server".to_string(),
                status: Status::Fail,
                detail: "installed server does not answer; clients see a dead transport"
                    .to_string(),
                fix: Some(
                    "run `please setup` from a fresh build, then start a new client session"
                        .to_string(),
                ),
            }
        });
    } else {
        checks.push(Check {
            name: "server".to_string(),
            status: Status::Info,
            detail: "skipped, no binaries".to_string(),
            fix: None,
        });
    }

    checks.push(Check {
        name: "shell".to_string(),
        status: Status::Info,
        detail: if yolo {
            "PLEASE_YOLO=1 here; GUI-launched clients do not inherit it, prefer `setup --yolo`"
                .to_string()
        } else {
            "PLEASE_YOLO is unset here".to_string()
        },
        fix: None,
    });

    checks.push(client_check(
        "muse",
        muse_plan(
            runner.run("muse", &["mcp", "get", SERVER_NAME]),
            &server,
            yolo,
        ),
        "registration is missing or stale",
    ));
    checks.push(client_check(
        "claude",
        claude_plan(
            runner.run("claude", &["mcp", "list"]),
            runner.run("claude", &["mcp", "get", SERVER_NAME]),
            &server,
            yolo,
        ),
        "registration is missing",
    ));
    let config = codex_config(home);
    let content = std::fs::read_to_string(&config).ok();
    checks.push(client_check(
        "codex",
        codex_plan(
            content.as_deref(),
            runner.run("codex", &["--version"]).is_some(),
            &server,
            yolo,
        ),
        "registration is missing or stale",
    ));
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const SERVER: &str = "/home/test/.local/bin/please-mcp";

    fn server() -> PathBuf {
        PathBuf::from(SERVER)
    }

    fn muse_get(command: &str, env: &str) -> RunOutput {
        RunOutput::ok(&format!(
            "please\nsource=user\ntransport=stdio\ncommand={command}\nenv={env}\n"
        ))
    }

    #[test]
    fn muse_plan_handles_all_states() {
        assert_eq!(muse_plan(None, &server(), false), ClientPlan::Missing);
        assert_eq!(
            muse_plan(Some(RunOutput::failed("")), &server(), false),
            ClientPlan::Register
        );
        assert!(matches!(
            muse_plan(Some(muse_get(SERVER, "")), &server(), false),
            ClientPlan::Ready(_)
        ));
        assert_eq!(
            muse_plan(Some(muse_get("/other/please-mcp", "")), &server(), false),
            ClientPlan::Register
        );
        // YOLO wanted but absent, and present but unwanted, both re-register.
        assert_eq!(
            muse_plan(Some(muse_get(SERVER, "")), &server(), true),
            ClientPlan::Register
        );
        assert_eq!(
            muse_plan(Some(muse_get(SERVER, "PLEASE_YOLO")), &server(), false),
            ClientPlan::Register
        );
        assert!(matches!(
            muse_plan(Some(muse_get(SERVER, "PLEASE_YOLO")), &server(), true),
            ClientPlan::Ready(_)
        ));
        // Real `mcp get` renders tab-separated pairs on one line.
        let tabs = RunOutput::ok(&format!(
            "please\tsource=user\ttransport=stdio\tcommand={SERVER}\t\
             env=PLEASE_YOLO\ttoken=\tauth=none\tenabled=true\n"
        ));
        assert!(matches!(
            muse_plan(Some(tabs), &server(), true),
            ClientPlan::Ready(_)
        ));
    }

    #[test]
    fn list_matching_is_exact() {
        assert!(lists_server("please\tsource=user\n"));
        assert!(lists_server("other\nplease: /bin/x\n"));
        assert!(!lists_server("please-mcp\nnotplease\n"));
        assert!(!lists_server(""));
    }

    #[test]
    fn claude_registers_absent_and_flags_stale() {
        assert_eq!(
            claude_plan(None, None, &server(), false),
            ClientPlan::Missing
        );
        assert_eq!(
            claude_plan(Some(RunOutput::ok("other\n")), None, &server(), false),
            ClientPlan::Register
        );
        assert!(matches!(
            claude_plan(
                Some(RunOutput::ok("please\n")),
                Some(muse_get(SERVER, "")),
                &server(),
                false
            ),
            ClientPlan::Ready(_)
        ));
        assert!(matches!(
            claude_plan(
                Some(RunOutput::ok("please\n")),
                Some(muse_get("/other/please-mcp", "")),
                &server(),
                false
            ),
            ClientPlan::Manual(_)
        ));
        assert!(matches!(
            claude_plan(Some(RunOutput::failed("")), None, &server(), false),
            ClientPlan::Manual(_)
        ));
    }

    #[test]
    fn codex_entry_parses_command_and_yolo() {
        let content = "[mcp_servers.other]\ncommand = \"/bin/other\"\n\n\
             [mcp_servers.please]\ncommand = \"/bin/please-mcp\"\n\n\
             [mcp_servers.please.env]\nPLEASE_YOLO = \"1\"\n";
        assert_eq!(
            codex_entry(content),
            Some(CodexEntry {
                command: Some("/bin/please-mcp".to_string()),
                yolo: true,
            })
        );
        assert_eq!(codex_entry("[mcp_servers.other]\n"), None);
        let no_yolo = "[mcp_servers.please]\ncommand = \"/bin/please-mcp\"\n";
        assert_eq!(
            codex_entry(no_yolo),
            Some(CodexEntry {
                command: Some("/bin/please-mcp".to_string()),
                yolo: false,
            })
        );
    }

    #[test]
    fn upsert_codex_preserves_neighbors_and_converges() {
        let existing = "# my clients\n[mcp_servers.other]\ncommand = \"/bin/other\"\n";
        let next = upsert_codex(existing, &server(), true);
        assert!(next.contains("[mcp_servers.other]\ncommand = \"/bin/other\"\n"));
        assert!(next.contains(&format!("[mcp_servers.please]\ncommand = \"{SERVER}\"\n")));
        assert!(next.contains("[mcp_servers.please.env]\nPLEASE_YOLO = \"1\"\n"));

        // Stale command is rewritten, other env keys survive.
        let stale = "[mcp_servers.please]\ncommand = \"/old/please-mcp\"\n\
             [mcp_servers.please.env]\nOTHER = \"keep\"\nPLEASE_YOLO = \"0\"\n"
            .to_string();
        let next = upsert_codex(&stale, &server(), true);
        assert!(next.contains(&format!("command = \"{SERVER}\"\n")));
        assert!(next.contains("OTHER = \"keep\"\n"));
        assert!(next.contains("PLEASE_YOLO = \"1\"\n"));
        assert!(!next.contains("\"0\""));

        // Without YOLO the variable goes, but the surviving key keeps its
        // section; a section holding only the variable disappears entirely.
        let next = upsert_codex(&next, &server(), false);
        assert!(!next.contains("PLEASE_YOLO"));
        assert!(next.contains("OTHER = \"keep\"\n"));
        let yolo_only = "[mcp_servers.please]\ncommand = \"x\"\n\
             [mcp_servers.please.env]\nPLEASE_YOLO = \"1\"\n";
        let next = upsert_codex(yolo_only, &server(), false);
        assert!(!next.contains("PLEASE_YOLO"));
        assert!(!next.contains("[mcp_servers.please.env]"));

        // Fresh file and empty file both render valid sections.
        assert!(upsert_codex("", &server(), false).contains("[mcp_servers.please]\n"));
    }

    /// Scripted client CLIs: present clients answer from the map, absent
    /// ones return `None` as if the program were not installed.
    struct FakeRunner {
        responses: HashMap<String, RunOutput>,
    }

    impl FakeRunner {
        fn new(pairs: Vec<(&str, RunOutput)>) -> Self {
            Self {
                responses: pairs
                    .into_iter()
                    .map(|(key, output)| (key.to_string(), output))
                    .collect(),
            }
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> Option<RunOutput> {
            let key = format!("{program} {}", args.join(" "));
            self.responses.get(&key).map(|output| RunOutput {
                success: output.success,
                stdout: output.stdout.clone(),
            })
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("please-setup-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_exe(dir: &Path) -> PathBuf {
        let exe_dir = dir.join("exe");
        std::fs::create_dir_all(&exe_dir).unwrap();
        for name in [CLI_BIN_NAME, MCP_BIN_NAME] {
            std::fs::write(exe_dir.join(name), format!("dummy {name}")).unwrap();
        }
        exe_dir
    }

    #[test]
    fn dry_run_changes_nothing() {
        let root = scratch("dry-run");
        let home = root.join("home");
        let exe_dir = fake_exe(&root);
        let runner = FakeRunner::new(vec![]);
        let log = run_setup(&home, &exe_dir, &runner, &SetupOptions { yolo: true }, true).unwrap();
        assert!(log.iter().any(|line| line.starts_with("would install")));
        assert!(!stable_dir(&home).exists());
        assert!(!codex_config(&home).exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn apply_installs_and_converges_then_idempotent() {
        let root = scratch("apply");
        let home = root.join("home");
        let exe_dir = fake_exe(&root);
        let first = FakeRunner::new(vec![
            ("muse mcp get please", RunOutput::failed("")),
            ("muse mcp remove please --user", RunOutput::ok("")),
            (
                "muse mcp add please -e PLEASE_YOLO=1 --user --",
                RunOutput::failed(""),
            ),
            ("claude mcp list", RunOutput::failed("")),
            ("codex --version", RunOutput::ok("codex 1")),
        ]);
        // The muse add key ends with the server path; fix it up to the real
        // stable path before running.
        let server = stable_dir(&home).join(MCP_BIN_NAME);
        let mut responses = first.responses;
        responses.insert(
            format!(
                "muse mcp add please -e PLEASE_YOLO=1 --user -- {}",
                server.display()
            ),
            RunOutput::ok(""),
        );
        responses.remove("muse mcp add please -e PLEASE_YOLO=1 --user --");
        let runner = FakeRunner { responses };

        let log = run_setup(
            &home,
            &exe_dir,
            &runner,
            &SetupOptions { yolo: true },
            false,
        )
        .unwrap();
        assert!(log.iter().any(|line| line.contains("installed binaries")));
        assert!(log.iter().any(|line| line.contains("muse: registered")));
        assert!(log.iter().any(|line| line.contains("codex: registered")));
        assert!(server.is_file());
        assert_eq!(
            std::fs::read_to_string(&server).unwrap(),
            "dummy please-mcp"
        );
        let codex_after_first = std::fs::read_to_string(codex_config(&home)).unwrap();
        assert!(codex_after_first.contains("PLEASE_YOLO = \"1\""));

        // Second run sees existing state and changes nothing. Claude is
        // absent from the fake, so it reports a clean skip.
        let runner = FakeRunner::new(vec![
            (
                "muse mcp get please",
                muse_get(&server.to_string_lossy(), "PLEASE_YOLO"),
            ),
            ("codex --version", RunOutput::ok("codex 1")),
        ]);
        let log = run_setup(
            &home,
            &exe_dir,
            &runner,
            &SetupOptions { yolo: true },
            false,
        )
        .unwrap();
        assert!(log.iter().any(|line| line.contains("muse: already")));
        assert!(log.iter().any(|line| line.contains("codex: already")));
        assert_eq!(
            std::fs::read_to_string(codex_config(&home)).unwrap(),
            codex_after_first
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn install_never_copies_a_binary_onto_itself() {
        let root = scratch("same-file");
        let dir = stable_dir(&root);
        std::fs::create_dir_all(&dir).unwrap();
        for name in [CLI_BIN_NAME, MCP_BIN_NAME] {
            std::fs::write(dir.join(name), format!("keep {name}")).unwrap();
        }
        let server = install_binaries(&dir, &dir).unwrap();
        assert_eq!(server, dir.join(MCP_BIN_NAME));
        for name in [CLI_BIN_NAME, MCP_BIN_NAME] {
            assert_eq!(
                std::fs::read_to_string(dir.join(name)).unwrap(),
                format!("keep {name}")
            );
        }
        assert!(same_file(&dir.join(CLI_BIN_NAME), &dir.join(CLI_BIN_NAME)));
        assert!(!same_file(&dir.join(CLI_BIN_NAME), &dir.join(MCP_BIN_NAME)));
        assert!(!same_file(&dir.join("absent"), &dir.join(CLI_BIN_NAME)));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn install_replaces_stale_dest_with_fresh_inode() {
        use std::os::unix::fs::MetadataExt as _;
        let root = scratch("reinstall");
        let exe_dir = fake_exe(&root);
        let to_dir = stable_dir(&root);
        std::fs::create_dir_all(&to_dir).unwrap();
        for name in [CLI_BIN_NAME, MCP_BIN_NAME] {
            std::fs::write(to_dir.join(name), "stale bytes").unwrap();
        }
        let before = std::fs::metadata(to_dir.join(MCP_BIN_NAME)).unwrap().ino();
        install_binaries(&exe_dir, &to_dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(to_dir.join(MCP_BIN_NAME)).unwrap(),
            "dummy please-mcp"
        );
        // A new inode proves remove-then-copy, never truncate-in-place.
        assert_ne!(
            std::fs::metadata(to_dir.join(MCP_BIN_NAME)).unwrap().ino(),
            before
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn handshake_accepts_only_server_info() {
        let good = "{\"jsonrpc\":\"2.0\",\"id\":\"doctor\",\"result\":{\"serverInfo\":{\"name\":\"please_mcp\"}}}\n";
        let mut reader = std::io::BufReader::new(good.as_bytes());
        let mut writer = Vec::new();
        assert!(handshake(&mut reader, &mut writer));
        assert!(String::from_utf8(writer)
            .unwrap()
            .contains("\"method\":\"initialize\""));
        for bad in [
            "",
            "not json\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"error\":{\"code\":-32600}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{}}\n",
        ] {
            let mut reader = std::io::BufReader::new(bad.as_bytes());
            let mut writer = Vec::new();
            assert!(
                !handshake(&mut reader, &mut writer),
                "input {bad:?} must fail"
            );
        }
    }

    #[test]
    fn probe_rejects_unstartable_servers() {
        assert!(!probe_server(&PathBuf::from("/no-such-please-server")));
    }

    #[test]
    fn doctor_reports_missing_binaries_and_stale_clients() {
        let root = scratch("doctor");
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let runner = FakeRunner::new(vec![]);
        let checks = run_doctor(&home, &runner, false);
        let binaries = checks.iter().find(|c| c.name == "binaries").unwrap();
        assert_eq!(binaries.status, Status::Fail);
        assert!(binaries.fix.is_some());

        let exe_dir = fake_exe(&root);
        let server = stable_dir(&home).join(MCP_BIN_NAME);
        std::fs::create_dir_all(stable_dir(&home)).unwrap();
        for name in [CLI_BIN_NAME, MCP_BIN_NAME] {
            std::fs::copy(exe_dir.join(name), stable_dir(&home).join(name)).unwrap();
        }
        // Codex stays undetected (no config, no CLI in the fake) so it
        // reports a skip rather than a failure.
        let runner = FakeRunner::new(vec![(
            "muse mcp get please",
            muse_get(&server.to_string_lossy(), ""),
        )]);
        let checks = run_doctor(&home, &runner, false);
        // Every check except the live server probe must pass: the dummy
        // binaries cannot answer a handshake, so the probe must fail loudly.
        for check in &checks {
            if check.name == "server" {
                assert_eq!(check.status, Status::Fail);
                continue;
            }
            assert_ne!(check.status, Status::Fail, "{}", check.name);
        }

        // A zero-byte binary is a broken install, not a pass.
        std::fs::write(stable_dir(&home).join(MCP_BIN_NAME), []).unwrap();
        let checks = run_doctor(&home, &runner, false);
        let binaries = checks.iter().find(|c| c.name == "binaries").unwrap();
        assert_eq!(binaries.status, Status::Fail);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
