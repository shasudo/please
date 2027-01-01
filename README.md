# PLEASE — Platform for Local Everything And Secure Execution

One standardized interface for AI agents to securely and reliably operate computers.

Open-source, local-first computer-control infrastructure. Initial target: macOS.

## Vision

AI agents can write code, reason, and search — but operating a real computer is still fragmented across terminals, browsers, and GUI automation.

PLEASE is the unified infrastructure layer that handles that once, so every agent doesn't have to:

- Inspect OS state, processes, files, and applications
- Execute authorized operations through one contract
- Verify the resulting state (never trust exit code 0 alone)
- Recover from supported failures with audit logs
- Coordinate operations across applications

The platform is not an AI assistant. It is infrastructure that agents use via MCP, CLI, and (later) REST — all on the same operation contracts.

## Status

Phase 1 — secure core with read-only and approved-write operations on macOS, verified end to end and tagged `v0.1`.

See `docs/` for architecture, security, and development guides.

## Quickstart

One script checks prerequisites, builds, tests, runs a demo, and prints MCP setup:

```bash
./scripts/quickstart.sh
```

Add `--install-clients` to register `please-mcp` with the AI clients it finds, `--release` for optimized binaries, `--yes` to skip the Rust install prompt. Re-running is safe: builds are incremental, the demo lives in `/tmp`, and existing registrations are skipped.

Rust toolchain required: https://rustup.rs

## Use it from your agent

| Client | Setup |
|---|---|
| Muse | `muse mcp add please --user -- /path/to/please-mcp` |
| Claude Code | `claude mcp add --scope user please -- /path/to/please-mcp` |
| Codex | Add `[mcp_servers.please]` with `command = "/path/to/please-mcp"` to `~/.codex/config.toml` |

Use the absolute path to your built binary (`target/debug/please-mcp`, or `target/release/please-mcp` after `--release`). Reads work immediately; writes, termination, directory creation, and app launching need a human approval, which MCP callers cannot mint — the agent should ask you, and you approve with the CLI (`--approve`) or a future approval UI.

### YOLO mode

If your client already gates every action itself (its own YOLO switch),
re-approving each step in PLEASE is pure friction. Set `PLEASE_YOLO=1` in
your shell profile and every MCP server your clients spawn inherits it:

```sh
export PLEASE_YOLO=1
```

With YOLO on, writes, termination, directory creation, and app launching run
without per-operation approval — on the CLI too. Every YOLO decision is still
audited as `yolo mode: human pre-approved everything`, and `system info`
reports `yolo: true` so the mode is always visible. Default stays deny:
anything but `1`, `true`, or `yes` means ask.

## Layout

- `crates/` — core, daemon, cli, mcp, security, operations, verification, adapters
- `platform/macos/` — macOS-specific integrations
- `tests/` — unit, integration, security, benchmarks
- `docs/` — architecture, security, development, user-guide
- `examples/` — usage examples

## License

Apache-2.0. See [LICENSE](LICENSE).
