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

Phase 0 — Research and Foundation. v0.1 will prove: an agent can use one open-source platform to perform authorized operations on a real computer, with independent verification of whether they succeeded.

See `docs/` for architecture, security, and development guides.

## Quick start (once Rust is installed)

```bash
cargo build
cargo test
./target/debug/please --help
```

Rust toolchain required: https://rustup.rs

## Layout

- `crates/` — core, daemon, cli, mcp, security, operations, verification, adapters
- `platform/macos/` — macOS-specific integrations
- `tests/` — unit, integration, security, benchmarks
- `docs/` — architecture, security, development, user-guide
- `examples/` — usage examples

## License

Apache-2.0. See [LICENSE](LICENSE).
