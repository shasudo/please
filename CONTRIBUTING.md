# Contributing to PLEASE

Thanks for helping build open computer-control infrastructure.

## Ground rules

- Every new operation defines: permissions, risk level, verification, and error types.
- Every write operation defines verification. No verified-success without evidence.
- Document platform limitations honestly (macOS versions, permissions, Wayland gaps, etc.).
- Keep modules independent with versioned contracts.

## Quality bar (this is public, read-by-millions code)

- Every public item gets a doc comment explaining why it exists, not just what it does.
- Every behavior gets a test: happy path, rejection paths, and malformed input.
- `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` must all pass before review.
- Comments stay short and factual. Never narrate your thinking in code.
- Prefer small pure functions (like plist parsing) that are trivially testable over clever ones.

## Setup

1. Install Rust via https://rustup.rs
2. `cargo build`
3. `cargo test`

## Pull requests

- Small, focused PRs with tests.
- Security-sensitive changes need careful review.
- Update docs when you change contracts.
