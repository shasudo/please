# Contributing to PLEASE

Thanks for helping build open computer-control infrastructure.

## Ground rules

- Every new operation defines: permissions, risk level, verification, and error types.
- Every write operation defines verification. No verified-success without evidence.
- Document platform limitations honestly (macOS versions, permissions, Wayland gaps, etc.).
- Keep modules independent with versioned contracts.

## Setup

1. Install Rust via https://rustup.rs
2. `cargo build`
3. `cargo test`

## Pull requests

- Small, focused PRs with tests.
- Security-sensitive changes need careful review.
- Update docs when you change contracts.
