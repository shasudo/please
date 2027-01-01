//! PLEASE local daemon (Phase 1 target).
//!
//! Hosts the capability registry, security engine, and operation manager.
//! Interfaces (MCP, CLI, REST) share the contracts in [`please_daemon`].

use please_daemon::Daemon;

fn main() {
    let daemon = Daemon::new();
    println!(
        "pleased 0.1.0 — {} capabilities registered",
        daemon.registry().len()
    );
}
