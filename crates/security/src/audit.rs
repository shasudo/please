//! Append-only audit log: what was requested, decided, and why.
//!
//! Every authorization decision is recorded, including denials. The log is
//! kept in memory for now and serializes to JSON; durable SQLite storage
//! arrives with the daemon in a later slice.

use crate::approval::now_unix_secs;

/// One recorded authorization decision.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditEntry {
    /// Unix seconds when the decision was made.
    pub timestamp: u64,
    /// Which agent requested the operation.
    pub actor: String,
    /// Namespaced capability name that was requested.
    pub action: String,
    /// `allow`, `deny`, or `needs_approval`.
    pub decision: String,
    /// Human-readable reason, e.g. the missing scopes.
    pub detail: String,
}

/// Ordered, append-only record of decisions. Entries are never modified or
/// removed through this API.
#[derive(Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// An empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a decision with the current time.
    pub fn record(&mut self, actor: &str, action: &str, decision: &str, detail: &str) {
        self.entries.push(AuditEntry {
            timestamp: now_unix_secs(),
            actor: actor.to_string(),
            action: action.to_string(),
            decision: decision.to_string(),
            detail: detail.to_string(),
        });
    }

    /// All entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_preserve_order() {
        let mut log = AuditLog::new();
        log.record("agent-a", "system.info", "allow", "scopes covered");
        log.record(
            "agent-a",
            "filesystem.write",
            "deny",
            "missing filesystem.write",
        );
        assert_eq!(log.len(), 2);
        assert_eq!(log.entries()[0].action, "system.info");
        assert_eq!(log.entries()[1].decision, "deny");
    }

    #[test]
    fn entries_serialize_to_json() {
        let mut log = AuditLog::new();
        log.record("agent-a", "system.info", "allow", "ok");
        let json = serde_json::to_string(&log.entries()[0]).unwrap();
        assert!(json.contains("system.info"));
    }
}
