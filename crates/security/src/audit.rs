//! Append-only audit log: what was requested, decided, and why.
//!
//! Every authorization decision is recorded, including denials. Entries live
//! in memory and, when opened persistently, in SQLite (WAL mode, full sync:
//! an acknowledged audit entry survives a crash). The in-memory vec is the
//! read cache; the database is the source of truth across restarts.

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

/// Failures opening or writing the durable audit store.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The database file or its parent could not be prepared.
    #[error("cannot prepare audit store at {path}: {reason}")]
    Setup { path: String, reason: String },
    /// A write or read against the store failed.
    #[error("audit store failed: {reason}")]
    Io { reason: String },
}

/// Ordered, append-only record of decisions. Entries are never modified or
/// removed through this API.
#[derive(Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    connection: Option<rusqlite::Connection>,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLog {
    /// An empty, in-memory-only log. Nothing survives the process.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            connection: None,
        }
    }

    /// Open or create the durable log at `path`, loading prior entries oldest
    /// first. Parent directories are created; the file itself is created on
    /// first write if missing.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store cannot be prepared or read.
    pub fn open_persistent(path: &std::path::Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| StoreError::Setup {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                })?;
            }
        }
        let connection = rusqlite::Connection::open(path).map_err(|e| StoreError::Setup {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 CREATE TABLE IF NOT EXISTS audit_entries (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     timestamp INTEGER NOT NULL,
                     actor TEXT NOT NULL,
                     action TEXT NOT NULL,
                     decision TEXT NOT NULL,
                     detail TEXT NOT NULL
                 );",
            )
            .map_err(|e| StoreError::Setup {
                path: path.display().to_string(),
                reason: e.to_string(),
            })?;
        let mut entries = Vec::new();
        {
            let mut statement = connection
                .prepare(
                    "SELECT timestamp, actor, action, decision, detail
                     FROM audit_entries ORDER BY id ASC",
                )
                .map_err(|e| StoreError::Io {
                    reason: e.to_string(),
                })?;
            let rows = statement
                .query_map([], |row| {
                    Ok(AuditEntry {
                        timestamp: row.get::<_, i64>(0)? as u64,
                        actor: row.get(1)?,
                        action: row.get(2)?,
                        decision: row.get(3)?,
                        detail: row.get(4)?,
                    })
                })
                .map_err(|e| StoreError::Io {
                    reason: e.to_string(),
                })?;
            for row in rows {
                entries.push(row.map_err(|e| StoreError::Io {
                    reason: e.to_string(),
                })?);
            }
        }
        Ok(Self {
            entries,
            connection: Some(connection),
        })
    }

    /// Record a decision with the current time, durably when persistent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the durable write fails. The entry is only
    /// kept in memory when there is nowhere durable to put it, and the error
    /// forces the caller to treat the operation as unaudited.
    pub fn record(
        &mut self,
        actor: &str,
        action: &str,
        decision: &str,
        detail: &str,
    ) -> Result<(), StoreError> {
        let entry = AuditEntry {
            timestamp: now_unix_secs(),
            actor: actor.to_string(),
            action: action.to_string(),
            decision: decision.to_string(),
            detail: detail.to_string(),
        };
        if let Some(connection) = &self.connection {
            connection
                .execute(
                    "INSERT INTO audit_entries (timestamp, actor, action, decision, detail)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        entry.timestamp.min(i64::MAX as u64) as i64,
                        entry.actor,
                        entry.action,
                        entry.decision,
                        entry.detail,
                    ],
                )
                .map_err(|e| StoreError::Io {
                    reason: e.to_string(),
                })?;
        }
        self.entries.push(entry);
        Ok(())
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
        log.record("agent-a", "system.info", "allow", "scopes covered")
            .unwrap();
        log.record(
            "agent-a",
            "filesystem.write",
            "deny",
            "missing filesystem.write",
        )
        .unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log.entries()[0].action, "system.info");
        assert_eq!(log.entries()[1].decision, "deny");
    }

    #[test]
    fn entries_serialize_to_json() {
        let mut log = AuditLog::new();
        log.record("agent-a", "system.info", "allow", "ok").unwrap();
        let json = serde_json::to_string(&log.entries()[0]).unwrap();
        assert!(json.contains("system.info"));
    }

    fn scratch_db(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("please-audit-{}-{name}.db", std::process::id()))
    }

    #[test]
    fn persistent_log_survives_reopen() {
        let path = scratch_db("reopen");
        let _ = std::fs::remove_file(&path);
        {
            let mut log = AuditLog::open_persistent(&path).unwrap();
            log.record("agent-a", "system.info", "allow", "first")
                .unwrap();
            log.record("agent-a", "process.read", "deny", "second")
                .unwrap();
            assert_eq!(log.len(), 2);
        }
        {
            let log = AuditLog::open_persistent(&path).unwrap();
            assert_eq!(log.len(), 2);
            assert_eq!(log.entries()[0].detail, "first");
            assert_eq!(log.entries()[1].action, "process.read");
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn persistent_log_uses_wal() {
        let path = scratch_db("wal");
        let _ = std::fs::remove_file(&path);
        let log = AuditLog::open_persistent(&path).unwrap();
        let mode: String = log
            .connection
            .as_ref()
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        drop(log);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn unopenable_path_is_an_error() {
        let dir = scratch_db("isdir");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(AuditLog::open_persistent(&dir).is_err());
        std::fs::remove_dir(&dir).unwrap();
    }
}
