//! Durable operation records in SQLite.
//!
//! The daemon saves every operation that reaches a terminal state, so a
//! restart never loses the trail of what ran. Records are plain data;
//! behavior stays on [`Operation`](crate::operation::Operation).

use crate::operation::{Operation, Transition};
use crate::state::OperationState;

/// Failures reading or writing operation records.
#[derive(Debug, thiserror::Error)]
pub enum OperationStoreError {
    /// The database itself failed.
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    /// A stored row does not decode: names a corrupt database, never guesses.
    #[error("stored operation {id} is corrupt: {reason}")]
    Corrupt { id: i64, reason: String },
}

/// One stored operation: everything needed to audit it later.
///
/// `id` is the database row: storage identity. `op_id` is the operation's
/// own in-process identifier, which restarts per process and must never key
/// storage, or separate runs would overwrite each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOperation {
    pub id: u64,
    pub op_id: u64,
    pub capability: String,
    pub params: serde_json::Value,
    pub actor: String,
    pub state: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub history: Vec<Transition>,
}

impl StoredOperation {
    /// Snapshot an operation for storage.
    #[must_use]
    pub fn from_operation(operation: &Operation) -> Self {
        Self {
            id: 0,
            op_id: operation.id().0,
            capability: operation.capability().to_string(),
            params: operation.params().clone(),
            actor: operation.actor().to_string(),
            state: operation.state().as_str().to_string(),
            created_at: operation.created_at(),
            updated_at: operation.updated_at(),
            history: operation.history().to_vec(),
        }
    }

    /// The lifecycle state this record ended in, or `None` when the stored
    /// name is unknown.
    #[must_use]
    pub fn state_enum(&self) -> Option<OperationState> {
        OperationState::parse(&self.state)
    }
}

/// Create the operations table if missing. Idempotent.
pub fn ensure_schema(connection: &rusqlite::Connection) -> Result<(), OperationStoreError> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS operations (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             op_id INTEGER NOT NULL,
             capability TEXT NOT NULL,
             params TEXT NOT NULL,
             actor TEXT NOT NULL,
             state TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             updated_at INTEGER NOT NULL,
             history TEXT NOT NULL
         );",
    )?;
    Ok(())
}

/// Append one operation record. Every call inserts a new row: re-saving the
/// same operation records its latest state without erasing history.
pub fn save_operation(
    connection: &rusqlite::Connection,
    operation: &Operation,
) -> Result<(), OperationStoreError> {
    let record = StoredOperation::from_operation(operation);
    let history =
        serde_json::to_string(&record.history).map_err(|e| OperationStoreError::Corrupt {
            id: record.id as i64,
            reason: e.to_string(),
        })?;
    let params =
        serde_json::to_string(&record.params).map_err(|e| OperationStoreError::Corrupt {
            id: record.id as i64,
            reason: e.to_string(),
        })?;
    connection.execute(
        "INSERT INTO operations
         (op_id, capability, params, actor, state, created_at, updated_at, history)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        rusqlite::params![
            record.op_id as i64,
            record.capability,
            params,
            record.actor,
            record.state,
            record.created_at as i64,
            record.updated_at as i64,
            history,
        ],
    )?;
    Ok(())
}

/// Load every stored operation, oldest id first.
pub fn load_operations(
    connection: &rusqlite::Connection,
) -> Result<Vec<StoredOperation>, OperationStoreError> {
    let mut statement = connection.prepare(
        "SELECT id, op_id, capability, params, actor, state, created_at, updated_at, history
         FROM operations ORDER BY id ASC",
    )?;
    let rows = statement.query_map([], |row| {
        let id: i64 = row.get(0)?;
        let params_text: String = row.get(3)?;
        let params: serde_json::Value = serde_json::from_str(&params_text).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
        })?;
        let history_text: String = row.get(8)?;
        let history: Vec<Transition> = serde_json::from_str(&history_text).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
        })?;
        Ok(StoredOperation {
            id: id as u64,
            op_id: row.get::<_, i64>(1)? as u64,
            capability: row.get(2)?,
            params,
            actor: row.get(4)?,
            state: row.get(5)?,
            created_at: row.get::<_, i64>(6)? as u64,
            updated_at: row.get::<_, i64>(7)? as u64,
            history,
        })
    })?;
    let mut operations = Vec::new();
    for row in rows {
        operations.push(row?);
    }
    Ok(operations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::OperationId;
    use crate::state::OperationState;

    fn memory_db() -> rusqlite::Connection {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        ensure_schema(&connection).unwrap();
        connection
    }

    fn walked_operation() -> Operation {
        let mut operation = Operation::new(
            OperationId(7),
            "filesystem.read",
            serde_json::json!({"path": "/tmp"}),
            "agent-a",
            1_000,
        )
        .unwrap();
        for next in [
            OperationState::Validating,
            OperationState::Authorized,
            OperationState::Executing,
            OperationState::Verifying,
            OperationState::Verified,
        ] {
            operation.transition(next, 1_001).unwrap();
        }
        operation
    }

    #[test]
    fn round_trips_operation_with_history() {
        let connection = memory_db();
        let operation = walked_operation();
        save_operation(&connection, &operation).unwrap();
        let loaded = load_operations(&connection).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].op_id, 7);
        assert_eq!(loaded[0].capability, "filesystem.read");
        assert_eq!(loaded[0].state, "verified");
        assert_eq!(loaded[0].state_enum(), Some(OperationState::Verified));
        assert_eq!(loaded[0].history.len(), 6);
        assert_eq!(loaded[0].params, serde_json::json!({"path": "/tmp"}));
    }

    #[test]
    fn saves_append_with_database_row_ids() {
        let connection = memory_db();
        save_operation(&connection, &walked_operation()).unwrap();
        save_operation(&connection, &walked_operation()).unwrap();
        let loaded = load_operations(&connection).unwrap();
        // Same operation twice: two rows, distinct storage ids, same op id.
        assert_eq!(loaded.len(), 2);
        assert_ne!(loaded[0].id, loaded[1].id);
        assert_eq!(loaded[0].op_id, loaded[1].op_id);
    }

    #[test]
    fn unknown_state_names_stay_unknown() {
        assert_eq!(OperationState::parse("launched"), None);
        let states = [
            OperationState::Created,
            OperationState::Validating,
            OperationState::Authorized,
            OperationState::ApprovalPending,
            OperationState::Executing,
            OperationState::Verifying,
            OperationState::Verified,
            OperationState::Failed,
            OperationState::Recovery,
            OperationState::ReVerifying,
            OperationState::Cancelled,
            OperationState::TimedOut,
            OperationState::Rejected,
            OperationState::PartiallyCompleted,
            OperationState::Unknown,
        ];
        for state in states {
            assert_eq!(OperationState::parse(state.as_str()), Some(state));
        }
    }
}
