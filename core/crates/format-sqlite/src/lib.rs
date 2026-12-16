//! Read-only, hardened SQLite reader for ForensicDB Viewer (M1).
//!
//! Provides SQLite header sniffing, hardened connection opening for the
//! working-copy view modes, and a [`SqliteSource`] adapter that exposes
//! datasets, schemas, keyset-paginated rows, row counts and BLOB slices.

mod adapter;
mod hardening;

pub use adapter::SqliteSource;
pub use hardening::{build_immutable_uri, is_sqlite_header, open_hardened};

use forensic_db_service::ServiceError;
use rusqlite::ErrorCode;

/// Map a `rusqlite` error into the service error contract without leaking
/// panics or raw internal SQLite state.
pub(crate) fn map_sqlite_error(context: &str, error: rusqlite::Error) -> ServiceError {
    if let rusqlite::Error::SqliteFailure(inner, _) = &error {
        match inner.code {
            ErrorCode::OperationInterrupted | ErrorCode::OperationAborted => {
                return ServiceError::Cancelled(format!("{context}: {error}"));
            }
            ErrorCode::ReadOnly
            | ErrorCode::PermissionDenied
            | ErrorCode::AuthorizationForStatementDenied => {
                return ServiceError::PermissionDenied(format!("{context}: {error}"));
            }
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => {
                return ServiceError::Corrupt(format!("{context}: {error}"));
            }
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
                return ServiceError::Busy(format!("{context}: {error}"));
            }
            ErrorCode::CannotOpen => {
                return ServiceError::Io(format!("{context}: {error}"));
            }
            _ => {}
        }
    }
    ServiceError::Internal(format!("{context}: {error}"))
}

#[cfg(test)]
mod tests;
