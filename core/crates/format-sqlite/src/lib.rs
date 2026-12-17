//! Read-only, hardened SQLite reader for ForensicDB Viewer (M1).
//!
//! Provides SQLite header sniffing, hardened connection opening for the
//! working-copy view modes, and a [`SqliteSource`] adapter that exposes
//! datasets, schemas, keyset-paginated rows, row counts and BLOB slices.

mod adapter;
mod hardening;
pub mod page;
pub mod recovery;

pub use adapter::SqliteSource;
pub use hardening::{build_immutable_uri, is_sqlite_header, open_hardened};
pub use page::{SqliteHeaderInfo, SqlitePageReader, WalFrameSummary};
pub use recovery::{recover_deleted_fragments, recover_deleted_report, RecoveredFragment, RecoveryReport};

/// True when this binary was compiled with the `sqlcipher` feature enabled.
pub const SQLCIPHER_ENABLED: bool = cfg!(feature = "sqlcipher");

/// Built-in SQLCipher parameter presets for common forensic targets.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SqlCipherPreset {
    pub id: &'static str,
    pub label_zh: &'static str,
    pub cipher_compatibility: Option<u32>,
    pub cipher_page_size: Option<u32>,
    pub kdf_iter: Option<u32>,
    pub raw_hex_key: bool,
    pub notes_zh: &'static str,
}

/// Return built-in SQLCipher presets (SQLCipher 4, SQLCipher 3, Android WeChat, PC/NTQQ).
pub fn sqlcipher_presets() -> Vec<SqlCipherPreset> {
    vec![
        SqlCipherPreset {
            id: "sqlcipher4",
            label_zh: "SQLCipher 4 默认",
            cipher_compatibility: Some(4),
            cipher_page_size: Some(4096),
            kdf_iter: Some(256_000),
            raw_hex_key: false,
            notes_zh: "HMAC-SHA512 / PBKDF2-SHA512 / 4096 页大小",
        },
        SqlCipherPreset {
            id: "sqlcipher3",
            label_zh: "SQLCipher 3 兼容",
            cipher_compatibility: Some(3),
            cipher_page_size: Some(1024),
            kdf_iter: Some(64_000),
            raw_hex_key: false,
            notes_zh: "HMAC-SHA1 / PBKDF2-SHA1 / 1024 页大小",
        },
        SqlCipherPreset {
            id: "wechat_android",
            label_zh: "微信 Android (EnMicroMsg.db)",
            cipher_compatibility: Some(3),
            cipher_page_size: Some(1024),
            kdf_iter: Some(64_000),
            raw_hex_key: false,
            notes_zh: "配合 wechat-key-helper 推导 7 位 MD5 口令",
        },
        SqlCipherPreset {
            id: "wechat_pc_raw",
            label_zh: "微信 PC / 原始 32B Hex 密钥",
            cipher_compatibility: Some(3),
            cipher_page_size: Some(4096),
            kdf_iter: Some(64_000),
            raw_hex_key: true,
            notes_zh: "64 位十六进制 raw key（PRAGMA key = \"x'...'\"）",
        },
    ]
}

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
