//! SQLite connection hardening (§4.3) and safe URI construction.

use std::fmt::Write as _;
use std::path::Path;

use futileviewer_service::{ServiceError, ViewMode};
use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OpenFlags};

use crate::map_sqlite_error;

const SQLITE_HEADER: &[u8] = b"SQLite format 3\0";

/// Sniff whether a byte prefix looks like a SQLite 3 database header.
pub fn is_sqlite_header(header: &[u8]) -> bool {
    header.starts_with(SQLITE_HEADER)
}

/// Percent-encode a filesystem path for use inside a SQLite `file:` URI.
///
/// Keeps `/` path separators (and `:` so Windows drive letters and Unix path
/// characters survive), and encodes `%`, `?`, `#`, whitespace and non-ASCII
/// bytes so SQLite cannot interpret them as URI syntax.
fn encode_uri_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let mut encoded = String::with_capacity(normalized.len() + 16);
    for byte in normalized.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/' | b':');
        if unreserved {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// Build a SQLite read-only URI with `immutable=1` for the given path.
///
/// Handles absolute POSIX paths, Windows drive-letter paths and relative
/// paths while percent-encoding `%`, `?`, `#` and non-ASCII bytes.
pub fn build_immutable_uri(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let encoded = encode_uri_path(&normalized);
    let is_windows_drive = normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':';
    if encoded.starts_with('/') {
        format!("file://{encoded}?immutable=1")
    } else if is_windows_drive {
        format!("file:///{encoded}?immutable=1")
    } else {
        format!("file:{encoded}?immutable=1")
    }
}

/// Open a read-only SQLite connection and register filter UDFs without yet
/// installing the strict read-only authorizer (used by SQLCipher key setup
/// before calling [`apply_hardening`]).
pub(crate) fn open_readonly_raw(
    path: &Path,
    view_mode: ViewMode,
) -> Result<Connection, ServiceError> {
    let connection = match view_mode {
        ViewMode::MainWithWal => {
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        }
        ViewMode::MainOnly => {
            let uri = build_immutable_uri(path);
            Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
        }
        ViewMode::WalFrames => {
            return Err(ServiceError::Unsupported(
                "WAL frame view is scheduled for v0.2".to_string(),
            ));
        }
    }
    .map_err(|error| map_sqlite_error("open sqlite database", error))?;

    futileviewer_filter::pushdown::register_filter_udfs(&connection)
        .map_err(|error| map_sqlite_error("register filter functions", error))?;
    Ok(connection)
}

/// Open a SQLite working-copy database in read-only mode and apply §4.3
/// hardening.
pub fn open_hardened(path: &Path, view_mode: ViewMode) -> Result<Connection, ServiceError> {
    let mut connection = open_readonly_raw(path, view_mode)?;
    apply_hardening(&mut connection)?;
    Ok(connection)
}

/// Apply §4.3 hardening to an already opened read-only connection.
pub fn apply_hardening(conn: &mut Connection) -> Result<(), ServiceError> {
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|error| map_sqlite_error("set query_only", error))?;
    conn.execute_batch("PRAGMA trusted_schema = OFF;")
        .map_err(|error| map_sqlite_error("set trusted_schema", error))?;
    let defensive = conn
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|error| map_sqlite_error("enable defensive mode", error))?;
    if !defensive {
        return Err(ServiceError::Internal(
            "failed to enable SQLITE_DBCONFIG_DEFENSIVE".to_string(),
        ));
    }
    install_read_only_authorizer(conn)?;
    Ok(())
}

const READ_ONLY_VALUELESS_PRAGMAS: &[&str] = &[
    "application_id",
    "collation_list",
    "compile_options",
    "database_list",
    "encoding",
    "foreign_key_check",
    "freelist_count",
    "function_list",
    "integrity_check",
    "journal_mode",
    "module_list",
    "page_count",
    "page_size",
    "pragma_list",
    "query_only",
    "quick_check",
    "schema_version",
    "table_list",
    "trusted_schema",
    "user_version",
];

const READ_ONLY_ARGUMENT_PRAGMAS: &[&str] = &[
    "foreign_key_list",
    "index_info",
    "index_list",
    "index_xinfo",
    "table_info",
    "table_xinfo",
];

fn is_read_only_pragma(name: &str, value: Option<&str>) -> bool {
    let lower = name.to_ascii_lowercase();
    if READ_ONLY_ARGUMENT_PRAGMAS.contains(&lower.as_str()) {
        // Argument form reads metadata (for example `PRAGMA table_xinfo("t")`);
        // setting-style `PRAGMA name = value` uses the same callback shape, so
        // only allow plain non-empty identifier-style arguments.
        return value.is_none_or(|argument| !argument.trim().is_empty());
    }
    READ_ONLY_VALUELESS_PRAGMAS.contains(&lower.as_str()) && value.is_none()
}

fn install_read_only_authorizer(conn: &mut Connection) -> Result<(), ServiceError> {
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Read { .. } | AuthAction::Select | AuthAction::Recursive => {
            Authorization::Allow
        }
        AuthAction::Function { function_name }
            if function_name.eq_ignore_ascii_case("load_extension") =>
        {
            Authorization::Deny
        }
        AuthAction::Function { .. } => Authorization::Allow,
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } if is_read_only_pragma(pragma_name, pragma_value) => Authorization::Allow,
        _ => Authorization::Deny,
    }))
    .map_err(|error| map_sqlite_error("install read-only authorizer", error))
}
