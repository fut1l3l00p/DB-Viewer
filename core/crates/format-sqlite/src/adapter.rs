//! SQLite dataset adapter: schema introspection, keyset pagination, counts
//! and BLOB slice access.

use std::collections::{HashMap, HashSet};
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use futileviewer_filter::{CompiledWhere, SqlParam};
use futileviewer_service::{
    BlobRefId, CellValue, CountResult, DatasetId, DatasetKind, DatasetSchema, DatasetSummary,
    FieldSchema, FieldSemantic, PageResult, RowData, ServiceError, SortDir, SortSpec, SourceId,
    SqlCipherParams, SqlQueryResult, ViewMode,
};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params_from_iter, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::hardening::open_hardened;
use crate::map_sqlite_error;

const PROGRESS_OP_INTERVAL: c_int = 1000;
const BLOB_PREVIEW_BYTES: usize = 32;

/// A SQLite working-copy database exposed as a read-only [`Service`] source.
///
/// [`Service`]: futileviewer_service::Service
pub struct SqliteSource {
    source_id: SourceId,
    path: PathBuf,
    view_mode: ViewMode,
    connection: Mutex<Connection>,
    /// Dedicated read-only hardened connection for background `COUNT(*)` queries
    /// so slow counts never block foreground page fetches on `connection`.
    count_connection: Option<Mutex<Connection>>,
}

impl SqliteSource {
    /// Open the working-copy database at `path` with the requested view mode
    /// and §4.3 hardening.
    pub fn open(
        source_id: SourceId,
        path: impl Into<PathBuf>,
        view_mode: ViewMode,
    ) -> Result<Self, ServiceError> {
        let path = path.into();
        let connection = open_hardened(&path, view_mode.clone())?;
        let count_connection = open_hardened(&path, view_mode.clone()).ok().map(Mutex::new);
        Ok(Self {
            source_id,
            path,
            view_mode,
            connection: Mutex::new(connection),
            count_connection,
        })
    }

    /// Source identifier associated with this database.
    pub fn source_id(&self) -> &SourceId {
        &self.source_id
    }

    /// Working-copy path used to open this database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// View mode currently used for this database.
    pub fn view_mode(&self) -> &ViewMode {
        &self.view_mode
    }

    /// Whether this source has a dedicated secondary read-only connection for
    /// background count / streaming-count operations.
    pub fn has_dedicated_count_connection(&self) -> bool {
        self.count_connection.is_some()
    }

    #[cfg(feature = "sqlcipher")]
    fn open_sqlcipher_connection(
        path: &Path,
        view_mode: ViewMode,
        params: &SqlCipherParams,
    ) -> Result<Connection, ServiceError> {
        let mut connection = crate::hardening::open_readonly_raw(path, view_mode)?;
        if params.key.contains('\0') {
            return Err(ServiceError::InvalidArgument(
                "SQLCipher key must not contain NUL bytes".to_string(),
            ));
        }
        let key_sql = if params.key_is_raw_hex {
            let Some(clean) = normalize_sqlcipher_raw_hex(&params.key) else {
                return Err(ServiceError::InvalidArgument(
                    "SQLCipher raw hex key must contain only hex digits".to_string(),
                ));
            };
            format!("PRAGMA key = \"x'{clean}'\";")
        } else {
            let escaped = params.key.replace('\'', "''");
            format!("PRAGMA key = '{escaped}';")
        };
        connection
            .execute_batch(&key_sql)
            .map_err(|e| map_sqlite_error("apply sqlcipher key", e))?;
        if let Some(compat) = params.cipher_compatibility {
            connection
                .execute_batch(&format!("PRAGMA cipher_compatibility = {compat};"))
                .map_err(|e| map_sqlite_error("apply cipher_compatibility", e))?;
        }
        if let Some(ps) = params.cipher_page_size {
            connection
                .execute_batch(&format!("PRAGMA cipher_page_size = {ps};"))
                .map_err(|e| map_sqlite_error("apply cipher_page_size", e))?;
        }
        if let Some(iter) = params.kdf_iter {
            connection
                .execute_batch(&format!("PRAGMA kdf_iter = {iter};"))
                .map_err(|e| map_sqlite_error("apply kdf_iter", e))?;
        }
        if let Some(hmac) = params
            .hmac_algorithm
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let normalized = hmac.to_ascii_uppercase();
            if !matches!(
                normalized.as_str(),
                "HMAC_SHA1" | "HMAC_SHA256" | "HMAC_SHA512"
            ) {
                return Err(ServiceError::InvalidArgument(format!(
                    "unsupported SQLCipher hmac_algorithm '{hmac}' (allowed: HMAC_SHA1, HMAC_SHA256, HMAC_SHA512)"
                )));
            }
            connection
                .execute_batch(&format!("PRAGMA cipher_hmac_algorithm = {normalized};"))
                .map_err(|e| map_sqlite_error("apply cipher_hmac_algorithm", e))?;
        }
        if let Some(kdf) = params
            .kdf_algorithm
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let normalized = kdf.to_ascii_uppercase();
            if !matches!(
                normalized.as_str(),
                "PBKDF2_HMAC_SHA1" | "PBKDF2_HMAC_SHA256" | "PBKDF2_HMAC_SHA512"
            ) {
                return Err(ServiceError::InvalidArgument(format!(
                    "unsupported SQLCipher kdf_algorithm '{kdf}' (allowed: PBKDF2_HMAC_SHA1, PBKDF2_HMAC_SHA256, PBKDF2_HMAC_SHA512)"
                )));
            }
            connection
                .execute_batch(&format!("PRAGMA cipher_kdf_algorithm = {normalized};"))
                .map_err(|e| map_sqlite_error("apply cipher_kdf_algorithm", e))?;
        }
        // Verify decryption succeeded by reading sqlite_master
        connection
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(|e| {
                ServiceError::PermissionDenied(format!(
                    "SQLCipher 解密校验失败（密钥或参数可能不正确）: {e}"
                ))
            })?;
        // Now lock down connection with full §4.3 read-only hardening + authorizer.
        crate::hardening::apply_hardening(&mut connection)?;
        Ok(connection)
    }

    /// Open a SQLCipher-encrypted database read-only with user-supplied parameters.
    ///
    /// Applies `PRAGMA key` and cipher parameters BEFORE installing the strict
    /// read-only authorizer so SQLCipher setup PRAGMAs are not blocked, then
    /// verifies decryption and enforces full §4.3 read-only hardening.
    #[cfg(feature = "sqlcipher")]
    pub fn open_sqlcipher(
        source_id: SourceId,
        path: impl Into<PathBuf>,
        view_mode: ViewMode,
        params: &SqlCipherParams,
    ) -> Result<Self, ServiceError> {
        let path = path.into();
        let connection = Self::open_sqlcipher_connection(&path, view_mode.clone(), params)?;
        let count_connection = Self::open_sqlcipher_connection(&path, view_mode.clone(), params)
            .map_err(|e| {
                ServiceError::Io(format!(
                    "failed to open dedicated SQLCipher count connection: {e}"
                ))
            })?;
        Ok(Self {
            source_id,
            path,
            view_mode,
            connection: Mutex::new(connection),
            count_connection: Some(Mutex::new(count_connection)),
        })
    }

    /// Fallback when compiled without the `sqlcipher` feature.
    #[cfg(not(feature = "sqlcipher"))]
    pub fn open_sqlcipher(
        _source_id: SourceId,
        _path: impl Into<PathBuf>,
        _view_mode: ViewMode,
        _params: &SqlCipherParams,
    ) -> Result<Self, ServiceError> {
        Err(ServiceError::Unsupported(
            "当前构建未启用 sqlcipher 特性；请使用 `--features sqlcipher` 编译或通过密钥辅助插件解密".to_string(),
        ))
    }

    /// Execute a single read-only SQL query against the hardened connection.
    pub fn execute_readonly_sql(
        &self,
        sql: &str,
        limit: u32,
    ) -> Result<SqlQueryResult, ServiceError> {
        self.execute_readonly_sql_with_blob_limit(sql, limit, BLOB_PREVIEW_BYTES)
    }

    /// Execute a single read-only SQL query with a configurable inline BLOB hex preview cap.
    pub fn execute_readonly_sql_with_blob_limit(
        &self,
        sql: &str,
        limit: u32,
        max_blob_bytes: usize,
    ) -> Result<SqlQueryResult, ServiceError> {
        self.execute_readonly_sql_with_options(sql, limit, max_blob_bytes, None)
    }

    /// Execute a single read-only SQL query with a configurable inline BLOB hex
    /// preview cap and an optional wall-clock [`Instant`] deadline enforced via
    /// SQLite's progress handler.
    pub fn execute_readonly_sql_with_options(
        &self,
        sql: &str,
        limit: u32,
        max_blob_bytes: usize,
        deadline: Option<Instant>,
    ) -> Result<SqlQueryResult, ServiceError> {
        self.execute_readonly_sql_with_cancel_and_deadline(
            sql,
            limit,
            max_blob_bytes,
            None,
            deadline,
        )
    }

    /// Execute a single read-only SQL query with both an optional `cancel` flag
    /// (e.g. triggered on source close) and an optional wall-clock `deadline`.
    pub fn execute_readonly_sql_with_cancel_and_deadline(
        &self,
        sql: &str,
        limit: u32,
        max_blob_bytes: usize,
        cancel: Option<Arc<AtomicBool>>,
        deadline: Option<Instant>,
    ) -> Result<SqlQueryResult, ServiceError> {
        self.execute_readonly_sql_with_cancels_and_deadline(
            sql,
            limit,
            max_blob_bytes,
            cancel,
            None,
            deadline,
        )
    }

    /// Execute a single read-only SQL query with two independent optional
    /// cancellation flags (e.g. caller cancel plus source-close cancel) and an
    /// optional wall-clock deadline.
    pub fn execute_readonly_sql_with_cancels_and_deadline(
        &self,
        sql: &str,
        limit: u32,
        max_blob_bytes: usize,
        cancel: Option<Arc<AtomicBool>>,
        extra_cancel: Option<Arc<AtomicBool>>,
        deadline: Option<Instant>,
    ) -> Result<SqlQueryResult, ServiceError> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        if trimmed.is_empty() {
            return Err(ServiceError::InvalidArgument(
                "SQL 语句不能为空".to_string(),
            ));
        }
        check_cancelled_pair(&cancel, &extra_cancel)?;
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(ServiceError::Cancelled(
                "readonly SQL query timed out before start".to_string(),
            ));
        }
        let max_rows = limit.clamp(1, 50_000) as usize;
        let blob_cap = max_blob_bytes.min(1024 * 1024);
        let started = Instant::now();
        let mut connection =
            self.lock_connection_with_cancel_and_deadline(&cancel, &extra_cancel, deadline)?;
        check_cancelled_pair(&cancel, &extra_cancel)?;
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(ServiceError::Cancelled(
                "readonly SQL query timed out before prepare".to_string(),
            ));
        }
        if cancel.is_some() || extra_cancel.is_some() || deadline.is_some() {
            let cancel_cb = cancel.clone();
            let extra_cb = extra_cancel.clone();
            connection
                .progress_handler(
                    PROGRESS_OP_INTERVAL,
                    Some(move || {
                        cancel_cb
                            .as_ref()
                            .is_some_and(|f| f.load(Ordering::Relaxed))
                            || extra_cb.as_ref().is_some_and(|f| f.load(Ordering::Relaxed))
                            || deadline.is_some_and(|dl| Instant::now() >= dl)
                    }),
                )
                .map_err(|e| map_sqlite_error("set progress handler", e))?;
        } else {
            connection
                .progress_handler(PROGRESS_OP_INTERVAL, None::<fn() -> bool>)
                .map_err(|e| map_sqlite_error("clear progress handler", e))?;
        }

        let query_result = (|| -> Result<SqlQueryResult, ServiceError> {
            let mut stmt = connection
                .prepare(trimmed)
                .map_err(|e| map_sqlite_error("prepare readonly sql", e))?;
            check_cancelled_pair(&cancel, &extra_cancel)?;
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err(ServiceError::Cancelled(
                    "readonly SQL query timed out after prepare".to_string(),
                ));
            }
            let columns: Vec<String> = stmt.column_names().map(str::to_string).collect();
            let col_count = columns.len();
            let mut query_rows = stmt
                .query([])
                .map_err(|e| map_sqlite_error("execute readonly sql", e))?;
            let mut rows = Vec::new();
            let mut truncated = false;
            while let Some(row) = query_rows
                .next()
                .map_err(|e| map_sqlite_error("fetch readonly sql row", e))?
            {
                check_cancelled_pair(&cancel, &extra_cancel)?;
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    return Err(ServiceError::Cancelled(
                        "readonly SQL query timed out while reading rows".to_string(),
                    ));
                }
                if rows.len() >= max_rows {
                    truncated = true;
                    break;
                }
                let mut values = Vec::with_capacity(col_count);
                for i in 0..col_count {
                    let cell = match row
                        .get_ref(i)
                        .map_err(|e| map_sqlite_error("read sql cell", e))?
                    {
                        ValueRef::Null => CellValue::Null,
                        ValueRef::Integer(v) => CellValue::Int(v),
                        ValueRef::Real(v) => CellValue::Float(v),
                        ValueRef::Text(bytes) => {
                            CellValue::Text(String::from_utf8_lossy(bytes).into_owned())
                        }
                        ValueRef::Blob(bytes) => {
                            let preview_len = bytes.len().min(blob_cap);
                            let mut hex = String::with_capacity(preview_len * 2);
                            for b in &bytes[..preview_len] {
                                use std::fmt::Write as _;
                                let _ = write!(&mut hex, "{b:02x}");
                            }
                            CellValue::BlobRef {
                                id: BlobRefId::new(format!("sql-blob-{}-{i}", rows.len())),
                                len: bytes.len() as u64,
                                preview_hex: hex,
                            }
                        }
                    };
                    values.push(cell);
                }
                rows.push(RowData {
                    rowid: Some((rows.len() + 1) as i64),
                    values,
                });
            }
            Ok(SqlQueryResult {
                columns,
                rows,
                truncated,
                elapsed_ms: started.elapsed().as_millis() as u64,
            })
        })();
        let _ = connection.progress_handler(PROGRESS_OP_INTERVAL, None::<fn() -> bool>);
        query_result
    }

    /// Return `table_name -> single INTEGER PRIMARY KEY column indices` using
    /// the already-opened hardened connection (no new SQLite handle is opened).
    pub fn integer_primary_key_columns(
        &self,
    ) -> Result<HashMap<String, HashSet<usize>>, ServiceError> {
        let connection = self.lock_connection()?;
        Ok(crate::recovery::query_integer_pk_columns_connection(
            &connection,
        ))
    }

    /// Map `sqlite_master.rootpage -> object name` for offset-to-table lookup.
    pub fn rootpage_table_map(&self) -> Result<HashMap<u32, String>, ServiceError> {
        let connection = self.lock_connection()?;
        let mut stmt = connection
            .prepare(
                "SELECT rootpage, name FROM sqlite_master \
                 WHERE type = 'table' AND rootpage IS NOT NULL AND rootpage > 0",
            )
            .map_err(|e| map_sqlite_error("query rootpage map", e))?;
        let mut map = HashMap::new();
        let mut rows = stmt
            .query([])
            .map_err(|e| map_sqlite_error("read rootpage map", e))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| map_sqlite_error("iter rootpage map", e))?
        {
            if let (Ok(rp), Ok(name)) = (row.get::<_, i64>(0), row.get::<_, String>(1)) {
                if let Ok(page_no) = u32::try_from(rp) {
                    map.insert(page_no, name);
                }
            }
        }
        Ok(map)
    }

    fn lock_connection(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ServiceError> {
        self.connection
            .lock()
            .map_err(|_| ServiceError::Internal("sqlite connection lock poisoned".to_string()))
    }

    #[cfg(test)]
    pub(crate) fn lock_connection_for_test(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_connection_with_cancel_and_deadline(
        &self,
        cancel: &Option<Arc<AtomicBool>>,
        extra_cancel: &Option<Arc<AtomicBool>>,
        deadline: Option<Instant>,
    ) -> Result<std::sync::MutexGuard<'_, Connection>, ServiceError> {
        if cancel.is_none() && extra_cancel.is_none() && deadline.is_none() {
            return self.lock_connection();
        }
        loop {
            check_cancelled_pair(cancel, extra_cancel)?;
            match self.connection.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(ServiceError::Internal(
                        "sqlite connection lock poisoned".to_string(),
                    ));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if deadline.is_some_and(|dl| Instant::now() >= dl) {
                        return Err(ServiceError::Cancelled(
                            "readonly SQL query timed out waiting for connection lock".to_string(),
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        }
    }

    /// List tables and views from `sqlite_master`.
    pub fn list_datasets(&self) -> Result<Vec<DatasetSummary>, ServiceError> {
        let connection = self.lock_connection()?;
        let mut statement = connection
            .prepare(
                "SELECT name, type, sql FROM sqlite_master \
                 WHERE type IN ('table', 'view') ORDER BY name",
            )
            .map_err(|error| map_sqlite_error("prepare list_datasets", error))?;
        let mut rows = statement
            .query([])
            .map_err(|error| map_sqlite_error("query list_datasets", error))?;
        let mut datasets = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|error| map_sqlite_error("read list_datasets", error))?
        {
            let name: String = row
                .get(0)
                .map_err(|error| map_sqlite_error("read dataset name", error))?;
            let object_type: String = row
                .get(1)
                .map_err(|error| map_sqlite_error("read dataset type", error))?;
            let sql: Option<String> = row
                .get(2)
                .map_err(|error| map_sqlite_error("read dataset sql", error))?;
            if name.starts_with("sqlite_") {
                continue;
            }
            let kind = match object_type.as_str() {
                "view" => DatasetKind::View,
                "table" => {
                    if sql.as_deref().is_some_and(has_without_rowid) {
                        DatasetKind::WithoutRowidTable
                    } else {
                        DatasetKind::Table
                    }
                }
                _ => continue,
            };
            datasets.push(DatasetSummary {
                id: DatasetId::new(name.clone()),
                source_id: self.source_id.clone(),
                name,
                kind,
                row_count_estimate: None,
            });
        }
        Ok(datasets)
    }

    /// Inspect the schema of a single dataset.
    pub fn schema(&self, dataset: &DatasetId) -> Result<DatasetSchema, ServiceError> {
        let connection = self.lock_connection()?;
        let meta = load_meta(&connection, dataset)?;
        Ok(DatasetSchema {
            source_id: self.source_id.clone(),
            dataset_id: dataset.clone(),
            fields: meta.fields,
            rowid_column: meta.rowid_column,
            primary_key: meta.primary_key,
        })
    }

    /// Fetch a page of rows.
    ///
    /// Normal tables use `_rowid_` keyset pagination by default. `WITHOUT
    /// ROWID` tables with a single-column primary key use primary-key keyset
    /// pagination; composite keys, views and custom sorts use `OFFSET`
    /// pagination in M1.
    pub fn fetch_page(
        &self,
        dataset: &DatasetId,
        cursor: Option<&str>,
        limit: usize,
        sort: &[SortSpec],
        cancel_flag: Option<Arc<AtomicBool>>,
        compiled_where: Option<&CompiledWhere>,
    ) -> Result<PageResult<RowData>, ServiceError> {
        check_cancelled(&cancel_flag)?;
        let mut connection = self.lock_connection()?;
        Self::fetch_page_on_conn(
            &mut connection,
            dataset,
            cursor,
            limit,
            sort,
            cancel_flag,
            compiled_where,
        )
    }

    /// Fetch a page of rows using the dedicated read-only count connection
    /// (falling back to the main connection only when no dedicated count
    /// connection is available), so background streaming counts never contend
    /// with foreground paging on the main connection lock.
    pub fn fetch_page_on_count_connection(
        &self,
        dataset: &DatasetId,
        cursor: Option<&str>,
        limit: usize,
        sort: &[SortSpec],
        cancel_flag: Option<Arc<AtomicBool>>,
        compiled_where: Option<&CompiledWhere>,
    ) -> Result<PageResult<RowData>, ServiceError> {
        check_cancelled(&cancel_flag)?;
        let mut connection = match &self.count_connection {
            Some(c) => c.lock().map_err(|_| {
                ServiceError::Internal("sqlite count connection poisoned".to_string())
            })?,
            None => self.lock_connection()?,
        };
        Self::fetch_page_on_conn(
            &mut connection,
            dataset,
            cursor,
            limit,
            sort,
            cancel_flag,
            compiled_where,
        )
    }

    fn fetch_page_on_conn(
        connection: &mut Connection,
        dataset: &DatasetId,
        cursor: Option<&str>,
        limit: usize,
        sort: &[SortSpec],
        cancel_flag: Option<Arc<AtomicBool>>,
        compiled_where: Option<&CompiledWhere>,
    ) -> Result<PageResult<RowData>, ServiceError> {
        if limit == 0 {
            return Err(ServiceError::InvalidArgument(
                "limit must be greater than zero".to_string(),
            ));
        }
        let fetch_limit = limit
            .checked_add(1)
            .ok_or_else(|| ServiceError::InvalidArgument("limit is too large".to_string()))?;
        let fetch_limit_i64 = i64::try_from(fetch_limit)
            .map_err(|_| ServiceError::InvalidArgument("limit is too large".to_string()))?;

        check_cancelled(&cancel_flag)?;
        install_progress_handler(connection, &cancel_flag)?;
        let result = Self::fetch_page_on_conn_inner(
            connection,
            dataset,
            cursor,
            limit,
            fetch_limit_i64,
            sort,
            compiled_where,
        );
        clear_progress_handler(connection);
        result
    }

    fn fetch_page_on_conn_inner(
        connection: &Connection,
        dataset: &DatasetId,
        cursor: Option<&str>,
        limit: usize,
        fetch_limit_i64: i64,
        sort: &[SortSpec],
        compiled_where: Option<&CompiledWhere>,
    ) -> Result<PageResult<RowData>, ServiceError> {
        let meta = load_meta(connection, dataset)?;
        for spec in sort {
            if !meta.fields.iter().any(|field| field.name == spec.field) {
                return Err(ServiceError::InvalidArgument(format!(
                    "unknown sort field: {}",
                    spec.field
                )));
            }
        }

        let has_rowid = meta.kind == DatasetKind::Table && meta.rowid_column.is_some();
        let mut select_items = Vec::with_capacity(meta.fields.len() + usize::from(has_rowid));
        if has_rowid {
            select_items.push("_rowid_".to_string());
        }
        for field in &meta.fields {
            select_items.push(quote_ident(&field.name));
        }
        let select_clause = select_items.join(", ");
        let from_clause = quote_ident(&meta.name);

        let mode = if !sort.is_empty() {
            PageMode::Offset
        } else {
            match meta.kind {
                DatasetKind::Table if has_rowid => PageMode::RowidKeyset,
                DatasetKind::WithoutRowidTable if meta.primary_key.len() == 1 => {
                    let pk_name = meta.primary_key[0].clone();
                    let pk_index = meta
                        .fields
                        .iter()
                        .position(|field| field.name == pk_name)
                        .ok_or_else(|| {
                            ServiceError::Internal(format!(
                                "primary key column not found in schema: {pk_name}"
                            ))
                        })?;
                    PageMode::SinglePkKeyset { pk_name, pk_index }
                }
                _ => PageMode::Offset,
            }
        };

        match mode {
            PageMode::RowidKeyset => {
                let after = match cursor {
                    None => None,
                    Some(raw) => match decode_cursor(raw)? {
                        PageCursor::Rowid(rowid) => Some(rowid),
                        _ => {
                            return Err(ServiceError::InvalidArgument(
                                "cursor does not match rowid keyset pagination".to_string(),
                            ));
                        }
                    },
                };
                let mut conditions: Vec<String> = Vec::new();
                let mut parameters: Vec<SqlValue> = Vec::new();
                append_pushdown_condition(&mut conditions, &mut parameters, compiled_where);
                if let Some(rowid) = after {
                    conditions.push("_rowid_ > ?".to_string());
                    parameters.push(SqlValue::Integer(rowid));
                }
                let where_clause = where_clause(&conditions);
                parameters.push(SqlValue::Integer(fetch_limit_i64));
                let sql = format!(
                    "SELECT {select_clause} FROM {from_clause}{where_clause} \
                     ORDER BY _rowid_ ASC LIMIT ?"
                );
                let mut extracted = run_select(connection, &sql, parameters, &meta, has_rowid, 0)?;
                let has_more = extracted.len() > limit;
                if has_more {
                    extracted.truncate(limit);
                }
                let next_cursor = if has_more {
                    let last = extracted.last().ok_or_else(|| {
                        ServiceError::Internal("missing last row for cursor".to_string())
                    })?;
                    let rowid = last.data.rowid.ok_or_else(|| {
                        ServiceError::Internal("missing rowid for keyset cursor".to_string())
                    })?;
                    Some(encode_cursor(&PageCursor::Rowid(rowid))?)
                } else {
                    None
                };
                Ok(PageResult {
                    rows: extracted.into_iter().map(|row| row.data).collect(),
                    next_cursor,
                    has_more,
                    total_estimate: None,
                    type_mismatch_count: 0,
                })
            }
            PageMode::SinglePkKeyset { pk_name, pk_index } => {
                let after = match cursor {
                    None => None,
                    Some(raw) => match decode_cursor(raw)? {
                        PageCursor::SingleKey(key) => Some(key),
                        _ => {
                            return Err(ServiceError::InvalidArgument(
                                "cursor does not match keyset pagination".to_string(),
                            ));
                        }
                    },
                };
                let quoted_pk = quote_ident(&pk_name);
                let mut conditions: Vec<String> = Vec::new();
                let mut parameters: Vec<SqlValue> = Vec::new();
                append_pushdown_condition(&mut conditions, &mut parameters, compiled_where);
                if let Some(key) = after {
                    conditions.push(format!("{quoted_pk} > ?"));
                    parameters.push(key.to_sql_value()?);
                }
                let where_clause = where_clause(&conditions);
                parameters.push(SqlValue::Integer(fetch_limit_i64));
                let sql = format!(
                    "SELECT {select_clause} FROM {from_clause}{where_clause} \
                     ORDER BY {quoted_pk} ASC LIMIT ?"
                );
                let mut extracted = run_select(connection, &sql, parameters, &meta, has_rowid, 0)?;
                let has_more = extracted.len() > limit;
                if has_more {
                    extracted.truncate(limit);
                }
                let next_cursor = if has_more {
                    let last = extracted.last().ok_or_else(|| {
                        ServiceError::Internal("missing last row for cursor".to_string())
                    })?;
                    let key = last.single_key.clone().ok_or_else(|| {
                        ServiceError::Internal(
                            "missing primary key value for keyset cursor".to_string(),
                        )
                    })?;
                    // `pk_index` is validated above; keep the binding explicit
                    // so schema/row alignment mistakes cannot go unnoticed.
                    debug_assert_eq!(
                        meta.fields.get(pk_index).map(|field| field.name.as_str()),
                        Some(pk_name.as_str())
                    );
                    Some(encode_cursor(&PageCursor::SingleKey(key))?)
                } else {
                    None
                };
                Ok(PageResult {
                    rows: extracted.into_iter().map(|row| row.data).collect(),
                    next_cursor,
                    has_more,
                    total_estimate: None,
                    type_mismatch_count: 0,
                })
            }
            PageMode::Offset => {
                let offset = match cursor {
                    None => 0u64,
                    Some(raw) => match decode_cursor(raw)? {
                        PageCursor::Offset(offset) => offset,
                        _ => {
                            return Err(ServiceError::InvalidArgument(
                                "cursor does not match offset pagination".to_string(),
                            ));
                        }
                    },
                };
                let offset_i64 = i64::try_from(offset).map_err(|_| {
                    ServiceError::InvalidArgument("cursor offset is out of range".to_string())
                })?;
                let order_clause = if !sort.is_empty() {
                    let parts: Vec<String> = sort
                        .iter()
                        .map(|spec| {
                            let direction = match spec.dir {
                                SortDir::Asc => "ASC",
                                SortDir::Desc => "DESC",
                            };
                            format!("{} {direction}", quote_ident(&spec.field))
                        })
                        .collect();
                    format!(" ORDER BY {}", parts.join(", "))
                } else if meta.kind == DatasetKind::WithoutRowidTable
                    && !meta.primary_key.is_empty()
                {
                    let parts: Vec<String> = meta
                        .primary_key
                        .iter()
                        .map(|name| format!("{} ASC", quote_ident(name)))
                        .collect();
                    format!(" ORDER BY {}", parts.join(", "))
                } else {
                    String::new()
                };
                let mut conditions: Vec<String> = Vec::new();
                let mut parameters: Vec<SqlValue> = Vec::new();
                append_pushdown_condition(&mut conditions, &mut parameters, compiled_where);
                let where_clause = where_clause(&conditions);
                parameters.push(SqlValue::Integer(fetch_limit_i64));
                parameters.push(SqlValue::Integer(offset_i64));
                let sql = format!(
                    "SELECT {select_clause} FROM {from_clause}{where_clause}{order_clause} \
                     LIMIT ? OFFSET ?"
                );
                let mut extracted =
                    run_select(connection, &sql, parameters, &meta, has_rowid, offset)?;
                let has_more = extracted.len() > limit;
                if has_more {
                    extracted.truncate(limit);
                }
                let next_cursor = if has_more {
                    let limit_u64 = u64::try_from(limit).map_err(|_| {
                        ServiceError::Internal("limit cannot be represented".to_string())
                    })?;
                    let next_offset = offset.checked_add(limit_u64).ok_or_else(|| {
                        ServiceError::InvalidArgument("pagination offset overflow".to_string())
                    })?;
                    Some(encode_cursor(&PageCursor::Offset(next_offset))?)
                } else {
                    None
                };
                Ok(PageResult {
                    rows: extracted.into_iter().map(|row| row.data).collect(),
                    next_cursor,
                    has_more,
                    total_estimate: None,
                    type_mismatch_count: 0,
                })
            }
        }
    }

    /// Return an exact row count for a dataset using the dedicated read-only
    /// count connection (when available) so background counts never block paging.
    pub fn count_rows(
        &self,
        dataset: &DatasetId,
        cancel_flag: Option<Arc<AtomicBool>>,
        compiled_where: Option<&CompiledWhere>,
    ) -> Result<CountResult, ServiceError> {
        check_cancelled(&cancel_flag)?;
        let mut connection = match &self.count_connection {
            Some(c) => c.lock().map_err(|_| {
                ServiceError::Internal("sqlite count connection poisoned".to_string())
            })?,
            None => self.lock_connection()?,
        };
        install_progress_handler(&mut connection, &cancel_flag)?;
        let count_result = (|| -> Result<i64, ServiceError> {
            let meta = load_meta(&connection, dataset)?;
            let mut sql = format!("SELECT COUNT(*) FROM {}", quote_ident(&meta.name));
            let mut parameters: Vec<SqlValue> = Vec::new();
            if let Some(compiled) = compiled_where {
                sql.push_str(&format!(" WHERE ({})", compiled.sql));
                parameters.extend(compiled.params.iter().map(sql_param_to_value));
            }
            connection
                .query_row(&sql, params_from_iter(parameters), |row| row.get(0))
                .map_err(|error| map_sqlite_error("count rows", error))
        })();
        clear_progress_handler(&mut connection);
        let count = u64::try_from(count_result?).unwrap_or(0);
        Ok(CountResult {
            exact: Some(count),
            estimate: count,
            is_exact: true,
        })
    }

    /// Read a byte slice from a BLOB cell referenced by `blob_id`.
    pub fn read_blob(
        &self,
        blob_id: &BlobRefId,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, ServiceError> {
        let offset_i64 = i64::try_from(offset).map_err(|_| {
            ServiceError::InvalidArgument("blob offset is out of range".to_string())
        })?;
        let start_i64 = offset_i64.checked_add(1).ok_or_else(|| {
            ServiceError::InvalidArgument("blob offset is out of range".to_string())
        })?;
        let len_i64 = i64::try_from(len).map_err(|_| {
            ServiceError::InvalidArgument("blob length is out of range".to_string())
        })?;

        let connection = self.lock_connection()?;
        let (meta, row_key, column) = resolve_blob_target(&connection, blob_id.as_str())?;
        let (locator_sql, locator_values) = build_row_locator(&meta, &row_key, 3)?;
        let sql = format!(
            "SELECT substr({}, ?1, ?2) FROM {}{locator_sql}",
            quote_ident(&column),
            quote_ident(&meta.name)
        );
        let mut parameters = Vec::with_capacity(2 + locator_values.len());
        parameters.push(SqlValue::Integer(start_i64));
        parameters.push(SqlValue::Integer(len_i64));
        parameters.extend(locator_values);

        let mut statement = connection
            .prepare(&sql)
            .map_err(|error| map_sqlite_error("prepare read_blob", error))?;
        let mut rows = statement
            .query(params_from_iter(parameters))
            .map_err(|error| map_sqlite_error("query read_blob", error))?;
        let row = rows
            .next()
            .map_err(|error| map_sqlite_error("read read_blob", error))?
            .ok_or_else(|| ServiceError::NotFound("blob cell not found".to_string()))?;
        match row
            .get_ref(0)
            .map_err(|error| map_sqlite_error("read blob slice", error))?
        {
            ValueRef::Blob(bytes) => Ok(bytes.to_vec()),
            ValueRef::Null => Err(ServiceError::NotFound(
                "blob cell is NULL or missing".to_string(),
            )),
            other => Err(ServiceError::Internal(format!(
                "expected blob slice, got {:?}",
                other.data_type()
            ))),
        }
    }

    /// Return the byte length of a BLOB cell referenced by `blob_id`.
    pub fn blob_size(&self, blob_id: &BlobRefId) -> Result<u64, ServiceError> {
        let connection = self.lock_connection()?;
        let (meta, row_key, column) = resolve_blob_target(&connection, blob_id.as_str())?;
        let (locator_sql, locator_values) = build_row_locator(&meta, &row_key, 1)?;
        let sql = format!(
            "SELECT length({}) FROM {}{locator_sql}",
            quote_ident(&column),
            quote_ident(&meta.name)
        );
        let mut statement = connection
            .prepare(&sql)
            .map_err(|error| map_sqlite_error("prepare blob_size", error))?;
        let mut rows = statement
            .query(params_from_iter(locator_values))
            .map_err(|error| map_sqlite_error("query blob_size", error))?;
        let row = rows
            .next()
            .map_err(|error| map_sqlite_error("read blob_size", error))?
            .ok_or_else(|| ServiceError::NotFound("blob cell not found".to_string()))?;
        let size: Option<i64> = row
            .get(0)
            .map_err(|error| map_sqlite_error("read blob length", error))?;
        let size = size.ok_or_else(|| ServiceError::NotFound("blob cell is NULL".to_string()))?;
        u64::try_from(size).map_err(|_| ServiceError::Internal("negative blob length".to_string()))
    }
}

enum PageMode {
    RowidKeyset,
    SinglePkKeyset { pk_name: String, pk_index: usize },
    Offset,
}

#[derive(Debug, Clone)]
struct DatasetMeta {
    name: String,
    kind: DatasetKind,
    fields: Vec<FieldSchema>,
    primary_key: Vec<String>,
    rowid_column: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
enum KeyValue {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    BlobHex(String),
}

impl KeyValue {
    fn from_ref(value: ValueRef<'_>) -> Self {
        match value {
            ValueRef::Null => Self::Null,
            ValueRef::Integer(value) => Self::Int(value),
            ValueRef::Real(value) => Self::Float(value),
            ValueRef::Text(bytes) => Self::Text(String::from_utf8_lossy(bytes).into_owned()),
            ValueRef::Blob(bytes) => Self::BlobHex(encode_hex(bytes)),
        }
    }

    fn to_sql_value(&self) -> Result<SqlValue, ServiceError> {
        Ok(match self {
            Self::Null => SqlValue::Null,
            Self::Int(value) => SqlValue::Integer(*value),
            Self::Float(value) => SqlValue::Real(*value),
            Self::Text(value) => SqlValue::Text(value.clone()),
            Self::BlobHex(hex) => SqlValue::Blob(decode_hex(hex).ok_or_else(|| {
                ServiceError::InvalidArgument("invalid blob key encoding".to_string())
            })?),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", content = "value")]
enum PageCursor {
    Rowid(i64),
    SingleKey(KeyValue),
    Offset(u64),
}

struct ExtractedRow {
    data: RowData,
    single_key: Option<KeyValue>,
}

fn load_meta(connection: &Connection, dataset: &DatasetId) -> Result<DatasetMeta, ServiceError> {
    let row: Option<(String, Option<String>)> = connection
        .query_row(
            "SELECT type, sql FROM sqlite_master \
             WHERE name = ?1 AND type IN ('table', 'view')",
            [dataset.0.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| map_sqlite_error("lookup dataset", error))?;
    let (object_type, sql) =
        row.ok_or_else(|| ServiceError::NotFound(format!("dataset not found: {}", dataset.0)))?;

    let kind = match object_type.as_str() {
        "view" => DatasetKind::View,
        "table" => {
            if sql.as_deref().is_some_and(has_without_rowid) {
                DatasetKind::WithoutRowidTable
            } else {
                DatasetKind::Table
            }
        }
        _ => {
            return Err(ServiceError::NotFound(format!(
                "dataset not found: {}",
                dataset.0
            )));
        }
    };
    let (fields, primary_key) = load_columns(connection, &dataset.0)?;
    let rowid_column = if kind == DatasetKind::Table {
        Some("_rowid_".to_string())
    } else {
        None
    };
    Ok(DatasetMeta {
        name: dataset.0.clone(),
        kind,
        fields,
        primary_key,
        rowid_column,
    })
}

fn load_columns(
    connection: &Connection,
    table_name: &str,
) -> Result<(Vec<FieldSchema>, Vec<String>), ServiceError> {
    let sql = format!("PRAGMA table_xinfo({})", quote_ident(table_name));
    let mut statement = connection
        .prepare(&sql)
        .map_err(|error| map_sqlite_error("prepare table_xinfo", error))?;
    if statement.column_count() < 6 {
        return Err(ServiceError::Internal(
            "unexpected table_xinfo result shape".to_string(),
        ));
    }
    let mut rows = statement
        .query([])
        .map_err(|error| map_sqlite_error("query table_xinfo", error))?;
    let mut fields = Vec::new();
    let mut lower_column_names: Vec<String> = Vec::new();
    let mut pk_entries: Vec<(i64, String)> = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|error| map_sqlite_error("read table_xinfo", error))?
    {
        let name: String = row
            .get(1)
            .map_err(|error| map_sqlite_error("read column name", error))?;
        let declared_type: Option<String> = row
            .get(2)
            .map_err(|error| map_sqlite_error("read column type", error))?;
        let declared_type = declared_type.unwrap_or_default();
        let pk_order: i64 = row
            .get(5)
            .map_err(|error| map_sqlite_error("read column pk", error))?;
        if pk_order > 0 {
            pk_entries.push((pk_order, name.clone()));
        }
        lower_column_names.push(name.to_ascii_lowercase());
        fields.push(FieldSchema {
            storage_affinity: storage_affinity(&declared_type),
            name,
            declared_type,
            semantic: None,
            pushdown: true,
        });
    }
    infer_chromium_semantics(table_name, &lower_column_names, &mut fields);
    pk_entries.sort_by_key(|(order, _)| *order);
    let primary_key = pk_entries.into_iter().map(|(_, name)| name).collect();
    Ok((fields, primary_key))
}

/// Best-effort semantic annotation for Chromium/Electron SQLite tables.
/// Detection relies on table name plus sibling-column signatures so renamed
/// database files still get timestamp decoding hints.
fn infer_chromium_semantics(
    table_name: &str,
    lower_columns: &[String],
    fields: &mut [FieldSchema],
) {
    let table = table_name.to_ascii_lowercase();
    let has = |name: &str| lower_columns.iter().any(|column| column == name);
    for field in fields.iter_mut() {
        let column = field.name.to_ascii_lowercase();
        let epoch = match table.as_str() {
            "urls" if has("visit_count") || has("url") => {
                (column == "last_visit_time").then_some("webkit_us")
            }
            "visits" if has("transition") || has("url") => {
                (column == "visit_time").then_some("webkit_us")
            }
            "downloads" if has("received_bytes") || has("target_path") => matches!(
                column.as_str(),
                "start_time" | "end_time" | "last_access_time" | "last_modified"
            )
            .then_some("webkit_us"),
            "logins" if has("origin_url") || has("password_value") => matches!(
                column.as_str(),
                "date_created" | "date_last_used" | "date_password_modified" | "date_received"
            )
            .then_some("webkit_us"),
            "autofill" if has("name") && has("value") => {
                matches!(column.as_str(), "date_created" | "date_last_used").then_some("unix_s")
            }
            "credit_cards" | "addresses"
                if has("guid")
                    || has("origin")
                    || has("use_count")
                    || has("card_number_encrypted")
                    || has("billing_address_id")
                    || has("full_name")
                    || has("street_address") =>
            {
                matches!(column.as_str(), "use_date" | "date_modified").then_some("unix_s")
            }
            _ => None,
        };
        if let Some(epoch) = epoch {
            field.semantic = Some(FieldSemantic {
                kind: "timestamp".to_string(),
                epoch: Some(epoch.to_string()),
                translatable: false,
            });
        }
    }
}

fn run_select(
    connection: &Connection,
    sql: &str,
    parameters: Vec<SqlValue>,
    meta: &DatasetMeta,
    has_rowid: bool,
    row_position_base: u64,
) -> Result<Vec<ExtractedRow>, ServiceError> {
    let mut statement = connection
        .prepare(sql)
        .map_err(|error| map_sqlite_error("prepare fetch_page", error))?;
    let mut rows = statement
        .query(params_from_iter(parameters))
        .map_err(|error| map_sqlite_error("query fetch_page", error))?;
    let mut extracted = Vec::new();
    let mut index = 0u64;
    while let Some(row) = rows
        .next()
        .map_err(|error| map_sqlite_error("read fetch_page", error))?
    {
        let row_position = row_position_base.saturating_add(index);
        extracted.push(extract_row(row, meta, has_rowid, row_position)?);
        index = index.saturating_add(1);
    }
    Ok(extracted)
}

fn extract_row(
    row: &rusqlite::Row<'_>,
    meta: &DatasetMeta,
    has_rowid: bool,
    row_position: u64,
) -> Result<ExtractedRow, ServiceError> {
    let column_offset = usize::from(has_rowid);
    let rowid = if has_rowid {
        Some(
            row.get::<_, i64>(0)
                .map_err(|error| map_sqlite_error("read rowid", error))?,
        )
    } else {
        None
    };

    let without_rowid_keys = if meta.kind == DatasetKind::WithoutRowidTable {
        let mut keys = Vec::with_capacity(meta.primary_key.len());
        for pk_name in &meta.primary_key {
            let pk_index = meta
                .fields
                .iter()
                .position(|field| field.name == *pk_name)
                .ok_or_else(|| {
                    ServiceError::Internal(format!(
                        "primary key column not found in schema: {pk_name}"
                    ))
                })?;
            let value = row
                .get_ref(column_offset + pk_index)
                .map_err(|error| map_sqlite_error("read primary key value", error))?;
            keys.push(KeyValue::from_ref(value));
        }
        Some(keys)
    } else {
        None
    };

    let row_key_for_blob = |rowid: Option<i64>| -> Result<String, ServiceError> {
        match meta.kind {
            DatasetKind::Table => rowid
                .map(|value| value.to_string())
                .ok_or_else(|| ServiceError::Internal("missing rowid for blob".to_string())),
            DatasetKind::WithoutRowidTable => {
                let keys = without_rowid_keys.as_ref().ok_or_else(|| {
                    ServiceError::Internal("missing without-rowid key".to_string())
                })?;
                encode_without_rowid_key(keys)
            }
            DatasetKind::View => Ok(row_position.to_string()),
            _ => Err(ServiceError::Unsupported(
                "blob reference not supported for this dataset kind".to_string(),
            )),
        }
    };

    let mut values = Vec::with_capacity(meta.fields.len());
    for (column_index, field) in meta.fields.iter().enumerate() {
        let value = row
            .get_ref(column_offset + column_index)
            .map_err(|error| map_sqlite_error("read cell value", error))?;
        let cell = match value {
            ValueRef::Null => CellValue::Null,
            ValueRef::Integer(value) => CellValue::Int(value),
            ValueRef::Real(value) => CellValue::Float(value),
            ValueRef::Text(bytes) => CellValue::Text(String::from_utf8_lossy(bytes).into_owned()),
            ValueRef::Blob(bytes) => {
                let row_key = row_key_for_blob(rowid)?;
                let preview_len = bytes.len().min(BLOB_PREVIEW_BYTES);
                CellValue::BlobRef {
                    id: BlobRefId::new(format!("sqlite:{}:{}:{}", meta.name, row_key, field.name)),
                    len: bytes.len() as u64,
                    preview_hex: encode_hex(&bytes[..preview_len]),
                }
            }
        };
        values.push(cell);
    }

    let single_key = if meta.kind == DatasetKind::WithoutRowidTable {
        without_rowid_keys.as_ref().and_then(|keys| {
            if keys.len() == 1 {
                Some(keys[0].clone())
            } else {
                None
            }
        })
    } else {
        None
    };

    Ok(ExtractedRow {
        data: RowData { rowid, values },
        single_key,
    })
}

fn sql_param_to_value(param: &SqlParam) -> SqlValue {
    match param {
        SqlParam::Null => SqlValue::Null,
        SqlParam::Int(value) => SqlValue::Integer(*value),
        SqlParam::Float(value) => SqlValue::Real(*value),
        SqlParam::Text(value) => SqlValue::Text(value.clone()),
    }
}

fn append_pushdown_condition(
    conditions: &mut Vec<String>,
    parameters: &mut Vec<SqlValue>,
    compiled_where: Option<&CompiledWhere>,
) {
    if let Some(compiled) = compiled_where {
        conditions.push(format!("({})", compiled.sql));
        parameters.extend(compiled.params.iter().map(sql_param_to_value));
    }
}

fn where_clause(conditions: &[String]) -> String {
    if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    }
}

#[cfg(feature = "sqlcipher")]
fn normalize_sqlcipher_raw_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = if let Some(inner) = trimmed
        .strip_prefix("x'")
        .or_else(|| trimmed.strip_prefix("X'"))
    {
        inner.strip_suffix('\'')?
    } else if let Some(inner) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        inner
    } else {
        trimmed
    };
    if stripped.is_empty() || !stripped.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(stripped.to_string())
}

fn check_cancelled(cancel_flag: &Option<Arc<AtomicBool>>) -> Result<(), ServiceError> {
    if cancel_flag
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
    {
        return Err(ServiceError::Cancelled("query cancelled".to_string()));
    }
    Ok(())
}

fn check_cancelled_pair(
    cancel_flag: &Option<Arc<AtomicBool>>,
    extra_flag: &Option<Arc<AtomicBool>>,
) -> Result<(), ServiceError> {
    check_cancelled(cancel_flag)?;
    check_cancelled(extra_flag)
}

fn install_progress_handler(
    connection: &mut Connection,
    cancel_flag: &Option<Arc<AtomicBool>>,
) -> Result<(), ServiceError> {
    match cancel_flag {
        Some(flag) => {
            let flag = Arc::clone(flag);
            connection
                .progress_handler(
                    PROGRESS_OP_INTERVAL,
                    Some(move || flag.load(Ordering::Relaxed)),
                )
                .map_err(|error| map_sqlite_error("set progress handler", error))
        }
        None => connection
            .progress_handler(0, None::<fn() -> bool>)
            .map_err(|error| map_sqlite_error("clear progress handler", error)),
    }
}

fn clear_progress_handler(connection: &mut Connection) {
    let _ = connection.progress_handler(0, None::<fn() -> bool>);
}

/// Strip an optional CoreService source-scope prefix (`{source_id}::`) from a
/// blob reference so the underlying SQLite-relative locator can be resolved.
fn strip_source_scope(blob_id: &str) -> &str {
    if blob_id.starts_with("sqlite:") {
        return blob_id;
    }
    if let Some((_source_id, rest)) = blob_id.split_once("::") {
        if rest.starts_with("sqlite:") {
            return rest;
        }
    }
    blob_id
}

fn resolve_blob_target(
    connection: &Connection,
    blob_id: &str,
) -> Result<(DatasetMeta, String, String), ServiceError> {
    let blob_id = strip_source_scope(blob_id);
    let rest = blob_id.strip_prefix("sqlite:").ok_or_else(|| {
        ServiceError::InvalidArgument(format!("invalid blob reference: {blob_id}"))
    })?;
    let colon_positions: Vec<usize> = rest
        .char_indices()
        .filter_map(|(index, character)| (character == ':').then_some(index))
        .collect();
    let mut candidates: Vec<(&str, &str, &str)> = Vec::new();
    // Prefer the longest possible dataset name so dataset names containing
    // colons still resolve correctly.
    for (first_index, first) in colon_positions.iter().enumerate().rev() {
        for second in colon_positions.iter().skip(first_index + 1) {
            let dataset = &rest[..*first];
            let row_key = &rest[first + 1..*second];
            let column = &rest[second + 1..];
            if !dataset.is_empty() && !row_key.is_empty() && !column.is_empty() {
                candidates.push((dataset, row_key, column));
            }
        }
    }
    for (dataset, row_key, column) in candidates {
        let exists: Option<i64> = connection
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE name = ?1 AND type IN ('table', 'view')",
                [dataset],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| map_sqlite_error("lookup blob dataset", error))?;
        if exists.is_none() {
            continue;
        }
        let meta = load_meta(connection, &DatasetId::new(dataset.to_string()))?;
        if meta.fields.iter().any(|field| field.name == column) {
            return Ok((meta, row_key.to_string(), column.to_string()));
        }
    }
    Err(ServiceError::NotFound(format!(
        "blob reference not found: {blob_id}"
    )))
}

fn build_row_locator(
    meta: &DatasetMeta,
    row_key: &str,
    first_parameter: usize,
) -> Result<(String, Vec<SqlValue>), ServiceError> {
    match meta.kind {
        DatasetKind::Table => {
            let rowid = row_key.parse::<i64>().map_err(|_| {
                ServiceError::InvalidArgument("invalid rowid in blob reference".to_string())
            })?;
            Ok((
                format!(" WHERE _rowid_ = ?{first_parameter}"),
                vec![SqlValue::Integer(rowid)],
            ))
        }
        DatasetKind::WithoutRowidTable => {
            let keys = decode_without_rowid_key(row_key)?;
            if keys.len() != meta.primary_key.len() || keys.is_empty() {
                return Err(ServiceError::InvalidArgument(
                    "blob row key does not match primary key".to_string(),
                ));
            }
            let mut conditions = Vec::with_capacity(keys.len());
            let mut values = Vec::with_capacity(keys.len());
            for (index, (pk_name, key)) in meta.primary_key.iter().zip(&keys).enumerate() {
                conditions.push(format!(
                    "{} = ?{}",
                    quote_ident(pk_name),
                    first_parameter + index
                ));
                values.push(key.to_sql_value()?);
            }
            Ok((format!(" WHERE {}", conditions.join(" AND ")), values))
        }
        DatasetKind::View => {
            let offset = row_key.parse::<i64>().map_err(|_| {
                ServiceError::InvalidArgument("invalid row offset in blob reference".to_string())
            })?;
            if offset < 0 {
                return Err(ServiceError::InvalidArgument(
                    "invalid row offset in blob reference".to_string(),
                ));
            }
            Ok((
                format!(" LIMIT 1 OFFSET ?{first_parameter}"),
                vec![SqlValue::Integer(offset)],
            ))
        }
        _ => Err(ServiceError::Unsupported(
            "blob access not supported for this dataset kind".to_string(),
        )),
    }
}

fn encode_cursor(cursor: &PageCursor) -> Result<String, ServiceError> {
    serde_json::to_string(cursor).map_err(ServiceError::from)
}

fn decode_cursor(raw: &str) -> Result<PageCursor, ServiceError> {
    serde_json::from_str(raw)
        .map_err(|_| ServiceError::InvalidArgument("invalid pagination cursor".to_string()))
}

fn encode_without_rowid_key(keys: &[KeyValue]) -> Result<String, ServiceError> {
    let bytes = serde_json::to_vec(keys).map_err(ServiceError::from)?;
    Ok(format!("w{}", encode_hex(&bytes)))
}

fn decode_without_rowid_key(row_key: &str) -> Result<Vec<KeyValue>, ServiceError> {
    let hex = row_key
        .strip_prefix('w')
        .ok_or_else(|| ServiceError::InvalidArgument("invalid without-rowid key".to_string()))?;
    let bytes = decode_hex(hex)
        .ok_or_else(|| ServiceError::InvalidArgument("invalid without-rowid key".to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| ServiceError::InvalidArgument("invalid without-rowid key".to_string()))
}

fn quote_ident(name: &str) -> String {
    let mut quoted = String::with_capacity(name.len() + 2);
    quoted.push('"');
    for character in name.chars() {
        if character == '"' {
            quoted.push('"');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

fn storage_affinity(declared_type: &str) -> String {
    let upper = declared_type.to_ascii_uppercase();
    if upper.contains("INT") {
        "INTEGER".to_string()
    } else if upper.contains("CHAR") || upper.contains("CLOB") || upper.contains("TEXT") {
        "TEXT".to_string()
    } else if upper.is_empty() || upper.contains("BLOB") {
        "BLOB".to_string()
    } else if upper.contains("REAL") || upper.contains("FLOA") || upper.contains("DOUB") {
        "REAL".to_string()
    } else {
        "NUMERIC".to_string()
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let chunks = bytes.as_chunks::<2>().0;
    let mut output = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let high = hex_nibble(chunk[0])?;
        let low = hex_nibble(chunk[1])?;
        output.push((high << 4) | low);
    }
    Some(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Detect a trailing `WITHOUT ROWID` table option outside quoted strings and
/// comments. Only tokens after the column-definition closing parenthesis are
/// inspected, so column names or defaults containing those words do not
/// trigger a false positive.
fn has_without_rowid(sql: &str) -> bool {
    let Some(tail) = table_options_tail(sql) else {
        return false;
    };
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for character in tail.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            current.push(character.to_ascii_lowercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
        .windows(2)
        .any(|pair| pair[0] == "without" && pair[1] == "rowid")
}

fn table_options_tail(sql: &str) -> Option<&str> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut index = 0usize;
    let mut depth = 0i32;
    let mut saw_open = false;
    let mut last_close = None;
    while index < len {
        match bytes[index] {
            b'\'' => {
                index += 1;
                while index < len {
                    if bytes[index] == b'\'' {
                        if index + 1 < len && bytes[index + 1] == b'\'' {
                            index += 2;
                        } else {
                            index += 1;
                            break;
                        }
                    } else {
                        index += 1;
                    }
                }
            }
            b'"' | b'`' => {
                let quote = bytes[index];
                index += 1;
                while index < len {
                    if bytes[index] == quote {
                        if index + 1 < len && bytes[index + 1] == quote {
                            index += 2;
                        } else {
                            index += 1;
                            break;
                        }
                    } else {
                        index += 1;
                    }
                }
            }
            b'[' => {
                index += 1;
                while index < len && bytes[index] != b']' {
                    index += 1;
                }
                if index < len {
                    index += 1;
                }
            }
            b'-' if index + 1 < len && bytes[index + 1] == b'-' => {
                index += 2;
                while index < len && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if index + 1 < len && bytes[index + 1] == b'*' => {
                index += 2;
                while index + 1 < len && !(bytes[index] == b'*' && bytes[index + 1] == b'/') {
                    index += 1;
                }
                index = (index + 2).min(len);
            }
            b'(' => {
                depth += 1;
                saw_open = true;
                index += 1;
            }
            b')' => {
                depth -= 1;
                if saw_open && depth == 0 {
                    last_close = Some(index + 1);
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    last_close.and_then(|end| sql.get(end..))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn semantic_epochs(connection: &Connection, table: &str) -> HashMap<String, Option<String>> {
        let (fields, _) = load_columns(connection, table).expect("load columns");
        fields
            .into_iter()
            .map(|field| {
                (
                    field.name,
                    field.semantic.and_then(|semantic| {
                        assert_eq!(semantic.kind, "timestamp");
                        assert!(!semantic.translatable);
                        semantic.epoch
                    }),
                )
            })
            .collect()
    }

    #[test]
    fn infers_chromium_webkit_and_unix_timestamp_semantics() {
        let connection = Connection::open_in_memory().expect("open in-memory sqlite");
        connection
            .execute_batch(
                "CREATE TABLE URLs (
                    id INTEGER PRIMARY KEY,
                    url TEXT,
                    visit_count INTEGER,
                    last_visit_time INTEGER
                 );
                 CREATE TABLE autofill (
                    name TEXT,
                    value TEXT,
                    date_created INTEGER,
                    date_last_used INTEGER
                 );
                 CREATE TABLE unknown_table (
                    name TEXT,
                    last_visit_time INTEGER
                 );",
            )
            .expect("create synthetic tables");

        let urls = semantic_epochs(&connection, "URLs");
        assert_eq!(
            urls.get("last_visit_time").cloned().flatten().as_deref(),
            Some("webkit_us")
        );
        assert_eq!(urls.get("visit_count").cloned().flatten(), None);

        let autofill = semantic_epochs(&connection, "autofill");
        assert_eq!(
            autofill.get("date_created").cloned().flatten().as_deref(),
            Some("unix_s")
        );
        assert_eq!(
            autofill.get("date_last_used").cloned().flatten().as_deref(),
            Some("unix_s")
        );
        assert_eq!(autofill.get("name").cloned().flatten(), None);

        let unknown = semantic_epochs(&connection, "unknown_table");
        assert_eq!(unknown.get("last_visit_time").cloned().flatten(), None);

        // Renamed database files still infer from table + sibling columns.
        let visits = Connection::open_in_memory().expect("open second in-memory sqlite");
        visits
            .execute_batch(
                "CREATE TABLE visits (
                    id INTEGER PRIMARY KEY,
                    url INTEGER,
                    transition INTEGER,
                    visit_time INTEGER
                 );
                 CREATE TABLE downloads (
                    id INTEGER PRIMARY KEY,
                    received_bytes INTEGER,
                    start_time INTEGER,
                    end_time INTEGER
                 );
                 CREATE TABLE addresses (
                    id INTEGER PRIMARY KEY,
                    guid TEXT,
                    use_date INTEGER,
                    date_modified INTEGER
                 );
                 CREATE TABLE addresses_without_signature (
                    id INTEGER PRIMARY KEY,
                    use_date INTEGER,
                    date_modified INTEGER
                 );",
            )
            .expect("create more tables");
        assert_eq!(
            semantic_epochs(&visits, "visits")
                .get("visit_time")
                .cloned()
                .flatten()
                .as_deref(),
            Some("webkit_us")
        );
        let downloads = semantic_epochs(&visits, "downloads");
        assert_eq!(
            downloads.get("start_time").cloned().flatten().as_deref(),
            Some("webkit_us")
        );
        assert_eq!(
            downloads.get("end_time").cloned().flatten().as_deref(),
            Some("webkit_us")
        );
        let addresses = semantic_epochs(&visits, "addresses");
        assert_eq!(
            addresses.get("use_date").cloned().flatten().as_deref(),
            Some("unix_s")
        );
        assert_eq!(
            addresses.get("date_modified").cloned().flatten().as_deref(),
            Some("unix_s")
        );
        let without_signature = semantic_epochs(&visits, "addresses_without_signature");
        assert_eq!(
            without_signature.get("use_date").cloned().flatten(),
            None,
            "credit_cards/addresses timestamps require sibling signature columns"
        );
        assert_eq!(
            without_signature.get("date_modified").cloned().flatten(),
            None
        );
    }

    #[cfg(feature = "sqlcipher")]
    #[test]
    fn normalizes_sqlcipher_raw_hex_key_prefixes() {
        assert_eq!(
            normalize_sqlcipher_raw_hex("0xabcdef"),
            Some("abcdef".to_string())
        );
        assert_eq!(
            normalize_sqlcipher_raw_hex("0XABCDEF"),
            Some("ABCDEF".to_string())
        );
        assert_eq!(
            normalize_sqlcipher_raw_hex("x'abcdef'"),
            Some("abcdef".to_string())
        );
        assert_eq!(
            normalize_sqlcipher_raw_hex("X'ABCDEF'"),
            Some("ABCDEF".to_string())
        );
        assert_eq!(
            normalize_sqlcipher_raw_hex("0123abcdef"),
            Some("0123abcdef".to_string())
        );
        assert_eq!(normalize_sqlcipher_raw_hex("x'zz'"), None);
        assert_eq!(normalize_sqlcipher_raw_hex("0x"), None);
    }
}
