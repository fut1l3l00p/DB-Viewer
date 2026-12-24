//! SQLite scalar UDFs shared with pushdown compilation.

use futileviewer_service::CellValue;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::Connection;

use crate::eval::{icontains_impl, regex_matches_impl};
use crate::timestamp::{decode_timestamp, TimestampEpoch};

const FLAGS: FunctionFlags = FunctionFlags::SQLITE_UTF8.union(FunctionFlags::SQLITE_DETERMINISTIC);

/// Register all filter helper UDFs on a SQLite connection.
pub fn register_filter_udfs(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function("futileviewer_regex", 2, FLAGS, |ctx| {
        let Some(pattern) = text_arg(ctx, 0) else {
            return Ok(0i64);
        };
        let Some(text) = text_arg(ctx, 1) else {
            return Ok(0i64);
        };
        Ok(i64::from(regex_matches_impl(&pattern, &text)))
    })?;

    conn.create_scalar_function("futileviewer_icontains", 2, FLAGS, |ctx| {
        let Some(haystack) = text_arg(ctx, 0) else {
            return Ok(0i64);
        };
        let Some(needle) = text_arg(ctx, 1) else {
            return Ok(0i64);
        };
        Ok(i64::from(icontains_impl(&haystack, &needle)))
    })?;

    conn.create_scalar_function("futileviewer_starts_with", 2, FLAGS, |ctx| {
        let Some(text) = text_arg(ctx, 0) else {
            return Ok(0i64);
        };
        let Some(prefix) = text_arg(ctx, 1) else {
            return Ok(0i64);
        };
        Ok(i64::from(text.starts_with(&prefix)))
    })?;

    conn.create_scalar_function("futileviewer_ends_with", 2, FLAGS, |ctx| {
        let Some(text) = text_arg(ctx, 0) else {
            return Ok(0i64);
        };
        let Some(suffix) = text_arg(ctx, 1) else {
            return Ok(0i64);
        };
        Ok(i64::from(text.ends_with(&suffix)))
    })?;

    conn.create_scalar_function("futileviewer_ts_ms", 2, FLAGS, |ctx| {
        let Some(cell) = cell_arg(ctx, 0) else {
            return Ok(None);
        };
        let Some(epoch_name) = text_arg(ctx, 1) else {
            return Ok(None);
        };
        let Some(epoch) = TimestampEpoch::from_name(&epoch_name) else {
            return Ok(None);
        };
        Ok(decode_timestamp(&cell, epoch, 0).map(|decoded| decoded.utc_ms))
    })?;

    conn.create_scalar_function("futileviewer_ts_ms", 3, FLAGS, |ctx| {
        let Some(cell) = cell_arg(ctx, 0) else {
            return Ok(None);
        };
        let Some(epoch_name) = text_arg(ctx, 1) else {
            return Ok(None);
        };
        let Some(epoch) = TimestampEpoch::from_name(&epoch_name) else {
            return Ok(None);
        };
        let tz_offset = match ctx.get_raw(2) {
            ValueRef::Integer(v) => i32::try_from(v).unwrap_or(0),
            _ => 0,
        };
        Ok(decode_timestamp(&cell, epoch, tz_offset).map(|decoded| decoded.utc_ms))
    })?;

    conn.create_scalar_function("futileviewer_lower", 1, FLAGS, |ctx| {
        Ok(text_arg(ctx, 0).map(|text| text.to_lowercase()))
    })?;

    conn.create_scalar_function("futileviewer_upper", 1, FLAGS, |ctx| {
        Ok(text_arg(ctx, 0).map(|text| text.to_uppercase()))
    })?;

    conn.create_scalar_function("futileviewer_int", 1, FLAGS, |ctx| {
        Ok(match ctx.get_raw(0) {
            ValueRef::Null => None,
            ValueRef::Integer(v) => Some(v),
            ValueRef::Real(v) => float_to_i64(v),
            ValueRef::Text(bytes) => {
                let text = String::from_utf8_lossy(bytes);
                text.trim().parse::<i64>().ok()
            }
            ValueRef::Blob(_) => None,
        })
    })?;

    conn.create_scalar_function("futileviewer_text", 1, FLAGS, |ctx| {
        Ok(match ctx.get_raw(0) {
            ValueRef::Null => None,
            ValueRef::Integer(v) => Some(v.to_string()),
            ValueRef::Real(v) => Some(v.to_string()),
            ValueRef::Text(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            ValueRef::Blob(_) => None,
        })
    })?;

    Ok(())
}

fn text_arg(ctx: &rusqlite::functions::Context<'_>, idx: usize) -> Option<String> {
    match ctx.get_raw(idx) {
        ValueRef::Text(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        _ => None,
    }
}

fn cell_arg(ctx: &rusqlite::functions::Context<'_>, idx: usize) -> Option<CellValue> {
    match ctx.get_raw(idx) {
        ValueRef::Null => None,
        ValueRef::Integer(v) => Some(CellValue::Int(v)),
        ValueRef::Real(v) => Some(CellValue::Float(v)),
        ValueRef::Text(bytes) => Some(CellValue::Text(String::from_utf8_lossy(bytes).into_owned())),
        ValueRef::Blob(_) => None,
    }
}

fn float_to_i64(v: f64) -> Option<i64> {
    if !v.is_finite() {
        return None;
    }
    let truncated = v.trunc();
    if (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&truncated) {
        Some(truncated as i64)
    } else {
        None
    }
}
