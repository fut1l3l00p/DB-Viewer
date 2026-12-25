//! Side-by-side forensic Diff view modal (`v0.4.0`):
//! 1. Compare two datasets/tables in the same source aligned by typed key (`rowid` or field).
//! 2. Compare a recovered WAL old frame / freeblock record against the current live row.
//!
//! Equality always operates on full typed values (`DiffValue`), never truncated
//! display previews (K-02). Duplicate keys are preserved deterministically and
//! counted explicitly rather than silently overwritten (K-03).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, RichText, ScrollArea, Stroke, Vec2};
use futileviewer_format_sqlite::RecoveredRecord;
use futileviewer_service::{CellValue, DatasetSchema, RowData};

use crate::state::FutileViewerApp;
use crate::theme::{
    STATUS_DANGER, STATUS_OK, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    Same,
    Modified,
    OnlyLeft,
    OnlyRight,
    /// Two BLOB references share length/preview (or full bytes unavailable in page snapshot).
    UncertainBlob,
    /// Type or full value cannot be determined (e.g. recovered numeric-looking string,
    /// overwritten header, or recovered long text truncated at the recovery cap).
    Uncertain,
}

/// Snapshot of two-table diff parameters bound to each async request/response (DS-04).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffTableParams {
    pub left_dataset: String,
    pub right_dataset: String,
    pub key_col: String,
}

/// Typed, non-truncated comparison value separated from display preview text (K-02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffValue {
    Null,
    Int(i64),
    FloatBits(u64),
    Text(String),
    BlobRef {
        id: String,
        len: u64,
        preview_hex: String,
    },
}

impl DiffValue {
    pub fn from_cell(cell: &CellValue) -> Self {
        match cell {
            CellValue::Null => Self::Null,
            CellValue::Int(i) => Self::Int(*i),
            CellValue::Float(f) => Self::FloatBits(f.to_bits()),
            CellValue::Text(s) => Self::Text(s.clone()),
            CellValue::BlobRef {
                id,
                len,
                preview_hex,
            } => Self::BlobRef {
                id: id.0.clone(),
                len: *len,
                preview_hex: preview_hex.clone(),
            },
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::Null => "NULL".to_string(),
            Self::Int(i) => i.to_string(),
            Self::FloatBits(bits) => format!("{}", f64::from_bits(*bits)),
            Self::Text(s) => {
                if s.chars().count() > 140 {
                    let preview: String = s.chars().take(140).collect();
                    format!("{preview}… ({} 字符)", s.chars().count())
                } else {
                    s.clone()
                }
            }
            Self::BlobRef {
                len, preview_hex, ..
            } => format!("BLOB({len} B: {preview_hex})"),
        }
    }

    /// Compare two typed values without relying on truncated previews.
    /// Returns `DiffKind::UncertainBlob` when two distinct `BlobRef`s have matching
    /// length and preview prefix because raw tail bytes were not fetched in the snapshot.
    pub fn compare_opt(left: Option<&Self>, right: Option<&Self>) -> DiffKind {
        match (left, right) {
            (None, None) => DiffKind::Same,
            (Some(_), None) => DiffKind::OnlyLeft,
            (None, Some(_)) => DiffKind::OnlyRight,
            (
                Some(Self::BlobRef {
                    id: id_l,
                    len: len_l,
                    preview_hex: pre_l,
                }),
                Some(Self::BlobRef {
                    id: id_r,
                    len: len_r,
                    preview_hex: pre_r,
                }),
            ) => {
                if id_l == id_r {
                    DiffKind::Same
                } else if len_l != len_r || pre_l != pre_r {
                    DiffKind::Modified
                } else {
                    DiffKind::UncertainBlob
                }
            }
            (Some(a), Some(b)) => {
                if a == b {
                    DiffKind::Same
                } else {
                    DiffKind::Modified
                }
            }
        }
    }
}

/// Typed alignment key preserving value type so `1` (int), `"1"` (text), and `NULL`
/// never collide (K-03).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffKey {
    RowId(i64),
    Null,
    Int(i64),
    FloatBits(u64),
    Text(String),
    BlobRef {
        len: u64,
        preview_hex: String,
        id: String,
    },
    MissingColumn,
}

impl DiffKey {
    pub fn display(&self) -> String {
        match self {
            Self::RowId(r) => format!("rowid:{r}"),
            Self::Null => "NULL".to_string(),
            Self::Int(i) => format!("int:{i}"),
            Self::FloatBits(bits) => format!("float:{}", f64::from_bits(*bits)),
            Self::Text(s) => format!("text:{s}"),
            Self::BlobRef {
                len, preview_hex, ..
            } => format!("blob({len}B):{preview_hex}"),
            Self::MissingColumn => "<缺少对齐键列>".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffFieldChange {
    pub field: String,
    pub left: Option<String>,
    pub right: Option<String>,
    pub kind: DiffKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffRowEntry {
    pub key: String,
    pub kind: DiffKind,
    pub fields: Vec<DiffFieldChange>,
}

/// Complete table diff result including duplicate/missing key diagnostics (K-03).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableDiffReport {
    pub entries: Vec<DiffRowEntry>,
    pub duplicate_left_keys: usize,
    pub duplicate_right_keys: usize,
    pub missing_key_rows: usize,
}

/// Identity tuple binding a `RecordDiffLiveLoaded` result back to the exact
/// recovery record the user clicked (K-04).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRecordIdentity {
    pub page_number: u32,
    pub file_offset: u64,
    pub wal_frame_index: Option<u32>,
    pub table_name: Option<String>,
    pub rowid: i64,
}

impl RecoveryRecordIdentity {
    pub fn from_record(rec: &RecoveredRecord) -> Self {
        Self {
            page_number: rec.page_number,
            file_offset: rec.file_offset,
            wal_frame_index: rec.wal_frame_index,
            table_name: rec.table_name.clone(),
            rowid: rec.rowid,
        }
    }
}

fn extract_typed_key(schema: &DatasetSchema, row: &RowData, key_col: &str) -> (DiffKey, bool) {
    if key_col.is_empty() || key_col.eq_ignore_ascii_case("rowid") {
        return match row.rowid {
            Some(rid) => (DiffKey::RowId(rid), false),
            None => (DiffKey::MissingColumn, true),
        };
    }
    let Some(pos) = schema
        .fields
        .iter()
        .position(|f| f.name.eq_ignore_ascii_case(key_col))
    else {
        return (DiffKey::MissingColumn, true);
    };
    let Some(cell) = row.values.get(pos) else {
        return (DiffKey::Null, true);
    };
    match cell {
        CellValue::Null => (DiffKey::Null, true),
        CellValue::Int(i) => (DiffKey::Int(*i), false),
        CellValue::Float(f) => (DiffKey::FloatBits(f.to_bits()), false),
        CellValue::Text(s) => (DiffKey::Text(s.clone()), false),
        CellValue::BlobRef {
            id,
            len,
            preview_hex,
        } => (
            DiffKey::BlobRef {
                len: *len,
                preview_hex: preview_hex.clone(),
                id: id.0.clone(),
            },
            false,
        ),
    }
}

fn row_to_typed_map(schema: &DatasetSchema, row: &RowData) -> BTreeMap<String, DiffValue> {
    let mut map = BTreeMap::new();
    for (idx, field) in schema.fields.iter().enumerate() {
        let val = row
            .values
            .get(idx)
            .map(DiffValue::from_cell)
            .unwrap_or(DiffValue::Null);
        map.insert(field.name.clone(), val);
    }
    map
}

/// Compute aligned side-by-side field diffs between two dataset snapshots while
/// strictly conserving all rows and comparing full typed values (K-02 / K-03).
pub fn compute_table_diff_report(
    left_schema: &DatasetSchema,
    left_rows: &[RowData],
    right_schema: &DatasetSchema,
    right_rows: &[RowData],
    key_col: &str,
) -> TableDiffReport {
    let mut left_map: BTreeMap<DiffKey, Vec<BTreeMap<String, DiffValue>>> = BTreeMap::new();
    let mut right_map: BTreeMap<DiffKey, Vec<BTreeMap<String, DiffValue>>> = BTreeMap::new();
    let mut duplicate_left_keys = 0usize;
    let mut duplicate_right_keys = 0usize;
    let mut missing_key_rows = 0usize;

    for row in left_rows {
        let (key, missing) = extract_typed_key(left_schema, row, key_col);
        if missing {
            missing_key_rows += 1;
        }
        let bucket = left_map.entry(key).or_default();
        if !bucket.is_empty() {
            duplicate_left_keys += 1;
        }
        bucket.push(row_to_typed_map(left_schema, row));
    }
    for row in right_rows {
        let (key, missing) = extract_typed_key(right_schema, row, key_col);
        if missing {
            missing_key_rows += 1;
        }
        let bucket = right_map.entry(key).or_default();
        if !bucket.is_empty() {
            duplicate_right_keys += 1;
        }
        bucket.push(row_to_typed_map(right_schema, row));
    }

    let mut all_keys: BTreeSet<DiffKey> = BTreeSet::new();
    all_keys.extend(left_map.keys().cloned());
    all_keys.extend(right_map.keys().cloned());

    let mut entries = Vec::new();
    for key in all_keys {
        let left_bucket = left_map.remove(&key).unwrap_or_default();
        let right_bucket = right_map.remove(&key).unwrap_or_default();
        let max_len = left_bucket.len().max(right_bucket.len());
        let has_dups = max_len > 1;
        for occ in 0..max_len {
            let display_key = if has_dups {
                format!("{} [#{occ}]", key.display())
            } else {
                key.display()
            };
            match (left_bucket.get(occ), right_bucket.get(occ)) {
                (Some(l), Some(r)) => {
                    let mut cols: BTreeSet<String> = BTreeSet::new();
                    cols.extend(l.keys().cloned());
                    cols.extend(r.keys().cloned());
                    let mut fields = Vec::with_capacity(cols.len());
                    let mut row_kind = DiffKind::Same;
                    for col in cols {
                        let lv = l.get(&col);
                        let rv = r.get(&col);
                        let fkind = DiffValue::compare_opt(lv, rv);
                        match fkind {
                            DiffKind::Modified | DiffKind::OnlyLeft | DiffKind::OnlyRight => {
                                row_kind = DiffKind::Modified;
                            }
                            DiffKind::UncertainBlob
                                if matches!(row_kind, DiffKind::Same | DiffKind::Uncertain) =>
                            {
                                row_kind = DiffKind::UncertainBlob;
                            }
                            DiffKind::Uncertain if row_kind == DiffKind::Same => {
                                row_kind = DiffKind::Uncertain;
                            }
                            _ => {}
                        }
                        fields.push(DiffFieldChange {
                            field: col,
                            left: lv.map(DiffValue::display),
                            right: rv.map(DiffValue::display),
                            kind: fkind,
                        });
                    }
                    entries.push(DiffRowEntry {
                        key: display_key,
                        kind: row_kind,
                        fields,
                    });
                }
                (Some(l), None) => {
                    let fields = l
                        .iter()
                        .map(|(col, v)| DiffFieldChange {
                            field: col.clone(),
                            left: Some(v.display()),
                            right: None,
                            kind: DiffKind::OnlyLeft,
                        })
                        .collect();
                    entries.push(DiffRowEntry {
                        key: display_key,
                        kind: DiffKind::OnlyLeft,
                        fields,
                    });
                }
                (None, Some(r)) => {
                    let fields = r
                        .iter()
                        .map(|(col, v)| DiffFieldChange {
                            field: col.clone(),
                            left: None,
                            right: Some(v.display()),
                            kind: DiffKind::OnlyRight,
                        })
                        .collect();
                    entries.push(DiffRowEntry {
                        key: display_key,
                        kind: DiffKind::OnlyRight,
                        fields,
                    });
                }
                (None, None) => {}
            }
        }
    }

    TableDiffReport {
        entries,
        duplicate_left_keys,
        duplicate_right_keys,
        missing_key_rows,
    }
}

#[cfg(test)]
pub fn compute_table_diff(
    left_schema: &DatasetSchema,
    left_rows: &[RowData],
    right_schema: &DatasetSchema,
    right_rows: &[RowData],
    key_col: &str,
) -> Vec<DiffRowEntry> {
    compute_table_diff_report(left_schema, left_rows, right_schema, right_rows, key_col).entries
}

const RECOVERED_TEXT_TRUNCATE_CHARS: usize = 8192;

/// Parsed interpretation of a recovered record field. The recovery crate currently
/// exposes fields as strings only, so all numeric-looking strings are treated as
/// type-ambiguous and are never silently reported as identical to a typed live value.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RecoveredFieldValue {
    Null,
    Blob {
        declared_len: u64,
        preview_hex: String,
    },
    AmbiguousNumeric(String),
    Text {
        text: String,
        possibly_truncated: bool,
    },
    Uncertain,
}

fn hex_byte_len(hex: &str) -> Option<usize> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.len() / 2)
}

fn parse_recovered_field_value(raw: &str) -> RecoveredFieldValue {
    if raw == "NULL" {
        return RecoveredFieldValue::Null;
    }
    if raw == "[overflow]" || raw == "<overwritten>" {
        return RecoveredFieldValue::Uncertain;
    }
    if raw.starts_with("0x") && raw.contains("header overwritten") {
        // N-38: raw 8-byte payload without header serial type could be REAL/INT/BLOB.
        return RecoveredFieldValue::Uncertain;
    }
    if raw.starts_with("BLOB(") {
        let parsed_blob = raw
            .strip_prefix("BLOB(")
            .and_then(|rest| rest.split_once(" bytes): "))
            .and_then(|(len_txt, hex)| {
                let declared_len = len_txt.parse::<u64>().ok()?;
                hex_byte_len(hex)?;
                Some((declared_len, hex.to_string()))
            });
        if let Some((declared_len, preview_hex)) = parsed_blob {
            return RecoveredFieldValue::Blob {
                declared_len,
                preview_hex,
            };
        }
        return RecoveredFieldValue::Uncertain;
    }
    if raw.parse::<i64>().is_ok() || raw.parse::<f64>().map(|v| v.is_finite()).unwrap_or(false) {
        return RecoveredFieldValue::AmbiguousNumeric(raw.to_string());
    }
    RecoveredFieldValue::Text {
        text: raw.to_string(),
        possibly_truncated: raw.chars().count() >= RECOVERED_TEXT_TRUNCATE_CHARS,
    }
}

fn compare_live_vs_recovered(live: &DiffValue, rec: &RecoveredFieldValue) -> DiffKind {
    if matches!(rec, RecoveredFieldValue::Uncertain) {
        return DiffKind::Uncertain;
    }
    match rec {
        RecoveredFieldValue::Uncertain => DiffKind::Uncertain,
        RecoveredFieldValue::Null => match live {
            // Recovered text `"NULL"` is indistinguishable from SQL NULL in the
            // current string-only recovery DTO, so never claim certainty.
            DiffValue::Null => DiffKind::Uncertain,
            DiffValue::Text(s) if s == "NULL" => DiffKind::Uncertain,
            _ => DiffKind::Modified,
        },
        RecoveredFieldValue::Blob {
            declared_len,
            preview_hex: rec_hex,
        } => match live {
            DiffValue::BlobRef {
                len,
                preview_hex: live_hex,
                ..
            } => {
                if *len != *declared_len {
                    return DiffKind::Modified;
                }
                let Some(live_known) = hex_byte_len(live_hex) else {
                    return DiffKind::UncertainBlob;
                };
                let rec_known = hex_byte_len(rec_hex).unwrap_or(0);
                let common = live_known.min(rec_known);
                if common > 0 {
                    let l = &live_hex[..common * 2];
                    let r = &rec_hex[..common * 2];
                    if !l.eq_ignore_ascii_case(r) {
                        return DiffKind::Modified;
                    }
                }
                if live_known < *len as usize || rec_known < *declared_len as usize {
                    DiffKind::UncertainBlob
                } else {
                    DiffKind::Same
                }
            }
            _ => DiffKind::Modified,
        },
        RecoveredFieldValue::AmbiguousNumeric(raw) => match live {
            DiffValue::Int(i) => {
                if raw.parse::<i64>().ok() == Some(*i) {
                    DiffKind::Uncertain
                } else {
                    DiffKind::Modified
                }
            }
            DiffValue::FloatBits(bits) => match raw.parse::<f64>() {
                Ok(v) if v.is_finite() && v.to_bits() == *bits => DiffKind::Uncertain,
                _ => DiffKind::Modified,
            },
            DiffValue::Text(s) if s == raw => DiffKind::Uncertain,
            _ => DiffKind::Modified,
        },
        RecoveredFieldValue::Text {
            text,
            possibly_truncated,
        } => match live {
            DiffValue::Text(s) => {
                if *possibly_truncated {
                    if s.starts_with(text) {
                        DiffKind::Uncertain
                    } else {
                        DiffKind::Modified
                    }
                } else if s == text {
                    DiffKind::Same
                } else {
                    DiffKind::Modified
                }
            }
            _ => DiffKind::Modified,
        },
    }
}

/// Compare a live SQLite row `(field_name, full_typed_value)` against a recovered WAL/freeblock record.
pub fn compute_record_diff(
    live_fields: &[(String, DiffValue)],
    recovered: &RecoveredRecord,
) -> Vec<DiffFieldChange> {
    let mut live_map: BTreeMap<String, DiffValue> = BTreeMap::new();
    for (k, v) in live_fields {
        live_map.insert(k.clone(), v.clone());
    }
    let mut rec_map: BTreeMap<String, (String, RecoveredFieldValue)> = BTreeMap::new();
    for f in &recovered.fields {
        let parsed = parse_recovered_field_value(&f.value);
        rec_map.insert(f.name.clone(), (f.value.clone(), parsed));
    }
    let mut cols: BTreeSet<String> = BTreeSet::new();
    cols.extend(live_map.keys().cloned());
    cols.extend(rec_map.keys().cloned());

    cols.into_iter()
        .map(|col| {
            let lv = live_map.get(&col);
            let rv = rec_map.get(&col);
            let kind = match (lv, rv) {
                (Some(l), Some((_, r))) => compare_live_vs_recovered(l, r),
                (Some(_), None) => DiffKind::OnlyLeft,
                (None, Some(_)) => DiffKind::OnlyRight,
                (None, None) => DiffKind::Same,
            };
            DiffFieldChange {
                field: col,
                left: lv.map(DiffValue::display),
                right: rv.map(|(raw, _)| raw.clone()),
                kind,
            }
        })
        .collect()
}

fn diff_badge(kind: DiffKind) -> (&'static str, Color32, Color32) {
    match kind {
        DiffKind::Same => (
            "一致",
            TEXT_MUTED,
            Color32::from_rgba_unmultiplied(241, 245, 249, 220),
        ),
        DiffKind::Modified => (
            "修改",
            Color32::from_rgb(146, 64, 14),
            Color32::from_rgba_unmultiplied(254, 243, 199, 235),
        ),
        DiffKind::OnlyLeft => (
            "仅左侧",
            STATUS_DANGER,
            Color32::from_rgba_unmultiplied(254, 226, 226, 235),
        ),
        DiffKind::OnlyRight => (
            "仅右侧",
            STATUS_OK,
            Color32::from_rgba_unmultiplied(220, 252, 231, 235),
        ),
        DiffKind::UncertainBlob => (
            "BLOB待核",
            STATUS_WARN,
            Color32::from_rgba_unmultiplied(254, 249, 195, 235),
        ),
        DiffKind::Uncertain => (
            "待核",
            STATUS_WARN,
            Color32::from_rgba_unmultiplied(254, 249, 195, 235),
        ),
    }
}

pub fn render_diff_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    if app.active_source_id.is_none() {
        ui.label(RichText::new("请先打开一个证据源后再使用差异对比视图。").color(TEXT_SECONDARY));
        return;
    }

    let prev_mode = app.diff_mode;
    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(&mut app.diff_mode, 0, "同库两表对比");
        ui.selectable_value(&mut app.diff_mode, 1, "主库 vs WAL/恢复记录");
        ui.separator();
        ui.checkbox(&mut app.diff_only_changes, "仅显示差异项");
        if app.diff_loading {
            ui.spinner();
        }
    });
    if app.diff_mode != prev_mode {
        app.invalidate_diff_state();
    }
    ui.add_space(6.0);

    if app.diff_mode == 0 {
        render_two_table_diff(ctx, ui, app);
    } else {
        render_live_vs_recovered_diff(ctx, ui, app);
    }
}

fn render_two_table_diff(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let ds_names: Vec<String> = app.datasets.iter().map(|d| d.id.0.clone()).collect();
    if app.diff_left_dataset.is_empty() {
        if let Some(active) = app.active_dataset_id.as_ref() {
            app.diff_left_dataset = active.0.clone();
        } else if let Some(first) = ds_names.first() {
            app.diff_left_dataset = first.clone();
        }
    }
    if app.diff_right_dataset.is_empty() {
        if let Some(second) = ds_names.iter().find(|n| *n != &app.diff_left_dataset) {
            app.diff_right_dataset = second.clone();
        } else if let Some(first) = ds_names.first() {
            app.diff_right_dataset = first.clone();
        }
    }

    let mut left_sel = app.diff_left_dataset.clone();
    let mut right_sel = app.diff_right_dataset.clone();
    let mut key_sel = app.diff_key_col.clone();

    let mut run_diff = false;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("左表:").small().color(TEXT_MUTED));
        egui::ComboBox::from_id_salt("diff_left_ds")
            .selected_text(if left_sel.is_empty() {
                "选择左表"
            } else {
                &left_sel
            })
            .width(150.0)
            .show_ui(ui, |ui| {
                for name in &ds_names {
                    ui.selectable_value(&mut left_sel, name.clone(), name);
                }
            });
        ui.label(RichText::new("右表:").small().color(TEXT_MUTED));
        egui::ComboBox::from_id_salt("diff_right_ds")
            .selected_text(if right_sel.is_empty() {
                "选择右表"
            } else {
                &right_sel
            })
            .width(150.0)
            .show_ui(ui, |ui| {
                for name in &ds_names {
                    ui.selectable_value(&mut right_sel, name.clone(), name);
                }
            });
        ui.label(RichText::new("对齐键:").small().color(TEXT_MUTED));
        ui.add(
            egui::TextEdit::singleline(&mut key_sel)
                .hint_text("rowid")
                .desired_width(100.0),
        );
        let can_run = !app.diff_loading && !left_sel.is_empty() && !right_sel.is_empty();
        if ui
            .add_enabled(can_run, egui::Button::new("执行对比（前 500 行）"))
            .clicked()
        {
            run_diff = true;
        }
    });

    // DS-04: Any parameter change immediately invalidates old diff results (and
    // prevents launching a new request in the same frame with stale selection).
    if left_sel != app.diff_left_dataset
        || right_sel != app.diff_right_dataset
        || key_sel != app.diff_key_col
    {
        app.update_diff_table_params(left_sel, right_sel, key_sel);
        run_diff = false;
    }

    if run_diff {
        app.run_table_diff(ctx);
    }

    if app.diff_table_entries.is_empty() {
        ui.add_space(10.0);
        ui.label(
            RichText::new("选择两张表与对齐键（默认 rowid）后点击「执行对比」。对比读取前 500 行完整类型化快照。")
                .small()
                .color(TEXT_MUTED),
        );
        return;
    }

    let modified = app
        .diff_table_entries
        .iter()
        .filter(|e| e.kind == DiffKind::Modified)
        .count();
    let uncertain = app
        .diff_table_entries
        .iter()
        .filter(|e| e.kind == DiffKind::UncertainBlob || e.kind == DiffKind::Uncertain)
        .count();
    let only_l = app
        .diff_table_entries
        .iter()
        .filter(|e| e.kind == DiffKind::OnlyLeft)
        .count();
    let only_r = app
        .diff_table_entries
        .iter()
        .filter(|e| e.kind == DiffKind::OnlyRight)
        .count();
    let same = app
        .diff_table_entries
        .iter()
        .filter(|e| e.kind == DiffKind::Same)
        .count();
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!(
                "修改 {modified} · 仅左 {only_l} · 仅右 {only_r} · 待核 {uncertain} · 一致 {same}"
            ))
            .small()
            .color(TEXT_SECONDARY),
        );
    });
    if app.diff_table_warnings.0 > 0
        || app.diff_table_warnings.1 > 0
        || app.diff_table_warnings.2 > 0
    {
        ui.label(
            RichText::new(format!(
                "⚠ 键诊断：左表重复键 {} 条，右表重复键 {} 条，缺失/NULL 键 {} 条（已按序号保留未丢弃）",
                app.diff_table_warnings.0, app.diff_table_warnings.1, app.diff_table_warnings.2
            ))
            .small()
            .color(STATUS_WARN),
        );
    }
    if app.diff_table_has_more.0 || app.diff_table_has_more.1 {
        ui.label(
            RichText::new(format!(
                "⚠ 截断提示：仅比较了前 500 行（{} 存在更多未加载行），结果可能不完整",
                match (app.diff_table_has_more.0, app.diff_table_has_more.1) {
                    (true, true) => "左右表均",
                    (true, false) => "左表",
                    _ => "右表",
                }
            ))
            .small()
            .color(STATUS_WARN),
        );
    }
    ui.add_space(4.0);

    ScrollArea::vertical()
        .id_salt("diff_two_table_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for entry in &app.diff_table_entries {
                if app.diff_only_changes && entry.kind == DiffKind::Same {
                    continue;
                }
                let (tag, fg, bg) = diff_badge(entry.kind);
                egui::Frame::new()
                    .fill(bg)
                    .stroke(Stroke::new(1.0, app.theme.hairline()))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(tag).small().strong().color(fg));
                            ui.label(
                                RichText::new(&entry.key)
                                    .small()
                                    .monospace()
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                        });
                        for f in &entry.fields {
                            if app.diff_only_changes && f.kind == DiffKind::Same {
                                continue;
                            }
                            let (_, f_fg, _) = diff_badge(f.kind);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(6.0, 2.0);
                                ui.label(
                                    RichText::new(format!("{}:", f.field))
                                        .small()
                                        .monospace()
                                        .color(f_fg),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "L={}",
                                        f.left.as_deref().unwrap_or("—")
                                    ))
                                    .small()
                                    .monospace()
                                    .color(
                                        if f.kind == DiffKind::Modified
                                            || f.kind == DiffKind::OnlyLeft
                                        {
                                            STATUS_DANGER
                                        } else {
                                            TEXT_SECONDARY
                                        },
                                    ),
                                );
                                ui.label(RichText::new("⇄").small().color(TEXT_MUTED));
                                ui.label(
                                    RichText::new(format!(
                                        "R={}",
                                        f.right.as_deref().unwrap_or("—")
                                    ))
                                    .small()
                                    .monospace()
                                    .color(
                                        if f.kind == DiffKind::Modified
                                            || f.kind == DiffKind::OnlyRight
                                        {
                                            STATUS_OK
                                        } else {
                                            TEXT_SECONDARY
                                        },
                                    ),
                                );
                            });
                        }
                    });
                ui.add_space(4.0);
            }
        });
}

fn render_live_vs_recovered_diff(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    app: &mut FutileViewerApp,
) {
    // Borrow the Arc-wrapped report (never deep-clone all records every frame).
    let report = app.recovery_report.as_ref().map(Arc::clone);
    let records: &[RecoveredRecord] = report.as_ref().map(|r| r.records.as_slice()).unwrap_or(&[]);
    if records.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("当前尚无已扫描的结构化恢复记录（WAL 旧帧 / Freeblock）。")
                    .small()
                    .color(TEXT_SECONDARY),
            );
            if ui
                .add_enabled(!app.recovering, egui::Button::new("立即扫描恢复记录"))
                .clicked()
            {
                app.run_recovery(ctx);
            }
            if app.recovering {
                ui.spinner();
                if ui.button("取消扫描").clicked() {
                    app.cancel_recovery();
                }
            }
        });
        return;
    }

    let mut compare_idx: Option<usize> = None;
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!(
                "已载入 {} 条恢复记录，选择一条与当前主库同 rowid 行并排对比：",
                records.len()
            ))
            .small()
            .color(TEXT_MUTED),
        );
        if app.recovering {
            ui.spinner();
            if ui.button("取消扫描").clicked() {
                app.cancel_recovery();
            }
        }
    });
    ui.add_space(4.0);

    ScrollArea::vertical()
        .id_salt("diff_rec_list_scroll")
        .max_height(150.0)
        .show(ui, |ui| {
            for (idx, rec) in records.iter().enumerate() {
                let selected = app.diff_selected_rec_idx == Some(idx);
                let src_tag = if let Some(wf) = rec.wal_frame_index {
                    format!("WAL帧#{wf}")
                } else {
                    rec.region_kind.clone()
                };
                let label = format!(
                    "{src_tag} · {} · rowid={} · 页#{} (0x{:X})",
                    rec.table_name.as_deref().unwrap_or("未知表"),
                    rec.rowid,
                    rec.page_number,
                    rec.file_offset
                );
                if ui.selectable_label(selected, label).clicked() {
                    compare_idx = Some(idx);
                }
            }
        });

    if let Some(idx) = compare_idx {
        app.diff_selected_rec_idx = Some(idx);
        app.load_record_diff_live(ctx, &records[idx]);
    }

    ui.add_space(6.0);
    if let Some(ref err) = app.diff_record_error {
        ui.label(RichText::new(err).small().color(STATUS_WARN));
    }

    let Some(sel_idx) = app.diff_selected_rec_idx else {
        return;
    };
    let Some(rec) = records.get(sel_idx) else {
        return;
    };
    // GLM-02: verify the selected record identity still matches the current report;
    // a replaced report must never pair an old live row with a different record.
    let current_identity = RecoveryRecordIdentity::from_record(rec);
    if app
        .diff_selected_rec_identity
        .as_ref()
        .is_some_and(|id| id != &current_identity)
    {
        app.diff_record_live.clear();
        app.diff_record_error = Some("恢复记录已变化，请重新选择恢复记录进行对比".to_string());
        app.diff_selected_rec_identity = None;
    }
    let changes = compute_record_diff(&app.diff_record_live, rec);
    let has_live = !app.diff_record_live.is_empty();
    ui.label(
        RichText::new(if has_live {
            "主库现存行 (L) vs 恢复记录 (R)"
        } else {
            "未查到现存行（可能已物理删除），仅展示恢复记录 (R)"
        })
        .small()
        .strong()
        .color(TEXT_PRIMARY),
    );
    ui.add_space(4.0);
    ScrollArea::vertical()
        .id_salt("diff_rec_fields_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for f in &changes {
                if app.diff_only_changes && f.kind == DiffKind::Same {
                    continue;
                }
                let (tag, fg, bg) = diff_badge(f.kind);
                egui::Frame::new()
                    .fill(bg)
                    .stroke(Stroke::new(1.0, app.theme.hairline()))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(8, 4))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(tag).small().strong().color(fg));
                            ui.label(
                                RichText::new(&f.field)
                                    .small()
                                    .monospace()
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new(format!("现存={}", f.left.as_deref().unwrap_or("—")))
                                    .small()
                                    .monospace()
                                    .color(TEXT_SECONDARY),
                            );
                            ui.label(RichText::new("⇄").small().color(TEXT_MUTED));
                            ui.label(
                                RichText::new(format!(
                                    "恢复={}",
                                    f.right.as_deref().unwrap_or("—")
                                ))
                                .small()
                                .monospace()
                                .color(
                                    if f.kind == DiffKind::Modified {
                                        STATUS_WARN
                                    } else {
                                        TEXT_PRIMARY
                                    },
                                ),
                            );
                        });
                    });
                ui.add_space(3.0);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use futileviewer_format_sqlite::RecoveredRecordField;
    use futileviewer_service::{BlobRefId, DatasetId, FieldSchema, SourceId};

    fn make_schema(table: &str, cols: &[&str]) -> DatasetSchema {
        DatasetSchema {
            source_id: SourceId::new("s1"),
            dataset_id: DatasetId::new(table),
            fields: cols
                .iter()
                .map(|c| FieldSchema {
                    name: (*c).to_string(),
                    declared_type: "TEXT".to_string(),
                    storage_affinity: "TEXT".to_string(),
                    semantic: None,
                    pushdown: true,
                })
                .collect(),
            rowid_column: Some("rowid".to_string()),
            primary_key: vec![],
        }
    }

    #[test]
    fn v04_table_diff_detects_modified_only_left_only_right_and_same() {
        let s_left = make_schema("t_a", &["name", "val"]);
        let s_right = make_schema("t_b", &["name", "val"]);
        let left = vec![
            RowData {
                rowid: Some(1),
                values: vec![CellValue::Text("a".into()), CellValue::Int(10)],
            },
            RowData {
                rowid: Some(2),
                values: vec![CellValue::Text("b".into()), CellValue::Int(20)],
            },
            RowData {
                rowid: Some(3),
                values: vec![CellValue::Text("c".into()), CellValue::Int(30)],
            },
        ];
        let right = vec![
            RowData {
                rowid: Some(1),
                values: vec![CellValue::Text("a".into()), CellValue::Int(10)],
            },
            RowData {
                rowid: Some(2),
                values: vec![CellValue::Text("b".into()), CellValue::Int(99)],
            },
            RowData {
                rowid: Some(4),
                values: vec![CellValue::Text("d".into()), CellValue::Int(40)],
            },
        ];
        let diff = compute_table_diff(&s_left, &left, &s_right, &right, "rowid");
        assert_eq!(diff.len(), 4);
        assert_eq!(diff[0].kind, DiffKind::Same);
        assert_eq!(diff[1].kind, DiffKind::Modified);
        assert!(diff[1]
            .fields
            .iter()
            .any(|f| f.field == "val" && f.kind == DiffKind::Modified));
        assert_eq!(diff[2].kind, DiffKind::OnlyLeft);
        assert_eq!(diff[3].kind, DiffKind::OnlyRight);
    }

    #[test]
    fn k02_diff_detects_changes_past_140_chars_and_flags_same_prefix_blobs() {
        let s = make_schema("t", &["body", "raw"]);
        let prefix = "x".repeat(160);
        let left = vec![RowData {
            rowid: Some(1),
            values: vec![
                CellValue::Text(format!("{prefix}AAA")),
                CellValue::BlobRef {
                    id: BlobRefId::new("s1::1"),
                    len: 64,
                    preview_hex: "deadbeef".to_string(),
                },
            ],
        }];
        let right = vec![RowData {
            rowid: Some(1),
            values: vec![
                CellValue::Text(format!("{prefix}BBB")),
                CellValue::BlobRef {
                    id: BlobRefId::new("s1::2"),
                    len: 64,
                    preview_hex: "deadbeef".to_string(),
                },
            ],
        }];
        let rep = compute_table_diff_report(&s, &left, &s, &right, "rowid");
        assert_eq!(rep.entries.len(), 1);
        assert_eq!(rep.entries[0].kind, DiffKind::Modified);
        assert_eq!(
            rep.entries[0]
                .fields
                .iter()
                .find(|f| f.field == "body")
                .unwrap()
                .kind,
            DiffKind::Modified
        );
        assert_eq!(
            rep.entries[0]
                .fields
                .iter()
                .find(|f| f.field == "raw")
                .unwrap()
                .kind,
            DiffKind::UncertainBlob
        );
    }

    #[test]
    fn k03_diff_preserves_duplicate_keys_and_separates_typed_keys() {
        let s = make_schema("t", &["k", "v"]);
        let left = vec![
            RowData {
                rowid: Some(1),
                values: vec![CellValue::Int(1), CellValue::Text("int-a".into())],
            },
            RowData {
                rowid: Some(2),
                values: vec![CellValue::Int(1), CellValue::Text("int-b".into())],
            },
            RowData {
                rowid: Some(3),
                values: vec![
                    CellValue::Text("1".into()),
                    CellValue::Text("text-1".into()),
                ],
            },
        ];
        let right = vec![RowData {
            rowid: Some(1),
            values: vec![CellValue::Int(1), CellValue::Text("int-a".into())],
        }];
        let rep = compute_table_diff_report(&s, &left, &s, &right, "k");
        assert_eq!(rep.duplicate_left_keys, 1);
        assert_eq!(rep.duplicate_right_keys, 0);
        // All 3 left rows preserved (no silent overwrite of duplicate or int/text collision!).
        assert_eq!(rep.entries.len(), 3);
        assert_eq!(
            rep.entries
                .iter()
                .filter(|e| e.kind == DiffKind::Same)
                .count(),
            1
        );
        assert_eq!(
            rep.entries
                .iter()
                .filter(|e| e.kind == DiffKind::OnlyLeft)
                .count(),
            2
        );
    }

    #[test]
    fn v04_record_diff_compares_live_and_wal_old_frame() {
        let live = vec![
            ("msg".to_string(), DiffValue::Text("edited".to_string())),
            ("ts".to_string(), DiffValue::Int(100)),
        ];
        let rec = RecoveredRecord {
            page_number: 5,
            wal_frame_index: Some(2),
            file_offset: 4096,
            table_name: Some("notes".to_string()),
            rowid: 1,
            region_kind: "WalOldFrame".to_string(),
            fields: vec![
                RecoveredRecordField {
                    name: "msg".to_string(),
                    value: "original".to_string(),
                },
                RecoveredRecordField {
                    name: "ts".to_string(),
                    value: "100".to_string(),
                },
            ],
        };
        let changes = compute_record_diff(&live, &rec);
        assert_eq!(changes.len(), 2);
        let msg = changes.iter().find(|c| c.field == "msg").unwrap();
        assert_eq!(msg.kind, DiffKind::Modified);
        assert_eq!(msg.left.as_deref(), Some("edited"));
        assert_eq!(msg.right.as_deref(), Some("original"));
        let ts = changes.iter().find(|c| c.field == "ts").unwrap();
        // Recovery DTO carries strings only: a numeric-looking string is
        // type-ambiguous (Int vs Real vs Text) and must never silently be Same.
        assert_eq!(ts.kind, DiffKind::Uncertain);
    }

    fn recovered_with_fields(fields: &[(&str, &str)]) -> RecoveredRecord {
        RecoveredRecord {
            page_number: 5,
            wal_frame_index: Some(2),
            file_offset: 4096,
            table_name: Some("notes".to_string()),
            rowid: 1,
            region_kind: "WalOldFrame".to_string(),
            fields: fields
                .iter()
                .map(|(name, value)| RecoveredRecordField {
                    name: (*name).to_string(),
                    value: (*value).to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn ds03_record_diff_never_marks_int_text_type_change_as_same() {
        let rec = recovered_with_fields(&[("v", "100")]);
        // Live Text "100" vs recovered numeric-looking "100" must not be Same.
        let live_text = vec![("v".to_string(), DiffValue::Text("100".to_string()))];
        let c_text = compute_record_diff(&live_text, &rec);
        assert_eq!(c_text[0].kind, DiffKind::Uncertain);

        // Live Int 100 vs recovered "100" is also type-ambiguous (could be text).
        let live_int = vec![("v".to_string(), DiffValue::Int(100))];
        let c_int = compute_record_diff(&live_int, &rec);
        assert_eq!(c_int[0].kind, DiffKind::Uncertain);

        // Definite cross-type mismatch: live Int vs recovered non-numeric text.
        let rec_word = recovered_with_fields(&[("v", "one-hundred")]);
        let c_mismatch = compute_record_diff(&live_int, &rec_word);
        assert_eq!(c_mismatch[0].kind, DiffKind::Modified);

        // Definite equal text (non-numeric, not truncated) is Same.
        let live_word = vec![("v".to_string(), DiffValue::Text("hello".to_string()))];
        let rec_hello = recovered_with_fields(&[("v", "hello")]);
        let c_same = compute_record_diff(&live_word, &rec_hello);
        assert_eq!(c_same[0].kind, DiffKind::Same);
    }

    #[test]
    fn ds03_record_diff_long_text_truncation_is_uncertain_not_modified_or_same() {
        let truncated = "x".repeat(8192);
        let rec = recovered_with_fields(&[("body", truncated.as_str())]);
        // Live text extends the recovered prefix: unknown tail => Uncertain.
        let live_longer = vec![(
            "body".to_string(),
            DiffValue::Text(format!("{truncated}TAIL")),
        )];
        let c1 = compute_record_diff(&live_longer, &rec);
        assert_eq!(c1[0].kind, DiffKind::Uncertain);

        // Live text of the same 8192-char prefix could equal or be truncated => Uncertain.
        let live_exact = vec![("body".to_string(), DiffValue::Text(truncated.clone()))];
        let c2 = compute_record_diff(&live_exact, &rec);
        assert_eq!(c2[0].kind, DiffKind::Uncertain);

        // A difference inside the known prefix is definitely Modified.
        let mut diff_in_prefix = truncated.clone();
        diff_in_prefix.replace_range(0..1, "y");
        let live_diff = vec![("body".to_string(), DiffValue::Text(diff_in_prefix))];
        let c3 = compute_record_diff(&live_diff, &rec);
        assert_eq!(c3[0].kind, DiffKind::Modified);
    }

    #[test]
    fn ds03_record_diff_blob_truncation_and_length_handling() {
        let live_blob = |len: u64, preview: &str| {
            vec![(
                "raw".to_string(),
                DiffValue::BlobRef {
                    id: "s1::1".to_string(),
                    len,
                    preview_hex: preview.to_string(),
                },
            )]
        };
        // Length differs => definitely Modified.
        let rec_len = recovered_with_fields(&[("raw", "BLOB(64 bytes): deadbeef")]);
        let c_len = compute_record_diff(&live_blob(65, "deadbeef"), &rec_len);
        assert_eq!(c_len[0].kind, DiffKind::Modified);

        // Same length and matching known prefix, but both previews truncated => UncertainBlob.
        let rec_blob = recovered_with_fields(&[("raw", "BLOB(64 bytes): deadbeef")]);
        let c_uncertain = compute_record_diff(&live_blob(64, "deadbeef00112233"), &rec_blob);
        assert_eq!(c_uncertain[0].kind, DiffKind::UncertainBlob);

        // Differing known preview byte => Modified.
        let c_differ = compute_record_diff(&live_blob(64, "feedbeef"), &rec_blob);
        assert_eq!(c_differ[0].kind, DiffKind::Modified);

        // Small BLOB with full bytes available on both sides and equal => Same.
        let rec_small = recovered_with_fields(&[("raw", "BLOB(4 bytes): deadbeef")]);
        let c_same = compute_record_diff(&live_blob(4, "deadbeef"), &rec_small);
        assert_eq!(c_same[0].kind, DiffKind::Same);
    }
}
