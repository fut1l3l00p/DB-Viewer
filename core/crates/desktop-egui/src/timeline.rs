//! Universal forensic timeline visualization modal (v0.4.0 roadmap item).
//! Consumes standard `app_timeline` plugin output (`{"events": [...]}` or `[...]`),
//! renders a clickable daily bar distribution chart, supports keyword/source/category
//! filtering, and provides jump actions back to Hex offsets or matching SQLite rows.

use std::collections::BTreeMap;

use eframe::egui::{
    self, Color32, CornerRadius, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Vec2,
};
use futileviewer_service::{DatasetId, RawTarget, SourceId, SourceInfo};
use serde_json::Value;

use crate::state::{CenterTab, FutileViewerApp};
use crate::theme::{STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TYPE_INT};

#[derive(Clone, Debug, PartialEq)]
pub struct TimelineEvent {
    pub timestamp: String,
    pub day: String,
    pub raw_ts: Option<f64>,
    pub source: String,
    pub category: String,
    pub peer: String,
    pub summary: String,
    pub meta: String,
    pub table: Option<String>,
    pub rowid: Option<i64>,
    pub offset: Option<u64>,
}

/// Extract a `YYYY-MM-DD` day bucket from an ISO timestamp string without
/// panicking on non-ASCII or short UTF-8 inputs (N-50).
fn extract_day_bucket(ts: &str) -> String {
    let trimmed = ts.trim();
    let b = trimmed.as_bytes();
    if b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        if let Some(prefix) = trimmed.get(..10) {
            return prefix.to_string();
        }
    }
    "未知日期".to_string()
}

/// Format a compact chart axis label for a day bucket without byte-slicing
/// across UTF-8 character boundaries (N-50).
fn format_short_day(day: &str) -> &str {
    let b = day.as_bytes();
    if day.is_ascii() && b.len() >= 10 && b[4] == b'-' && b[7] == b'-' {
        if let Some(sub) = day.get(5..10) {
            return sub;
        }
    }
    if day == "未知日期" {
        "未知"
    } else {
        day
    }
}

/// Result of resolving a timeline event's `source` field against currently
/// opened evidence sources (N-53).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceMatch {
    Active(SourceId),
    OtherOpen(SourceId),
    Unmatched(String),
    Ambiguous,
}

fn normalize_source_path(raw: &str) -> String {
    raw.trim().replace('\\', "/").to_ascii_lowercase()
}

fn source_basename(normalized: &str) -> &str {
    normalized.rsplit('/').next().unwrap_or(normalized)
}

/// Match `ev_source` to a unique open source, preventing cross-source jumps
/// onto the wrong active evidence file (N-53).
pub fn resolve_event_source(
    ev_source: &str,
    sources: &[SourceInfo],
    active_source_id: Option<&SourceId>,
) -> SourceMatch {
    let trimmed = ev_source.trim();
    if trimmed.is_empty() {
        return match sources {
            [] => SourceMatch::Unmatched(String::new()),
            [single] if active_source_id == Some(&single.id) => {
                SourceMatch::Active(single.id.clone())
            }
            [single] => SourceMatch::OtherOpen(single.id.clone()),
            _ => SourceMatch::Ambiguous,
        };
    }

    // 1. Exact SourceId match.
    if let Some(found) = sources.iter().find(|s| s.id.as_str() == trimmed) {
        return if active_source_id == Some(&found.id) {
            SourceMatch::Active(found.id.clone())
        } else {
            SourceMatch::OtherOpen(found.id.clone())
        };
    }

    // 2. Normalized full-path match.
    let norm = normalize_source_path(trimmed);
    let path_hits: Vec<&SourceInfo> = sources
        .iter()
        .filter(|s| normalize_source_path(&s.path) == norm)
        .collect();
    if path_hits.len() == 1 {
        let found = path_hits[0];
        return if active_source_id == Some(&found.id) {
            SourceMatch::Active(found.id.clone())
        } else {
            SourceMatch::OtherOpen(found.id.clone())
        };
    }
    if path_hits.len() > 1 {
        return SourceMatch::Ambiguous;
    }

    // 3. Basename / display name match (only when unambiguous).
    let base = source_basename(&norm);
    let name_hits: Vec<&SourceInfo> = sources
        .iter()
        .filter(|s| {
            s.name.to_ascii_lowercase() == base
                || source_basename(&normalize_source_path(&s.path)) == base
        })
        .collect();
    match name_hits.as_slice() {
        [found] if active_source_id == Some(&found.id) => SourceMatch::Active(found.id.clone()),
        [found] => SourceMatch::OtherOpen(found.id.clone()),
        [] => SourceMatch::Unmatched(trimmed.to_string()),
        _ => SourceMatch::Ambiguous,
    }
}

/// Parse either a single JSON document (`{"events": [...]}` or `[...]`) or a
/// newline-delimited JSONL file containing one event object per line, including
/// single-line JSONL objects and optional leading UTF-8 BOM (N-50 / N-56).
pub fn parse_timeline_text(raw: &str) -> Result<Vec<TimelineEvent>, String> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if let Ok(val) = serde_json::from_str::<Value>(text) {
        if val.is_array() || val.get("events").and_then(Value::as_array).is_some() {
            return parse_timeline_events(&val);
        }
        if let Some(obj) = val.as_object() {
            let looks_like_event = [
                "timestamp",
                "raw_ts",
                "summary",
                "source",
                "category",
                "peer",
                "meta",
                "table",
                "rowid",
                "offset",
            ]
            .iter()
            .any(|k| obj.contains_key(*k));
            if looks_like_event {
                return parse_timeline_events(&Value::Array(vec![val]));
            }
        }
        return parse_timeline_events(&val);
    }
    let mut items = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("解析 JSON/JSONL 失败（第 {} 行）: {e}", idx + 1))?;
        items.push(val);
    }
    if items.is_empty() {
        return Err("文件内容为空或不是有效 JSON/JSONL".to_string());
    }
    parse_timeline_events(&Value::Array(items))
}

fn value_as_opt_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Parse plugin output JSON (`{"events": [...]}` or `[...]`) into structured timeline events.
pub fn parse_timeline_events(value: &Value) -> Result<Vec<TimelineEvent>, String> {
    let items = if let Some(arr) = value.as_array() {
        arr
    } else if let Some(arr) = value.get("events").and_then(Value::as_array) {
        arr
    } else {
        return Err("未找到 events 数组（期望 {\"events\": [...]} 或 [...]）".to_string());
    };

    let mut events = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let timestamp = value_as_opt_str(obj.get("timestamp"));
        let day = extract_day_bucket(&timestamp);
        let raw_ts = obj.get("raw_ts").and_then(Value::as_f64);
        let source = value_as_opt_str(obj.get("source"));
        let category = value_as_opt_str(obj.get("category"));
        let peer = value_as_opt_str(obj.get("peer"));
        let summary = value_as_opt_str(obj.get("summary"));
        let meta = value_as_opt_str(obj.get("meta"));
        let table = obj
            .get("table")
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|s| !s.is_empty());
        let rowid = obj.get("rowid").and_then(Value::as_i64);
        let offset = obj.get("offset").and_then(Value::as_u64);
        events.push(TimelineEvent {
            timestamp,
            day,
            raw_ts,
            source,
            category,
            peer,
            summary,
            meta,
            table,
            rowid,
            offset,
        });
    }
    events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    Ok(events)
}

/// Group events into chronologically sorted `(day, count)` bars.
pub fn bucket_events_by_day(events: &[TimelineEvent]) -> Vec<(String, usize)> {
    let mut map: BTreeMap<String, usize> = BTreeMap::new();
    for ev in events {
        *map.entry(ev.day.clone()).or_insert(0) += 1;
    }
    map.into_iter().collect()
}

pub fn event_matches_filter(
    ev: &TimelineEvent,
    day_filter: Option<&str>,
    source_filter: &str,
    category_filter: &str,
    keyword_lower: &str,
) -> bool {
    if let Some(d) = day_filter {
        if ev.day != d {
            return false;
        }
    }
    if !source_filter.is_empty() && ev.source != source_filter {
        return false;
    }
    if !category_filter.is_empty() && ev.category != category_filter {
        return false;
    }
    if !keyword_lower.is_empty() {
        let matched = ev.timestamp.to_lowercase().contains(keyword_lower)
            || ev.source.to_lowercase().contains(keyword_lower)
            || ev.category.to_lowercase().contains(keyword_lower)
            || ev.peer.to_lowercase().contains(keyword_lower)
            || ev.summary.to_lowercase().contains(keyword_lower)
            || ev.meta.to_lowercase().contains(keyword_lower);
        if !matched {
            return false;
        }
    }
    true
}

pub fn render_timeline_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    // Top actions bar
    ui.horizontal_wrapped(|ui| {
        if ui.button("从插件结果导入").clicked() {
            match serde_json::from_str::<Value>(&app.plugin_output) {
                Ok(val) => match parse_timeline_events(&val) {
                    Ok(ev) => {
                        let count = ev.len();
                        app.timeline_events = ev;
                        app.timeline_day_filter = None;
                        app.timeline_source_filter.clear();
                        app.timeline_category_filter.clear();
                        app.set_toast(false, format!("已从插件输出导入 {count} 条时间线事件"));
                    }
                    Err(e) => app.set_toast(true, e),
                },
                Err(e) => app.set_toast(true, format!("当前插件输出不是有效 JSON: {e}")),
            }
        }
        if ui.button("打开时间线 JSON/JSONL…").clicked() {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("JSON / JSONL", &["json", "jsonl"])
                .pick_file()
            {
                match std::fs::read_to_string(&path) {
                    Ok(raw) => match parse_timeline_text(&raw) {
                        Ok(ev) => {
                            let count = ev.len();
                            app.timeline_events = ev;
                            app.timeline_day_filter = None;
                            app.timeline_source_filter.clear();
                            app.timeline_category_filter.clear();
                            app.set_toast(false, format!("已载入 {count} 条时间线事件"));
                        }
                        Err(e) => app.set_toast(true, e),
                    },
                    Err(e) => app.set_toast(true, format!("读取文件失败: {e}")),
                }
            }
        }
        if ui.button("清空").clicked() {
            app.timeline_events.clear();
            app.timeline_day_filter = None;
            app.timeline_source_filter.clear();
            app.timeline_category_filter.clear();
            app.timeline_query.clear();
        }
        ui.label(
            RichText::new(format!("共 {} 条事件", app.timeline_events.len()))
                .small()
                .color(TEXT_MUTED),
        );
    });

    if app.timeline_events.is_empty() {
        ui.add_space(16.0);
        ui.label(
            RichText::new(
                "尚未加载时间线事件。可在「插件」弹窗运行 app_timeline 类插件后点击「从插件结果导入」，或打开符合 {\"events\": [...]} 结构的 JSON 文件。",
            )
            .color(TEXT_SECONDARY),
        );
        return;
    }

    // Daily distribution bar chart (clickable day filter)
    let buckets = bucket_events_by_day(&app.timeline_events);
    let max_count = buckets.iter().map(|(_, c)| *c).max().unwrap_or(1).max(1);
    let chart_h = 88.0;
    let chart_frame = egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(240, 249, 255, 224))
        .stroke(Stroke::new(1.0, app.theme.hairline()))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(8));
    chart_frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("按日分布（点击柱条筛选日期）")
                    .small()
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            if let Some(ref active_day) = app.timeline_day_filter {
                ui.label(
                    RichText::new(format!("当前筛选: {active_day}"))
                        .small()
                        .color(app.theme.accent()),
                );
                if ui.small_button("全部日期").clicked() {
                    app.timeline_day_filter = None;
                }
            }
        });
        ui.add_space(4.0);
        ScrollArea::horizontal()
            .id_salt("timeline_day_chart_hscroll")
            .show(ui, |ui| {
                let bar_w = 24.0_f32;
                let gap = 6.0_f32;
                let total_w = (buckets.len() as f32 * (bar_w + gap)).max(ui.available_width());
                let (chart_rect, _) =
                    ui.allocate_exact_size(Vec2::new(total_w, chart_h), Sense::hover());
                let plot_bottom = chart_rect.bottom() - 18.0;
                let plot_h = (chart_h - 32.0).max(16.0);
                for (idx, (day, count)) in buckets.iter().enumerate() {
                    let x = chart_rect.left() + idx as f32 * (bar_w + gap) + 4.0;
                    let frac = (*count as f32 / max_count as f32).clamp(0.08, 1.0);
                    let bh = plot_h * frac;
                    let bar_rect = Rect::from_min_max(
                        Pos2::new(x, plot_bottom - bh),
                        Pos2::new(x + bar_w, plot_bottom),
                    );
                    let hit_rect = Rect::from_min_max(
                        Pos2::new(x, chart_rect.top()),
                        Pos2::new(x + bar_w, chart_rect.bottom()),
                    );
                    let resp = ui.interact(
                        hit_rect,
                        egui::Id::NULL.with(("tl_day_bar", idx)),
                        Sense::click(),
                    );
                    let is_selected = app.timeline_day_filter.as_deref() == Some(day.as_str());
                    let fill = if is_selected {
                        app.theme.accent()
                    } else if resp.hovered() {
                        app.theme.accent_soft(190)
                    } else {
                        app.theme.accent_soft(128)
                    };
                    ui.painter()
                        .rect_filled(bar_rect, CornerRadius::same(4), fill);
                    let short_day = format_short_day(day);
                    ui.painter().text(
                        Pos2::new(bar_rect.center().x, chart_rect.bottom() - 2.0),
                        egui::Align2::CENTER_BOTTOM,
                        short_day,
                        egui::FontId::proportional(9.5),
                        TEXT_MUTED,
                    );
                    if resp
                        .on_hover_text(format!("{day}: {count} 条事件"))
                        .clicked()
                    {
                        if is_selected {
                            app.timeline_day_filter = None;
                        } else {
                            app.timeline_day_filter = Some(day.clone());
                        }
                    }
                }
            });
    });

    ui.add_space(6.0);
    // Filter row
    let mut sources: Vec<String> = app
        .timeline_events
        .iter()
        .map(|e| e.source.clone())
        .filter(|s| !s.is_empty())
        .collect();
    sources.sort();
    sources.dedup();
    let mut categories: Vec<String> = app
        .timeline_events
        .iter()
        .map(|e| e.category.clone())
        .filter(|s| !s.is_empty())
        .collect();
    categories.sort();
    categories.dedup();

    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut app.timeline_query)
                .hint_text("筛选摘要 / 对象 / 来源...")
                .desired_width(210.0),
        );
        egui::ComboBox::from_id_salt("tl_source_filter")
            .selected_text(if app.timeline_source_filter.is_empty() {
                "来源: 全部"
            } else {
                app.timeline_source_filter.as_str()
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut app.timeline_source_filter, String::new(), "全部来源");
                for s in &sources {
                    ui.selectable_value(&mut app.timeline_source_filter, s.clone(), s);
                }
            });
        egui::ComboBox::from_id_salt("tl_cat_filter")
            .selected_text(if app.timeline_category_filter.is_empty() {
                "类别: 全部"
            } else {
                app.timeline_category_filter.as_str()
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut app.timeline_category_filter, String::new(), "全部类别");
                for c in &categories {
                    ui.selectable_value(&mut app.timeline_category_filter, c.clone(), c);
                }
            });
    });

    let kw = app.timeline_query.trim().to_lowercase();
    let filtered: Vec<usize> = app
        .timeline_events
        .iter()
        .enumerate()
        .filter(|(_, ev)| {
            event_matches_filter(
                ev,
                app.timeline_day_filter.as_deref(),
                &app.timeline_source_filter,
                &app.timeline_category_filter,
                &kw,
            )
        })
        .map(|(i, _)| i)
        .collect();

    ui.label(
        RichText::new(format!(
            "匹配 {} / {} 条",
            filtered.len(),
            app.timeline_events.len()
        ))
        .small()
        .color(TEXT_MUTED),
    );
    ui.add_space(2.0);

    let mut jump_hex: Option<(SourceId, u64)> = None;
    let mut jump_table: Option<(SourceId, String, Option<i64>)> = None;
    let mut switch_source: Option<SourceId> = None;
    let mut copy_text: Option<String> = None;

    ScrollArea::vertical()
        .id_salt("timeline_events_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for idx in filtered.into_iter().take(1000) {
                let ev = &app.timeline_events[idx];
                let card = egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(245, 251, 255, 240))
                    .stroke(Stroke::new(1.0, app.theme.hairline()))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(10, 6));
                card.show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(if ev.timestamp.is_empty() {
                                "—"
                            } else {
                                &ev.timestamp
                            })
                            .small()
                            .monospace()
                            .color(TYPE_INT),
                        );
                        if !ev.category.is_empty() {
                            ui.label(
                                RichText::new(&ev.category)
                                    .small()
                                    .strong()
                                    .color(STATUS_WARN),
                            );
                        }
                        if !ev.source.is_empty() {
                            ui.label(RichText::new(&ev.source).small().color(TEXT_MUTED));
                        }
                        if !ev.peer.is_empty() {
                            ui.label(
                                RichText::new(format!("⇄ {}", ev.peer))
                                    .small()
                                    .color(TEXT_SECONDARY),
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("复制").clicked() {
                                copy_text = Some(format!(
                                    "[{}] [{}] {} {} {}",
                                    ev.timestamp, ev.source, ev.category, ev.peer, ev.summary
                                ));
                            }
                            if ev.offset.is_some() || ev.table.is_some() {
                                let src_match = resolve_event_source(
                                    &ev.source,
                                    &app.sources,
                                    app.active_source_id.as_ref(),
                                );
                                match src_match {
                                    SourceMatch::Active(sid) => {
                                        if let Some(off) = ev.offset {
                                            if ui.small_button(format!("Hex 0x{off:X}")).clicked() {
                                                jump_hex = Some((sid.clone(), off));
                                            }
                                        }
                                        if let Some(ref tbl) = ev.table {
                                            if ui.small_button("跳转表").clicked() {
                                                jump_table = Some((sid, tbl.clone(), ev.rowid));
                                            }
                                        }
                                    }
                                    SourceMatch::OtherOpen(sid) => {
                                        if ui
                                            .small_button("切至来源")
                                            .on_hover_text(
                                                "该事件属于另一个已打开证据源，点击先切换至对应源后再跳转",
                                            )
                                            .clicked()
                                        {
                                            switch_source = Some(sid);
                                        }
                                    }
                                    SourceMatch::Unmatched(ref src_name) => {
                                        let tip = if src_name.is_empty() {
                                            "当前未打开任何证据源，无法跳转".to_string()
                                        } else {
                                            format!(
                                                "事件来源「{src_name}」与当前已打开证据源不匹配，禁止跨源误跳"
                                            )
                                        };
                                        if let Some(off) = ev.offset {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new(format!("Hex 0x{off:X}")).small(),
                                            )
                                            .on_disabled_hover_text(&tip);
                                        }
                                        if ev.table.is_some() {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new("跳转表").small(),
                                            )
                                            .on_disabled_hover_text(&tip);
                                        }
                                    }
                                    SourceMatch::Ambiguous => {
                                        let tip = "事件来源缺失或与多个已打开证据源重名，请先确认来源后再跳转";
                                        if let Some(off) = ev.offset {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new(format!("Hex 0x{off:X}")).small(),
                                            )
                                            .on_disabled_hover_text(tip);
                                        }
                                        if ev.table.is_some() {
                                            ui.add_enabled(
                                                false,
                                                egui::Button::new("跳转表").small(),
                                            )
                                            .on_disabled_hover_text(tip);
                                        }
                                    }
                                }
                            }
                        });
                    });
                    if !ev.summary.is_empty() {
                        ui.label(RichText::new(&ev.summary).small().color(TEXT_PRIMARY));
                    }
                });
                ui.add_space(3.0);
            }
        });

    if let Some(txt) = copy_text {
        ctx.copy_text(txt);
        app.set_toast(false, "已复制事件摘要");
    }
    if let Some(sid) = switch_source {
        app.select_source(ctx, sid);
        app.set_toast(false, "已切换至事件来源，请确认后再次点击跳转");
    }
    if let Some((sid, off)) = jump_hex {
        app.jump_to_hex(
            ctx,
            RawTarget::SourceMain(sid),
            off,
            Some(vec![futileviewer_model::ByteSpan {
                offset: off,
                len: 16,
            }]),
        );
        app.active_modal = None;
    }
    if let Some((_sid, tbl, rowid)) = jump_table {
        app.active_dataset_id = Some(DatasetId::new(tbl));
        app.filter_input = rowid.map(|r| format!("rowid == {r}")).unwrap_or_default();
        app.applied_filter = app.filter_input.clone();
        app.center_tab = CenterTab::Table;
        app.active_modal = None;
        app.load_table_page(ctx, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v04_timeline_parses_buckets_and_filters_events() {
        let raw = serde_json::json!({
            "events": [
                {
                    "timestamp": "2026-03-01T10:00:00+08:00",
                    "source": "sms.db",
                    "category": "短信",
                    "peer": "alice",
                    "summary": "meet at noon",
                    "table": "message",
                    "rowid": 42,
                    "offset": 4096
                },
                {
                    "timestamp": "2026-03-01T12:30:00+08:00",
                    "source": "History.db",
                    "category": "Safari",
                    "peer": "https://example.com",
                    "summary": "search query"
                },
                {
                    "timestamp": "2026-03-02T09:00:00+08:00",
                    "source": "sms.db",
                    "category": "短信",
                    "peer": "bob",
                    "summary": "ok"
                }
            ]
        });
        let events = parse_timeline_events(&raw).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].day, "2026-03-02");
        assert_eq!(events[2].offset, Some(4096));
        assert_eq!(events[2].rowid, Some(42));

        let buckets = bucket_events_by_day(&events);
        assert_eq!(
            buckets,
            vec![("2026-03-01".to_string(), 2), ("2026-03-02".to_string(), 1)]
        );

        assert!(event_matches_filter(
            &events[2],
            Some("2026-03-01"),
            "sms.db",
            "短信",
            "noon"
        ));
        assert!(!event_matches_filter(
            &events[2],
            Some("2026-03-02"),
            "",
            "",
            ""
        ));
    }

    #[test]
    fn n50_timeline_handles_multibyte_and_unknown_timestamps_and_jsonl() {
        assert_eq!(extract_day_bucket("2026-03-0中"), "未知日期");
        assert_eq!(extract_day_bucket("📅2026-03-01T00:00:00Z"), "未知日期");
        assert_eq!(extract_day_bucket(""), "未知日期");
        assert_eq!(extract_day_bucket("abc"), "未知日期");
        assert_eq!(extract_day_bucket("2026-03-01T10:00:00Z"), "2026-03-01");

        assert_eq!(format_short_day("未知日期"), "未知");
        assert_eq!(format_short_day("2026-03-01"), "03-01");
        assert_eq!(format_short_day("短"), "短");
        assert_eq!(format_short_day("中文超过十个字节"), "中文超过十个字节");

        let jsonl = r#"
{"timestamp":"2026-03-01T08:00:00Z","source":"sms.db","summary":"line1"}
{"timestamp":"2026-03-0中","source":"sms.db","summary":"bad-utf8-ts"}
"#;
        let parsed = parse_timeline_text(jsonl).unwrap();
        assert_eq!(parsed.len(), 2);
        let buckets = bucket_events_by_day(&parsed);
        assert!(buckets.iter().any(|(d, _)| d == "未知日期"));
        for (day, _) in &buckets {
            let _ = format_short_day(day);
        }
        assert!(parse_timeline_text("{\"events\": [").is_err());

        // N-56: single-line JSONL event object (with/without trailing newline and UTF-8 BOM).
        let single_no_nl =
            r#"{"timestamp":"2026-03-01T08:00:00Z","source":"sms.db","summary":"one"}"#;
        assert_eq!(parse_timeline_text(single_no_nl).unwrap().len(), 1);
        let single_with_nl = format!("{single_no_nl}\n");
        assert_eq!(parse_timeline_text(&single_with_nl).unwrap().len(), 1);
        let single_bom = format!("\u{feff}{single_no_nl}\n");
        assert_eq!(parse_timeline_text(&single_bom).unwrap().len(), 1);
        let multi_bom = format!("\u{feff}{jsonl}");
        assert_eq!(parse_timeline_text(&multi_bom).unwrap().len(), 2);
        assert!(parse_timeline_text(r#"{"foo":123}"#).is_err());
    }

    #[test]
    fn n53_resolve_event_source_prevents_cross_source_jump() {
        use futileviewer_service::{Capabilities, HashState, ViewMode};
        let mk = |id: &str, path: &str, name: &str| SourceInfo {
            id: SourceId::new(id),
            path: path.to_string(),
            name: name.to_string(),
            size_bytes: 0,
            mtime_unix_ms: None,
            sha256: None,
            hash_state: HashState::Pending,
            format: "sqlite".to_string(),
            view_mode: ViewMode::MainWithWal,
            read_only: true,
            working_copy_dir: None,
            capabilities: Capabilities {
                read_only: true,
                can_write: false,
                supports_wal_views: true,
                supports_sqlcipher: true,
            },
            detection: None,
            parser_capabilities: None,
            companions: vec![],
            wal_size_bytes: None,
            sibling_dbs: vec![],
        };
        let s1 = mk("src-1", "/case/a/sms.db", "sms.db");
        let s2 = mk("src-2", "/case/b/History.db", "History.db");
        let s3 = mk("src-3", "/case/c/sms.db", "sms.db");

        let two = vec![s1.clone(), s2.clone()];
        assert_eq!(
            resolve_event_source("sms.db", &two, Some(&s1.id)),
            SourceMatch::Active(s1.id.clone())
        );
        assert_eq!(
            resolve_event_source("History.db", &two, Some(&s1.id)),
            SourceMatch::OtherOpen(s2.id.clone())
        );
        assert_eq!(
            resolve_event_source("notes.db", &two, Some(&s1.id)),
            SourceMatch::Unmatched("notes.db".to_string())
        );
        assert_eq!(
            resolve_event_source("", &two, Some(&s1.id)),
            SourceMatch::Ambiguous
        );
        assert_eq!(
            resolve_event_source("", std::slice::from_ref(&s1), Some(&s1.id)),
            SourceMatch::Active(s1.id.clone())
        );

        let dup = vec![s1.clone(), s3.clone()];
        assert_eq!(
            resolve_event_source("sms.db", &dup, Some(&s1.id)),
            SourceMatch::Ambiguous
        );
        assert_eq!(
            resolve_event_source("/case/c/sms.db", &dup, Some(&s1.id)),
            SourceMatch::OtherOpen(s3.id.clone())
        );
    }
}
