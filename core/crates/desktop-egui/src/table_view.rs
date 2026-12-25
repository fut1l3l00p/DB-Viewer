use std::sync::Arc;

use eframe::egui::{self, RichText, ScrollArea};
use egui_extras::{Column, TableBuilder};
use futileviewer_service::{CellValue, RawTarget, SortDir, TreeNode};

use crate::state::{
    cell_contains_truncated_line_marker, count_truncated_line_cells, format_cell_copy,
    format_cell_short, page_has_next_page, CenterTab, FutileViewerApp, ModalKind,
};
use crate::theme::{
    glass_card_frame, STATUS_DANGER, STATUS_OK, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY, TYPE_BLOB, TYPE_INT, TYPE_NULL,
};

/// N-22: Build a DSL equality/null filter with backtick-escaped column identifiers
/// so DSL keywords, function names (e.g. `lower`), spaces, and quotes always parse.
pub fn build_filter_eq_expr(field_name: &str, cell: &CellValue) -> Option<String> {
    let escaped_col = field_name.replace('\\', "\\\\").replace('`', "\\`");
    let col = format!("`{escaped_col}`");
    match cell {
        CellValue::Null => Some(format!("{col} is null")),
        CellValue::Int(n) => Some(format!("{col} == {n}")),
        CellValue::Float(x) => {
            if x.is_finite() {
                Some(format!("{col} == {x}"))
            } else {
                None
            }
        }
        CellValue::Text(s) => {
            let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
            Some(format!("{col} == \"{escaped}\""))
        }
        CellValue::BlobRef { .. } => None,
    }
}

/// DS-09: All modal transitions go through `switch_modal` so leaving ByteSearch
/// always cancels active backend search state and clears resize drags.
fn activate_export_modal(ctx: &egui::Context, app: &mut FutileViewerApp) {
    app.switch_modal(ctx, Some(ModalKind::Export));
}

pub fn render_table_view(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    if app.active_source_id.is_none() {
        ui.centered_and_justified(|ui| {
            ui.label(
                RichText::new("打开或拖入取证数据库文件以开始只读分析")
                    .size(16.0)
                    .color(TEXT_MUTED),
            );
        });
        return;
    }

    // Filter DSL toolbar (E-01: debounced async validation, never blocks UI thread)
    glass_card_frame(&app.theme).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("过滤 DSL")
                    .small()
                    .strong()
                    .color(TEXT_SECONDARY),
            );
            let resp = ui.add(
                egui::TextEdit::singleline(&mut app.filter_input)
                    .hint_text("例: status == 1 && message contains \"token\"")
                    .desired_width((ui.available_width() - 250.0).max(180.0)),
            );
            if resp.changed() {
                // N-11 item 2: immediately drop in-flight validation for previous input.
                app.mark_filter_input_changed();
            }
            let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("应用").clicked() || enter_pressed {
                app.applied_filter = app.filter_input.trim().to_string();
                app.cursor_stack.clear();
                app.load_table_page(ctx, None);
            }
            if !app.applied_filter.is_empty() && ui.button("清除").clicked() {
                app.filter_input.clear();
                app.applied_filter.clear();
                app.mark_filter_input_changed();
                app.cursor_stack.clear();
                app.load_table_page(ctx, None);
            }
            // E-04 / N-20 / N-28: Export is strictly disabled while loading, stale, or SHA-256 not ready
            let hash_state = app.active_source_hash_state();
            let (export_label, disabled_tip) = match hash_state {
                Some(futileviewer_service::HashState::Ready { .. }) => ("导出".to_string(), None),
                Some(futileviewer_service::HashState::Failed { error }) => (
                    "导出 (校验失败)".to_string(),
                    Some(format!("原件 SHA-256 校验失败，已禁止导出：{error}")),
                ),
                Some(futileviewer_service::HashState::Computing { progress }) => (
                    format!("导出 ({:.0}%)", progress * 100.0),
                    Some("正在计算原件 SHA-256，校验完成后才允许导出".to_string()),
                ),
                _ => (
                    "导出 (校验中…)".to_string(),
                    Some("原件 SHA-256 校验完成后才允许导出".to_string()),
                ),
            };
            let mut export_btn = ui.add_enabled(
                app.can_export_current_table(),
                egui::Button::new(export_label),
            );
            if let Some(tip) = disabled_tip {
                export_btn = export_btn.on_disabled_hover_text(tip);
            }
            if export_btn.clicked() {
                activate_export_modal(ctx, app);
            }
        });

        if let Some(val) = &app.filter_validation {
            if val.valid {
                ui.label(RichText::new("✓ 语法有效").small().color(STATUS_OK));
            } else if let Some(first) = val.diagnostics.first() {
                ui.label(
                    RichText::new(format!("✕ {}", first.message))
                        .small()
                        .color(STATUS_DANGER),
                );
            }
        }
    });

    ui.add_space(6.0);

    // Pagination & sort summary bar
    ui.horizontal(|ui| {
        if app.table_loading {
            ui.spinner();
            ui.label(RichText::new("加载中…").small().color(TEXT_MUTED));
        } else if let Some(page) = &app.rows_page {
            let total_txt = match page.total_estimate {
                Some(total) => format!(" · 共 {total} 行"),
                None => String::new(),
            };
            ui.label(
                RichText::new(format!(
                    "当前页 {} 行{}{}",
                    page.rows.len(),
                    total_txt,
                    if page.has_more {
                        " · 还有更多"
                    } else {
                        ""
                    }
                ))
                .small()
                .color(TEXT_SECONDARY),
            );
            if page.type_mismatch_count > 0 {
                ui.label(
                    RichText::new(format!("类型不匹配 {} 行", page.type_mismatch_count))
                        .small()
                        .color(STATUS_WARN),
                );
            }
        }

        if !app.sort_specs.is_empty() {
            let summary: Vec<String> = app
                .sort_specs
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    let arrow = match s.dir {
                        SortDir::Asc => "↑",
                        SortDir::Desc => "↓",
                    };
                    format!("{}.{}{}", idx + 1, s.field, arrow)
                })
                .collect();
            ui.label(
                RichText::new(format!(
                    "排序: {} (Shift+点击列头多列排序)",
                    summary.join(" , ")
                ))
                .small()
                .color(app.theme.accent()),
            );
            if ui.small_button("清除排序").clicked() {
                app.sort_specs.clear();
                app.cursor_stack.clear();
                app.load_table_page(ctx, None);
            }
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let next_cursor = app.rows_page.as_ref().and_then(|p| p.next_cursor.clone());
            let has_more = app
                .rows_page
                .as_ref()
                .is_some_and(|page| page_has_next_page(page));
            if ui
                .add_enabled(
                    has_more && next_cursor.is_some() && !app.table_loading,
                    egui::Button::new("下一页"),
                )
                .clicked()
            {
                app.cursor_stack.push(app.current_cursor.clone());
                app.load_table_page(ctx, next_cursor);
            }
            if ui
                .add_enabled(
                    !app.cursor_stack.is_empty() && !app.table_loading,
                    egui::Button::new("上一页"),
                )
                .clicked()
            {
                let prev = app.cursor_stack.pop().flatten();
                app.load_table_page(ctx, prev);
            }
            if ui
                .add_enabled(
                    !app.cursor_stack.is_empty() && !app.table_loading,
                    egui::Button::new("首页"),
                )
                .clicked()
            {
                app.cursor_stack.clear();
                app.load_table_page(ctx, None);
            }
        });
    });

    ui.add_space(4.0);

    // N-04: surface super-long-line truncation markers from streaming text/log cells.
    if let Some(page) = &app.rows_page {
        let truncated_cells = count_truncated_line_cells(&page.rows);
        if truncated_cells > 0 {
            ui.label(
                RichText::new(format!(
                    "⚠ 本页有 {truncated_cells} 个单元格含超长行截断标记 [已截断，单行超过 256 KiB]"
                ))
                .small()
                .color(STATUS_WARN),
            );
            ui.add_space(2.0);
        }
    }

    // E-11: O(1) Arc clone instead of per-frame deep clone
    let Some(schema) = app.active_schema.as_ref().map(Arc::clone) else {
        if !app.table_loading {
            ui.label(RichText::new("请在左侧选择一个数据表").color(TEXT_MUTED));
        }
        return;
    };
    let Some(page) = app.rows_page.as_ref().map(Arc::clone) else {
        return;
    };

    let is_achange = app
        .active_dataset_id
        .as_ref()
        .is_some_and(|d| d.0.eq_ignore_ascii_case("ACHANGE"));
    let entity_map = app.active_coredata_entities();

    let mut clicked_sort: Option<(String, bool)> = None;
    let mut clicked_row_only: Option<usize> = None;
    let mut clicked_cell: Option<(usize, usize)> = None;
    let mut clicked_blob: Option<RawTarget> = None;
    let mut filter_by: Option<String> = None;
    let mut locate_rowid: Option<i64> = None;
    let mut toast_msg: Option<String> = None;

    // N-23: Ctrl+C only acts on the active table when no modal is open and no TextEdit has focus.
    if app.active_modal.is_none()
        && app.center_tab == CenterTab::Table
        && !ctx.egui_wants_keyboard_input()
        && ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::C))
    {
        if let Some((r_idx, c_idx)) = app.selected_cell {
            if let Some(cell) = page.rows.get(r_idx).and_then(|r| r.values.get(c_idx)) {
                ctx.copy_text(format_cell_copy(cell));
                toast_msg = Some("已复制单元格值".to_string());
            }
        } else if let Some(r_idx) = app.selected_row_idx {
            if let Some(row_data) = page.rows.get(r_idx) {
                let tsv = row_data
                    .values
                    .iter()
                    .map(format_cell_copy)
                    .collect::<Vec<_>>()
                    .join("\t");
                ctx.copy_text(tsv);
                toast_msg = Some("已复制整行 (TSV)".to_string());
            }
        }
    }

    let table_frame = egui::Frame::new()
        .fill(egui::Color32::from_rgba_unmultiplied(
            245,
            251,
            255,
            app.theme.surface_alpha(0.28).max(160),
        ))
        .stroke(egui::Stroke::new(1.0, app.theme.hairline()))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::same(2));

    table_frame.show(ui, |ui| {
        ScrollArea::horizontal()
            .id_salt("table_hscroll")
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let mut builder = TableBuilder::new(ui)
                    .striped(false)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .min_scrolled_height(120.0);

                builder = builder.column(Column::initial(50.0).at_least(36.0));
                for _ in &schema.fields {
                    builder = builder.column(Column::initial(164.0).at_least(76.0).clip(true));
                }

                let header_fill = app.theme.surface_header();
                let row_even = egui::Color32::from_rgba_unmultiplied(255, 255, 255, 58);
                let row_odd = egui::Color32::from_rgba_unmultiplied(220, 242, 255, 52);
                let hairline = app.theme.hairline();
                let font_size = app.theme.font_size;
                let small_font = (font_size - 1.5).max(10.5);

                builder
                    .header(28.0, |mut header| {
                        header.col(|ui| {
                            let rect = ui.max_rect();
                            ui.painter().rect_filled(rect, 0.0, header_fill);
                            ui.painter().line_segment(
                                [rect.left_bottom(), rect.right_bottom()],
                                egui::Stroke::new(1.0, app.theme.hairline_strong()),
                            );
                            ui.painter().text(
                                rect.center(),
                                egui::Align2::CENTER_CENTER,
                                "#",
                                egui::FontId::proportional(small_font),
                                TEXT_MUTED,
                            );
                        });
                        for field in &schema.fields {
                            header.col(|ui| {
                                let rect = ui.max_rect();
                                let resp = ui.allocate_rect(rect, egui::Sense::click());
                                let fill = if resp.hovered() {
                                    app.theme.accent_soft(32)
                                } else {
                                    header_fill
                                };
                                ui.painter().rect_filled(rect, 0.0, fill);
                                ui.painter().line_segment(
                                    [rect.left_bottom(), rect.right_bottom()],
                                    egui::Stroke::new(1.0, app.theme.hairline_strong()),
                                );
                                ui.painter().line_segment(
                                    [rect.right_top(), rect.right_bottom()],
                                    egui::Stroke::new(0.5, hairline),
                                );
                                let sort_badge = app
                                    .sort_specs
                                    .iter()
                                    .position(|s| s.field == field.name)
                                    .map(|pos| {
                                        let arrow = match app.sort_specs[pos].dir {
                                            SortDir::Asc => " ↑",
                                            SortDir::Desc => " ↓",
                                        };
                                        if app.sort_specs.len() > 1 {
                                            format!("{arrow}{}", pos + 1)
                                        } else {
                                            arrow.to_string()
                                        }
                                    })
                                    .unwrap_or_default();
                                let label = format!("{}{}", field.name, sort_badge);
                                let text_rect = rect.shrink2(egui::vec2(8.0, 0.0));
                                ui.painter().with_clip_rect(text_rect).text(
                                    egui::pos2(text_rect.left(), text_rect.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    label,
                                    egui::FontId::proportional(font_size - 0.5),
                                    if sort_badge.is_empty() {
                                        TEXT_PRIMARY
                                    } else {
                                        app.theme.accent()
                                    },
                                );
                                if resp.clicked() {
                                    let shift = ui.input(|i| i.modifiers.shift);
                                    clicked_sort = Some((field.name.clone(), shift));
                                }
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(25.0, page.rows.len(), |mut row| {
                            let idx = row.index();
                            let row_data = &page.rows[idx];
                            let is_row_selected = app.selected_row_idx == Some(idx);
                            let base_fill = if is_row_selected {
                                app.theme.accent_soft(38)
                            } else if idx % 2 == 0 {
                                row_even
                            } else {
                                row_odd
                            };

                            row.col(|ui| {
                                let rect = ui.max_rect();
                                let resp = ui.allocate_rect(rect, egui::Sense::click());
                                let fill = if is_row_selected {
                                    app.theme.accent_soft(46)
                                } else if resp.hovered() {
                                    app.theme.accent_soft(22)
                                } else {
                                    base_fill
                                };
                                ui.painter().rect_filled(rect, 0.0, fill);
                                if is_row_selected {
                                    let bar = egui::Rect::from_min_max(
                                        rect.left_top(),
                                        egui::pos2(rect.left() + 3.0, rect.bottom()),
                                    );
                                    ui.painter().rect_filled(bar, 0.0, app.theme.accent());
                                }
                                ui.painter().line_segment(
                                    [rect.left_bottom(), rect.right_bottom()],
                                    egui::Stroke::new(0.5, hairline),
                                );
                                ui.painter().line_segment(
                                    [rect.right_top(), rect.right_bottom()],
                                    egui::Stroke::new(0.5, hairline),
                                );
                                ui.painter().text(
                                    rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    format!("{}", idx + 1),
                                    egui::FontId::proportional(small_font),
                                    TEXT_MUTED,
                                );
                                if resp.clicked() {
                                    // N-23: Clicking the row-number column selects the whole row, not column 0.
                                    clicked_row_only = Some(idx);
                                }
                            });

                            for (col_idx, field) in schema.fields.iter().enumerate() {
                                row.col(|ui| {
                                    let cell =
                                        row_data.values.get(col_idx).unwrap_or(&CellValue::Null);
                                    let is_cell_selected =
                                        app.selected_cell == Some((idx, col_idx));
                                    let rect = ui.max_rect();
                                    let resp = ui.allocate_rect(rect, egui::Sense::click());
                                    let hovered = resp.hovered();

                                    let fill = if is_cell_selected {
                                        app.theme.accent_soft(52)
                                    } else if hovered {
                                        app.theme.accent_soft(28)
                                    } else {
                                        base_fill
                                    };
                                    ui.painter().rect_filled(rect, 0.0, fill);
                                    if is_cell_selected {
                                        ui.painter().rect_stroke(
                                            rect.shrink(0.75),
                                            0.0,
                                            egui::Stroke::new(1.2, app.theme.accent()),
                                            egui::StrokeKind::Inside,
                                        );
                                    }
                                    ui.painter().line_segment(
                                        [rect.left_bottom(), rect.right_bottom()],
                                        egui::Stroke::new(0.5, hairline),
                                    );
                                    ui.painter().line_segment(
                                        [rect.right_top(), rect.right_bottom()],
                                        egui::Stroke::new(0.5, hairline),
                                    );

                                    let (display, color, blob_target) = match cell {
                                        CellValue::BlobRef { id, len, .. } => (
                                            format!("BLOB {len} B"),
                                            TYPE_BLOB,
                                            Some(RawTarget::Blob(id.clone())),
                                        ),
                                        _ => {
                                            let mut d = format_cell_short(cell);
                                            let mut c = match cell {
                                                CellValue::Null => TYPE_NULL,
                                                CellValue::Int(_) | CellValue::Float(_) => TYPE_INT,
                                                _ => TEXT_PRIMARY,
                                            };
                                            if cell_contains_truncated_line_marker(cell) {
                                                c = STATUS_WARN;
                                            }
                                            if is_achange {
                                                if let CellValue::Int(v) = cell {
                                                    let uname = field.name.to_uppercase();
                                                    if (uname == "ZCHANGEDENTITY"
                                                        || uname == "ZENTITY")
                                                        && entity_map.is_some()
                                                    {
                                                        if let Some(tbl) =
                                                            entity_map.and_then(|m| m.get(v))
                                                        {
                                                            d = format!("{v} → {tbl}");
                                                            c = STATUS_OK;
                                                        }
                                                    } else if uname == "ZCHANGETYPE" {
                                                        d = match *v {
                                                            0 => "0 (新增)".to_string(),
                                                            1 => "1 (更新)".to_string(),
                                                            2 => {
                                                                c = STATUS_DANGER;
                                                                "2 (删除)".to_string()
                                                            }
                                                            other => other.to_string(),
                                                        };
                                                    }
                                                }
                                            }
                                            let alias_badge = match cell {
                                                CellValue::Text(s) => app.aliases.get(s),
                                                CellValue::Int(i) => {
                                                    app.aliases.get(&i.to_string())
                                                }
                                                _ => None,
                                            };
                                            if let Some(alias) = alias_badge {
                                                d = format!("[{alias}] {d}");
                                            }
                                            (d, c, None)
                                        }
                                    };

                                    let text_rect = rect.shrink2(egui::vec2(8.0, 0.0));
                                    ui.painter().with_clip_rect(text_rect).text(
                                        egui::pos2(text_rect.left(), text_rect.center().y),
                                        egui::Align2::LEFT_CENTER,
                                        &display,
                                        egui::FontId::proportional(font_size - 0.5),
                                        color,
                                    );

                                    if resp.clicked() || resp.secondary_clicked() {
                                        clicked_cell = Some((idx, col_idx));
                                        if resp.clicked() {
                                            if let Some(bt) = blob_target {
                                                clicked_blob = Some(bt);
                                            }
                                        }
                                    }

                                    resp.context_menu(|ui| {
                                        if ui.button("复制单元格值").clicked() {
                                            ctx.copy_text(format_cell_copy(cell));
                                            toast_msg = Some("已复制单元格值".to_string());
                                            ui.close();
                                        }
                                        if ui.button("复制整行 (TSV)").clicked() {
                                            let tsv = row_data
                                                .values
                                                .iter()
                                                .map(format_cell_copy)
                                                .collect::<Vec<_>>()
                                                .join("\t");
                                            ctx.copy_text(tsv);
                                            toast_msg = Some("已复制整行 (TSV)".to_string());
                                            ui.close();
                                        }
                                        if ui.button("复制整行 (JSON)").clicked() {
                                            let mut obj = serde_json::Map::new();
                                            for (i, f) in schema.fields.iter().enumerate() {
                                                let v = row_data
                                                    .values
                                                    .get(i)
                                                    .unwrap_or(&CellValue::Null);
                                                let jv = match v {
                                                    CellValue::Null => serde_json::Value::Null,
                                                    CellValue::Int(n) => (*n).into(),
                                                    CellValue::Float(x) => {
                                                        serde_json::Number::from_f64(*x)
                                                            .map(serde_json::Value::Number)
                                                            .unwrap_or(serde_json::Value::Null)
                                                    }
                                                    CellValue::Text(s) => s.clone().into(),
                                                    CellValue::BlobRef {
                                                        len, preview_hex, ..
                                                    } => format!("BLOB({len}B): {preview_hex}")
                                                        .into(),
                                                };
                                                obj.insert(f.name.clone(), jv);
                                            }
                                            if let Ok(json) = serde_json::to_string_pretty(&obj) {
                                                ctx.copy_text(json);
                                                toast_msg = Some("已复制整行 (JSON)".to_string());
                                            }
                                            ui.close();
                                        }
                                        ui.separator();
                                        if ui.button("按此值筛选 (==)").clicked() {
                                            if let Some(expr) =
                                                build_filter_eq_expr(&field.name, cell)
                                            {
                                                filter_by = Some(expr);
                                            }
                                            ui.close();
                                        }
                                        if let Some(rid) = row_data.rowid {
                                            if ui
                                                .button(format!("定位物理偏移 (rowid={rid})"))
                                                .clicked()
                                            {
                                                locate_rowid = Some(rid);
                                                ui.close();
                                            }
                                        }
                                    });
                                });
                            }
                        });
                    });
            });
    });

    if let Some((field, shift)) = clicked_sort {
        app.toggle_sort(ctx, field, shift);
    }
    if let Some(idx) = clicked_row_only {
        app.selected_cell = None;
        if app.selected_row_idx != Some(idx) {
            app.selected_row_idx = Some(idx);
            app.invalidate_row_state();
        }
    }
    if let Some((idx, col_idx)) = clicked_cell {
        app.selected_cell = Some((idx, col_idx));
        if app.selected_row_idx != Some(idx) {
            app.selected_row_idx = Some(idx);
            // E-05 / E-09: Invalidate in-flight tombstone & blob decode requests on row change
            app.invalidate_row_state();
        }
    }
    if let Some(target) = clicked_blob {
        app.decode_blob_target(ctx, target);
    }
    if let Some(expr) = filter_by {
        app.filter_input = expr.clone();
        app.applied_filter = expr;
        app.mark_filter_input_changed();
        app.cursor_stack.clear();
        app.load_table_page(ctx, None);
    }
    if let Some(rid) = locate_rowid {
        app.locate_selected_row(ctx, rid);
    }
    if let Some(msg) = toast_msg {
        app.set_toast(false, msg);
    }
}

pub fn render_tree_view(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    ui.horizontal(|ui| {
        if ui.button("刷新树结构").clicked() {
            app.load_tree(ctx);
        }
        if app.tree_loading {
            ui.spinner();
        }
    });
    ui.add_space(6.0);

    let Some(root) = app.tree_root.as_ref().map(Arc::clone) else {
        ui.label(
            RichText::new(
                "暂无树形数据（适用于 Plist / JSON 等层级格式，点击上方「刷新树结构」加载）",
            )
            .color(TEXT_MUTED),
        );
        return;
    };

    ScrollArea::both().show(ui, |ui| {
        render_tree_node(ui, &root, 0);
    });
}

fn render_tree_node(ui: &mut egui::Ui, node: &TreeNode, depth: usize) {
    let title = if node.display_value.is_empty() {
        format!("{} ({})", node.key, node.value_type)
    } else {
        format!("{} = {}", node.key, node.display_value)
    };
    if node.children.is_empty() {
        ui.label(RichText::new(title).color(TEXT_PRIMARY));
    } else {
        egui::CollapsingHeader::new(RichText::new(title).color(TEXT_PRIMARY))
            .id_salt(format!("{}_{}_{}", depth, node.key, node.value_type))
            .default_open(depth < 2)
            .show(ui, |ui| {
                for child in &node.children {
                    render_tree_node(ui, child, depth + 1);
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui;
    use futileviewer_service::SourceId;

    #[test]
    fn ds09_export_modal_transition_cancels_byte_search() {
        let ctx = egui::Context::default();
        let mut app = FutileViewerApp::new_headless_for_test();
        app.active_modal = Some(ModalKind::ByteSearch);
        app.search_req_id = 4;
        app.active_search_target = Some(RawTarget::SourceMain(SourceId::new("s1")));
        activate_export_modal(&ctx, &mut app);
        assert_eq!(app.active_modal, Some(ModalKind::Export));
        assert!(app.active_search_target.is_none());
        assert!(app.search_req_id > 4);
    }
}
