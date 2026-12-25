use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, Order, Pos2, Rect, RichText, ScrollArea, Stroke, Vec2,
};
use futileviewer_service::{CellValue, DecodeNode, RawTarget};

use crate::state::{
    cell_contains_truncated_line_marker, extract_tombstone_context, format_cell_short,
    FutileViewerApp, TombstoneContext,
};
use crate::theme::{
    glass_card_frame, glass_panel_frame, glass_panel_overlay_frame, STATUS_DANGER, STATUS_OK,
    STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TYPE_BLOB, TYPE_INT,
};

const MAX_INSPECTOR_TEXT_CHARS: usize = 4096;
/// N-11 item 10: hard cap for inline 展开全文 rendering.
const MAX_INSPECTOR_EXPANDED_CHARS: usize = 65_536;

pub fn render_inspector_docked(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    if !app.theme.inspector_pinned {
        return;
    }

    egui::Panel::right("right_inspector")
        .resizable(true)
        .default_size(app.theme.inspector_width)
        .size_range(248.0..=540.0)
        .frame(egui::Frame::NONE.inner_margin(egui::Margin {
            left: 4,
            right: 8,
            top: 8,
            bottom: 8,
        }))
        .show_separator_line(false)
        .show(ui, |ui| {
            app.theme.inspector_width = ui.available_width().clamp(248.0, 540.0);
            glass_panel_frame(&app.theme).show(ui, |ui| {
                ui.set_min_height(ui.available_height());
                render_inspector_contents(ctx, ui, app);
            });
        });
}

pub fn render_inspector_peek_overlay(
    ctx: &egui::Context,
    app: &mut FutileViewerApp,
    full_rect: Rect,
) {
    if app.theme.inspector_pinned {
        app.inspector_hover_rect = None;
        return;
    }
    let top_y = full_rect.top() + app.titlebar_height + 6.0;
    let bottom_y = (full_rect.bottom() - 32.0).max(top_y + 120.0);
    let height = (bottom_y - top_y).max(120.0);

    if !app.inspector_peek_open {
        app.inspector_hover_rect = None;
        if app.active_modal.is_none() {
            let mid_y = (top_y + bottom_y) * 0.5;
            let bar_rect = Rect::from_min_max(
                Pos2::new(full_rect.right() - 5.0, mid_y - 44.0),
                Pos2::new(full_rect.right() - 1.0, mid_y + 44.0),
            );
            ctx.layer_painter(egui::LayerId::new(
                Order::Foreground,
                egui::Id::unique("right_edge_peek_hint"),
            ))
            .rect_filled(bar_rect, CornerRadius::same(3), app.theme.accent_soft(135));
        }
        return;
    }

    let width = app.theme.inspector_width.clamp(280.0, 480.0);
    let area_resp = egui::Area::new(egui::Id::unique("right_inspector_peek_overlay"))
        .order(Order::Foreground)
        .fixed_pos(Pos2::new(
            (full_rect.right() - width - 6.0).max(full_rect.left() + 8.0),
            top_y,
        ))
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.set_height(height);
            glass_panel_overlay_frame(&app.theme).show(ui, |ui| {
                ui.set_width((width - 20.0).max(200.0));
                ui.set_min_height((height - 20.0).max(100.0));
                ui.set_max_height((height - 20.0).max(100.0));
                render_inspector_contents(ctx, ui, app);
            });
        });
    app.inspector_hover_rect = Some(area_resp.response.rect);
}

fn render_inspector_contents(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("属性与取证检视").strong().color(TEXT_PRIMARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let pin_label = if app.theme.inspector_pinned {
                "自动隐藏"
            } else {
                "固定常驻"
            };
            let pin_btn = egui::Button::new(
                RichText::new(pin_label)
                    .size((app.theme.font_size - 2.0).max(10.0))
                    .color(if app.theme.inspector_pinned {
                        TEXT_MUTED
                    } else {
                        app.theme.accent()
                    }),
            )
            .fill(if app.theme.inspector_pinned {
                app.theme.surface_subtle()
            } else {
                app.theme.accent_soft(42)
            })
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(0.0, 18.0));
            if ui
                .add(pin_btn)
                .on_hover_text(if app.theme.inspector_pinned {
                    "切换为自动隐藏：鼠标移至窗口右边缘时弹出"
                } else {
                    "固定右侧检视器常驻显示"
                })
                .clicked()
            {
                app.theme.inspector_pinned = !app.theme.inspector_pinned;
                app.inspector_peek_open = false;
                app.inspector_leave_at = None;
            }
        });
    });
    ui.horizontal(|ui| {
        ui.label(RichText::new("时间解译基准:").small().color(TEXT_MUTED));
        let epochs = &app.timestamp_epochs;
        egui::ComboBox::from_id_salt("epoch_select")
            .selected_text(if app.manual_epoch == "auto" {
                "自动识别"
            } else {
                app.manual_epoch.as_str()
            })
            .width(120.0)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut app.manual_epoch, "auto".to_string(), "自动识别");
                for ep in epochs {
                    ui.selectable_value(&mut app.manual_epoch, ep.id.clone(), ep.label_zh.clone());
                }
            });
    });
    ui.add_space(6.0);

    // E-11: Cheap Arc::clone instead of per-frame deep clone
    let selected = app.selected_row_idx.and_then(|idx| {
        let page = app.rows_page.as_ref().map(Arc::clone)?;
        let schema = app.active_schema.as_ref().map(Arc::clone)?;
        if idx < page.rows.len() {
            Some((idx, schema, page))
        } else {
            None
        }
    });

    let Some((row_idx, schema, page)) = selected else {
        ui.label(
                        RichText::new(
                            "在表格中点击任意行以查看字段详情、时间戳自动解译、CoreData 墓碑自动对照、BLOB 解码链及物理偏移定位",
                        )
                        .small()
                        .color(TEXT_MUTED),
                    );
        return;
    };

    let row = &page.rows[row_idx];
    // E-11: Cache timestamp candidates once per selected row
    app.ensure_row_timestamps_cached(&schema, row, row_idx);

    // E-09: Extract ACHANGE / ZTOMBSTONE* context automatically
    let tombstone_ctx = extract_tombstone_context(&schema, row, app.active_coredata_entities());

    let mut locate_rowid: Option<i64> = None;
    let mut decode_blob_req: Option<RawTarget> = None;
    let mut jump_blob_hex: Option<RawTarget> = None;
    let mut tombstone_req: Option<TombstoneContext> = None;

    // Row-level actions
    ui.horizontal_wrapped(|ui| {
        if let Some(rid) = row.rowid {
            if ui.small_button("定位物理偏移").clicked() {
                locate_rowid = Some(rid);
            }
        }
        if let Some(ref tc) = tombstone_ctx {
            if ui
                .add_enabled(
                    !app.tombstone_loading,
                    egui::Button::new("一键还原原行 / 查现存行").small(),
                )
                .clicked()
            {
                tombstone_req = Some(tc.clone());
            }
            if app.tombstone_loading {
                ui.spinner();
            }
        }
    });
    ui.add_space(6.0);

    ScrollArea::vertical()
                    .id_salt("inspector_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // CoreData ACHANGE / ZTOMBSTONE automatic summary card
                        if let Some(ref tc) = tombstone_ctx {
                            glass_card_frame(&app.theme).show(ui, |ui| {
                                let op_label = match tc.change_type {
                                    Some(0) => "新增 (0)",
                                    Some(1) => "更新 (1)",
                                    Some(2) => "删除 (2)",
                                    Some(other) => {
                                        ui.label(
                                            RichText::new(format!("操作类型: {other}"))
                                                .small()
                                                .color(TEXT_MUTED),
                                        );
                                        "未知"
                                    }
                                    None => "未标明",
                                };
                                ui.label(
                                    RichText::new("CoreData 墓碑自动对照 (ACHANGE)")
                                        .strong()
                                        .color(app.theme.accent()),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "目标表: {} (Z_ENT={:?}) · Z_PK={} · {}",
                                        tc.resolved_table
                                            .as_deref()
                                            .unwrap_or("未解析（无 Z_PRIMARYKEY）"),
                                        tc.entity_id,
                                        tc.entity_pk,
                                        op_label
                                    ))
                                    .small()
                                    .color(if tc.change_type == Some(2) {
                                        STATUS_DANGER
                                    } else {
                                        TEXT_PRIMARY
                                    }),
                                );
                                if !tc.tombstone_values.is_empty() {
                                    for (col, val) in &tc.tombstone_values {
                                        ui.label(
                                            RichText::new(format!("  {col} = {val}"))
                                                .small()
                                                .monospace()
                                                .color(TEXT_SECONDARY),
                                        );
                                    }
                                } else {
                                    ui.label(
                                        RichText::new("  本行 ZTOMBSTONE* 列全为 NULL（将按表名 + rowid 检索）")
                                            .small()
                                            .color(TEXT_MUTED),
                                    );
                                }
                                if let Some(ref tok) = tc.best_token {
                                    ui.label(
                                        RichText::new(format!("  候选 Token（仅用于展示/回退排序）: {tok}"))
                                            .small()
                                            .color(STATUS_OK),
                                    );
                                }
                            });
                            ui.add_space(6.0);
                        }

                        // E-09: Partitioned Tombstone Restore Result
                        if let Some(tv) = &app.tombstone_view {
                            glass_card_frame(&app.theme).show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "墓碑原行还原结果 (Z_ENT={:?}, Z_PK={}{})",
                                        tv.entity_id,
                                        tv.entity_pk,
                                        tv.resolved_table
                                            .as_deref()
                                            .map(|t| format!(" · 表 {t}"))
                                            .unwrap_or_default()
                                    ))
                                    .strong()
                                    .color(TEXT_PRIMARY),
                                );
                                if tv.used_token_filter {
                                    if let Some(ref tok) = tv.query_token {
                                        ui.label(
                                            RichText::new(format!("服务端过滤词: {tok}"))
                                                .small()
                                                .color(TEXT_MUTED),
                                        );
                                    }
                                } else {
                                    ui.label(
                                        RichText::new("检索方式: 按目标表 + rowid 定向扫描（含同表 Freeblock / UnallocatedGap 删除候选）")
                                            .small()
                                            .color(TEXT_MUTED),
                                    );
                                }
                                if tv.truncated {
                                    ui.label(
                                        RichText::new("⚠ 扫描已达 4096 页 / 500 条预算上限，可能存在更多历史帧")
                                            .small()
                                            .color(STATUS_WARN),
                                    );
                                }

                                // 1. Live row still present in target table
                                if let Some(ref live) = tv.live_row {
                                    ui.label(
                                        RichText::new("✓ 目标表现存原行（仍存活）")
                                            .small()
                                            .strong()
                                            .color(STATUS_OK),
                                    );
                                    let line = live
                                        .iter()
                                        .map(|(k, v)| format!("{k}={v}"))
                                        .collect::<Vec<_>>()
                                        .join(" | ");
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(line).small().color(TEXT_PRIMARY),
                                        )
                                        .selectable(true),
                                    );
                                }

                                // 2. Exact matches (table_name + rowid)
                                if !tv.exact_matches.is_empty() {
                                    ui.label(
                                        RichText::new(format!(
                                            "✓ 精确匹配历史原行（表名 + rowid，{} 条）",
                                            tv.exact_matches.len()
                                        ))
                                        .small()
                                        .strong()
                                        .color(STATUS_OK),
                                    );
                                    for rec in &tv.exact_matches {
                                        render_recovered_rec_line(ui, rec);
                                    }
                                } else if tv.live_row.is_none()
                                    && tv.same_table_freeblock_matches.is_empty()
                                {
                                    ui.label(
                                        RichText::new("未找到精确匹配 (表名 + rowid) 的历史原行")
                                            .small()
                                            .color(TEXT_MUTED),
                                    );
                                }

                                // 2b. Same-table Freeblock / UnallocatedGap overwritten-header rows (rowid == -1)
                                if !tv.same_table_freeblock_matches.is_empty() {
                                    egui::CollapsingHeader::new(
                                        RichText::new(format!(
                                            "同表 Freeblock / UnallocatedGap 删除候选（{} 条，rowid 被覆盖）",
                                            tv.same_table_freeblock_matches.len()
                                        ))
                                        .small()
                                        .color(STATUS_WARN),
                                    )
                                    .default_open(tv.exact_matches.is_empty())
                                    .show(ui, |ui| {
                                        for rec in &tv.same_table_freeblock_matches {
                                            render_recovered_rec_line(ui, rec);
                                        }
                                    });
                                }

                                // 3. Unresolved table rowid matches (NEVER labeled exact!)
                                if !tv.unresolved_table_matches.is_empty() {
                                    egui::CollapsingHeader::new(
                                        RichText::new(format!(
                                            "表未解析同 rowid 候选（{} 条，需人工核对表结构）",
                                            tv.unresolved_table_matches.len()
                                        ))
                                        .small()
                                        .color(STATUS_WARN),
                                    )
                                    .show(ui, |ui| {
                                        for rec in &tv.unresolved_table_matches {
                                            render_recovered_rec_line(ui, rec);
                                        }
                                    });
                                }

                                // 4. Fallback token candidates
                                if !tv.fallback_candidates.is_empty() {
                                    egui::CollapsingHeader::new(
                                        RichText::new(format!(
                                            "同 Token 候选（未精确匹配，{} 条）",
                                            tv.fallback_candidates.len()
                                        ))
                                        .small()
                                        .color(TEXT_SECONDARY),
                                    )
                                    .show(ui, |ui| {
                                        for rec in &tv.fallback_candidates {
                                            render_recovered_rec_line(ui, rec);
                                        }
                                    });
                                }
                            });
                            ui.add_space(6.0);
                        }

                        // Row fields list (E-11: truncated large text + cached timestamps)
                        for (idx, field) in schema.fields.iter().enumerate() {
                            let cell = row.values.get(idx).unwrap_or(&CellValue::Null);
                            glass_card_frame(&app.theme).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&field.name)
                                            .small()
                                            .strong()
                                            .color(TEXT_SECONDARY),
                                    );
                                    ui.label(
                                        RichText::new(&field.declared_type)
                                            .small()
                                            .color(TEXT_MUTED),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("复制").clicked() {
                                                let txt = match cell {
                                                    CellValue::Text(s) => s.clone(),
                                                    _ => format_cell_short(cell),
                                                };
                                                ctx.copy_text(txt);
                                            }
                                        },
                                    );
                                });

                                match cell {
                                    CellValue::BlobRef {
                                        id,
                                        len,
                                        preview_hex,
                                    } => {
                                        ui.label(
                                            RichText::new(format!(
                                                "BLOB {} B ({})",
                                                len, preview_hex
                                            ))
                                            .small()
                                            .color(TYPE_BLOB),
                                        );
                                        ui.horizontal(|ui| {
                                            if ui.small_button("解码链").clicked() {
                                                decode_blob_req =
                                                    Some(RawTarget::Blob(id.clone()));
                                            }
                                            if ui.small_button("在 Hex 中查看").clicked() {
                                                jump_blob_hex = Some(RawTarget::Blob(id.clone()));
                                            }
                                        });
                                    }
                                    CellValue::Text(s) => {
                                        let expanded = app.expanded_text_fields.contains(&idx);
                                        // N-18: Cache `(char_count, preview)` once per selected row field.
                                        let (char_len, preview) =
                                            app.cached_inspector_text.entry(idx).or_insert_with(
                                                || {
                                                    if s.len() <= MAX_INSPECTOR_TEXT_CHARS {
                                                        (s.chars().count(), String::new())
                                                    } else {
                                                        let mut count = 0usize;
                                                        let mut cut = s.len();
                                                        for (b_idx, _) in s.char_indices() {
                                                            if count == MAX_INSPECTOR_EXPANDED_CHARS
                                                            {
                                                                cut = b_idx;
                                                            }
                                                            count += 1;
                                                        }
                                                        (count, s[..cut].to_string())
                                                    }
                                                },
                                            );
                                        let char_len = *char_len;
                                        if char_len > MAX_INSPECTOR_TEXT_CHARS && !expanded {
                                            let short_preview = if preview.len()
                                                <= MAX_INSPECTOR_TEXT_CHARS
                                            {
                                                preview.as_str()
                                            } else if let Some((b_idx, _)) = preview
                                                .char_indices()
                                                .nth(MAX_INSPECTOR_TEXT_CHARS)
                                            {
                                                &preview[..b_idx]
                                            } else {
                                                preview.as_str()
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!("{short_preview}…"))
                                                        .color(TEXT_PRIMARY),
                                                )
                                                .selectable(true),
                                            );
                                            if ui
                                                .small_button(format!(
                                                    "展开全文（共 {char_len} 字符，内联上限 {MAX_INSPECTOR_EXPANDED_CHARS}）"
                                                ))
                                                .clicked()
                                            {
                                                app.expanded_text_fields.insert(idx);
                                            }
                                        } else if expanded && char_len > MAX_INSPECTOR_EXPANDED_CHARS
                                        {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!("{preview}…"))
                                                        .color(TEXT_PRIMARY),
                                                )
                                                .selectable(true),
                                            );
                                            ui.label(
                                                RichText::new(format!(
                                                    "⚠ 内联展开已截断：仅渲染前 {MAX_INSPECTOR_EXPANDED_CHARS} 字符（共 {char_len} 字符，剩余 {} 字符未显示）",
                                                    char_len - MAX_INSPECTOR_EXPANDED_CHARS
                                                ))
                                                .small()
                                                .color(STATUS_WARN),
                                            );
                                            ui.horizontal(|ui| {
                                                if ui
                                                    .small_button(format!(
                                                        "复制完整值（{char_len} 字符）"
                                                    ))
                                                    .clicked()
                                                {
                                                    ui.ctx().copy_text(s.clone());
                                                }
                                                if ui.small_button("收起").clicked() {
                                                    app.expanded_text_fields.remove(&idx);
                                                }
                                            });
                                        } else {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(s).color(TEXT_PRIMARY),
                                                )
                                                .selectable(true),
                                            );
                                        }
                                        if cell_contains_truncated_line_marker(cell) {
                                            ui.label(
                                                RichText::new(
                                                    "⚠ 该值包含 [已截断，单行超过 256 KiB] 标记：超长行已分段截断",
                                                )
                                                .small()
                                                .color(STATUS_WARN),
                                            );
                                        }
                                    }
                                    _ => {
                                        let val_txt = format_cell_short(cell);
                                        let color = match cell {
                                            CellValue::Int(_) | CellValue::Float(_) => TYPE_INT,
                                            _ => TEXT_PRIMARY,
                                        };
                                        ui.add(
                                            egui::Label::new(RichText::new(&val_txt).color(color))
                                                .selectable(true),
                                        );
                                    }
                                }

                                // Cached timestamp candidates (E-11)
                                if let Some(cands) = app.cached_row_timestamps.get(idx) {
                                    for c in cands.iter().take(2) {
                                        ui.label(
                                            RichText::new(format!(
                                                "⏱ {} → {}",
                                                c.label_zh, c.display_local
                                            ))
                                            .small()
                                            .color(STATUS_OK),
                                        );
                                    }
                                }
                            });
                            ui.add_space(4.0);
                        }

                        // BLOB decode chain tree + .binpb FileDescriptorSet GUI import (v0.4.0)
                        if app.blob_decode_loading
                            || !app.blob_decode_nodes.is_empty()
                            || !app.pb_descriptor_messages.is_empty()
                        {
                            ui.add_space(6.0);
                            let mut pick_desc = false;
                            let mut clear_desc = false;
                            let mut run_desc_decode = false;
                            glass_card_frame(&app.theme).show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("BLOB 递归解码链")
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    if app.blob_decode_loading {
                                        ui.spinner();
                                    }
                                });
                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .add_enabled(
                                            !app.pb_descriptor_loading,
                                            egui::Button::new("导入 .binpb…").small(),
                                        )
                                        .clicked()
                                    {
                                        pick_desc = true;
                                    }
                                    if app.pb_descriptor_loading {
                                        ui.spinner();
                                    }
                                    if !app.pb_descriptor_messages.is_empty() {
                                        let mut selected_msg = app.pb_descriptor_selected_msg.clone();
                                        {
                                            let msgs = &app.pb_descriptor_messages;
                                            egui::ComboBox::from_id_salt("pb_desc_msg_combo")
                                                .selected_text(&selected_msg)
                                                .width(140.0)
                                                .show_ui(ui, |ui| {
                                                    for m in msgs {
                                                        ui.selectable_value(
                                                            &mut selected_msg,
                                                            m.clone(),
                                                            m,
                                                        );
                                                    }
                                                });
                                        }
                                        if selected_msg != app.pb_descriptor_selected_msg {
                                            // DS-07: switching message type clears old typed nodes
                                            // and invalidates in-flight decodes for the old type.
                                            app.set_pb_descriptor_message(selected_msg);
                                        }
                                        if ui
                                            .add_enabled(
                                                app.blob_decode_target.is_some()
                                                    && !app.blob_decode_loading,
                                                egui::Button::new("按描述符解码").small(),
                                            )
                                            .clicked()
                                        {
                                            run_desc_decode = true;
                                        }
                                        if ui.small_button("清除").clicked() {
                                            clear_desc = true;
                                        }
                                    }
                                });
                                for (i, node) in app.blob_decode_nodes.iter().enumerate() {
                                    render_decode_node(ui, node, i, 0);
                                }
                            });
                            if pick_desc {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Protobuf FileDescriptorSet", &["binpb", "desc", "pb"])
                                    .pick_file()
                                {
                                    app.load_pb_descriptor(ctx, path.to_string_lossy().into_owned());
                                }
                            }
                            if clear_desc {
                                app.clear_pb_descriptor();
                            }
                            if run_desc_decode {
                                if let Some(target) = app.blob_decode_target.clone() {
                                    app.decode_blob_target_with_descriptor(ctx, target);
                                }
                            }
                        }
                    });

    if let Some(rid) = locate_rowid {
        app.locate_selected_row(ctx, rid);
    }
    if let Some(target) = decode_blob_req {
        app.decode_blob_target(ctx, target);
    }
    if let Some(target) = jump_blob_hex {
        app.jump_to_hex(ctx, target, 0, None);
    }
    if let Some(tc) = tombstone_req {
        app.run_tombstone_restore(ctx, &tc);
    }
}

fn render_recovered_rec_line(ui: &mut egui::Ui, rec: &futileviewer_format_sqlite::RecoveredRecord) {
    let is_wal = rec.wal_frame_index.is_some();
    let card_fill = if is_wal {
        Color32::from_rgba_unmultiplied(255, 249, 236, 242)
    } else {
        Color32::from_rgba_unmultiplied(242, 249, 255, 242)
    };
    let card_stroke = if is_wal {
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(245, 158, 11, 72))
    } else {
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(14, 165, 233, 60))
    };
    let text = format!(
        "页#{} {} rowid={}: {}",
        rec.page_number,
        rec.table_name.as_deref().unwrap_or("未知表"),
        if rec.rowid == -1 {
            "未知(被覆盖)".to_string()
        } else {
            rec.rowid.to_string()
        },
        rec.fields
            .iter()
            .map(|f| format!("{}={}", f.name, f.value))
            .collect::<Vec<_>>()
            .join(" | ")
    );
    egui::Frame::new()
        .fill(card_fill)
        .stroke(card_stroke)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} · rowid={}",
                        rec.table_name.as_deref().unwrap_or("未知表"),
                        if rec.rowid == -1 {
                            "未知".to_string()
                        } else {
                            rec.rowid.to_string()
                        }
                    ))
                    .small()
                    .strong()
                    .color(if is_wal {
                        Color32::from_rgb(146, 64, 14)
                    } else {
                        TEXT_PRIMARY
                    }),
                );
                if let Some(wf) = rec.wal_frame_index {
                    egui::Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(254, 243, 199, 240))
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(egui::Margin::symmetric(5, 1))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("WAL帧#{wf}"))
                                    .size(10.5)
                                    .color(STATUS_WARN),
                            );
                        });
                }
                ui.label(
                    RichText::new(format!("P#{} · 0x{:X}", rec.page_number, rec.file_offset))
                        .size(10.5)
                        .color(TEXT_MUTED),
                );
                if ui.small_button("复制").clicked() {
                    ui.ctx().copy_text(text.clone());
                }
            });
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
                for f in &rec.fields {
                    egui::Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(255, 255, 255, 238))
                        .stroke(Stroke::new(
                            1.0,
                            Color32::from_rgba_unmultiplied(14, 116, 180, 28),
                        ))
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(egui::Margin::symmetric(5, 2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 1.0;
                                ui.label(
                                    RichText::new(format!("{}=", f.name))
                                        .size(10.5)
                                        .monospace()
                                        .color(TEXT_MUTED),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&f.value)
                                            .size(10.5)
                                            .monospace()
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    )
                                    .selectable(true),
                                );
                            });
                        });
                }
            });
        });
    ui.add_space(3.0);
}

fn render_decode_node(ui: &mut egui::Ui, node: &DecodeNode, idx: usize, depth: usize) {
    let val_preview = node
        .value
        .as_deref()
        .or(node.preview.as_deref())
        .unwrap_or("");
    let title = if val_preview.is_empty() {
        format!("{} [{}]", node.label, node.kind)
    } else {
        format!("{} [{}]: {}", node.label, node.kind, val_preview)
    };
    let color = if node.kind.eq_ignore_ascii_case("warning") {
        STATUS_WARN
    } else {
        TEXT_PRIMARY
    };
    if node.children.is_empty() {
        ui.label(RichText::new(title).small().color(color));
    } else {
        egui::CollapsingHeader::new(RichText::new(title).small().color(color))
            .id_salt(format!("dec_{depth}_{idx}_{}", node.label))
            .default_open(depth < 2)
            .show(ui, |ui| {
                for (ci, child) in node.children.iter().enumerate() {
                    render_decode_node(ui, child, ci, depth + 1);
                }
            });
    }
}
