use std::sync::atomic::Ordering;
use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Vec2,
};
use egui_extras::{Column, TableBuilder};
use futileviewer_model::ByteSpan;
use futileviewer_service::{BlobExportMode, ExportFormat, HashState, RawTarget, SqlCipherParams};

use crate::state::{
    format_cell_short, normalize_sqlcipher_key, recovery_fragment_target, FutileViewerApp,
    ModalKind, ModalResizeEdge, TIMEZONE_OPTIONS,
};
use crate::theme::{
    apply_visuals, glass_card_frame, glass_modal_shell_frame, ThemeConfig, ThemePreset,
    ACCENT_SWATCHES, STATUS_DANGER, STATUS_OK, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY, TYPE_INT,
};

pub fn render_active_modal(ctx: &egui::Context, app: &mut FutileViewerApp) {
    // E-12: Only close modal on Escape when no TextEdit/IME has keyboard focus
    if app.active_modal.is_some()
        && !ctx.egui_wants_keyboard_input()
        && ctx.input(|i| i.key_pressed(egui::Key::Escape))
    {
        app.switch_modal(ctx, None);
        return;
    }

    let Some(modal) = app.active_modal else {
        return;
    };

    let mut open = true;
    let (title, default_size) = match modal {
        ModalKind::PageExplorer => ("SQLite 页结构与删除记录恢复", Vec2::new(860.0, 580.0)),
        ModalKind::ByteSearch => ("原始字节搜索 (主文件 / WAL)", Vec2::new(740.0, 510.0)),
        ModalKind::SqlConsole => ("只读 SQL 控制台", Vec2::new(800.0, 540.0)),
        ModalKind::SqlCipher => ("打开 SQLCipher 加密数据库", Vec2::new(540.0, 420.0)),
        ModalKind::Export => ("导出当前查询结果", Vec2::new(520.0, 340.0)),
        ModalKind::Plugin => ("独立进程插件 (JSON-RPC)", Vec2::new(700.0, 490.0)),
        ModalKind::Timeline => ("通用取证时间线视图", Vec2::new(860.0, 560.0)),
        ModalKind::Diff => ("跨表 / WAL 差异对比 (Diff)", Vec2::new(820.0, 560.0)),
        ModalKind::CommandPalette => ("命令面板 (Ctrl+K)", Vec2::new(560.0, 420.0)),
        ModalKind::Alias => ("字段值别名便签", Vec2::new(520.0, 430.0)),
        ModalKind::SessionLog => ("取证操作审计日志与哈希链", Vec2::new(740.0, 490.0)),
        ModalKind::Appearance => ("外观、时区与 Sky Glass 壁纸设置", Vec2::new(500.0, 460.0)),
    };

    // Position every modal centered cleanly BELOW the dynamic top titlebar (never covering top pills!)
    let content = ctx.content_rect();
    let top_inset = (app.titlebar_height + 6.0).max(46.0);
    let work_area = Rect::from_min_max(
        Pos2::new(content.left() + 10.0, content.top() + top_inset),
        Pos2::new(
            (content.right() - 10.0).max(content.left() + 300.0),
            (content.bottom() - 32.0).max(content.top() + 260.0),
        ),
    );
    let clamped_w = default_size.x.min(work_area.width() - 16.0);
    let clamped_h = default_size.y.min(work_area.height() - 16.0);
    let min_size = Vec2::new(
        360.0_f32.min(work_area.width()),
        220.0_f32.min(work_area.height()),
    );
    let default_rect = Rect::from_center_size(work_area.center(), Vec2::new(clamped_w, clamped_h));
    let modal_id = egui::Id::NULL.with(("futileviewer_modal", modal.id_str()));

    let mut rect = app
        .modal_rects
        .get(modal.id_str())
        .copied()
        .unwrap_or(default_rect);
    rect = clamp_modal_rect(rect, work_area, min_size);

    // N-40: Custom 8-direction modal resizing along the outer perimeter so ALL 4 edges and
    // 4 corners resize independently with the opposite edge anchored (zero symmetric drift).
    let (pointer_pos, primary_pressed, primary_down) = ctx.input(|i| {
        (
            i.pointer.interact_pos().or(i.pointer.hover_pos()),
            i.pointer.primary_pressed(),
            i.pointer.primary_down(),
        )
    });
    if let Some((edge, start_pos, start_rect)) = app.modal_resize_drag {
        if primary_down {
            if let Some(pos) = pointer_pos {
                rect = apply_modal_resize(start_rect, edge, pos - start_pos, work_area, min_size);
                app.modal_rects.insert(modal.id_str(), rect);
            }
            ctx.set_cursor_icon(modal_resize_cursor(edge));
        } else {
            app.modal_resize_drag = None;
        }
    } else if let Some(pos) = pointer_pos {
        if let Some(edge) = hit_test_modal_resize_edge(rect, pos) {
            ctx.set_cursor_icon(modal_resize_cursor(edge));
            if primary_pressed {
                app.modal_resize_drag = Some((edge, pos, rect));
            }
        }
    }
    let active_source_name = app.active_source().map(|s| s.name.clone());
    let header_fill = app.theme.surface_modal_header();
    let hairline_strong = app.theme.hairline_strong();
    let title_font_sz = app.theme.font_size + 1.0;

    let subtitle = active_source_name.as_deref().filter(|_| {
        matches!(
            modal,
            ModalKind::PageExplorer
                | ModalKind::ByteSearch
                | ModalKind::SqlConsole
                | ModalKind::Export
        )
    });
    // N-44: Form/short/unbounded modals use a vertical ScrollArea bound to the exact
    // remaining body rect so short content stays centered and tall content scrolls instead
    // of pushing the egui Window past `rect`. Modals that already host a full-height inner
    // scroll view / virtualized table fill the exact clipped body rect directly.
    let scroll_body = matches!(
        modal,
        ModalKind::SqlCipher
            | ModalKind::Export
            | ModalKind::Plugin
            | ModalKind::Alias
            | ModalKind::Appearance
    );

    let (_win_resp, close_clicked, drag_delta) = show_fixed_modal_shell(
        ctx,
        modal_id,
        title,
        subtitle,
        rect,
        glass_modal_shell_frame(&app.theme),
        header_fill,
        hairline_strong,
        title_font_sz,
        app.modal_resize_drag.is_some(),
        scroll_body,
        |ui| match modal {
            ModalKind::PageExplorer => render_page_explorer(ctx, ui, app),
            ModalKind::ByteSearch => render_byte_search(ctx, ui, app),
            ModalKind::SqlConsole => render_sql_console(ctx, ui, app),
            ModalKind::SqlCipher => render_sqlcipher_modal(ctx, ui, app),
            ModalKind::Export => render_export_modal(ctx, ui, app),
            ModalKind::Plugin => render_plugin_modal(ctx, ui, app),
            ModalKind::Timeline => crate::timeline::render_timeline_modal(ctx, ui, app),
            ModalKind::Diff => crate::diff_view::render_diff_modal(ctx, ui, app),
            ModalKind::CommandPalette => render_command_palette(ctx, ui, app),
            ModalKind::Alias => render_alias_modal(ui, app),
            ModalKind::SessionLog => render_session_log_modal(ctx, ui, app),
            ModalKind::Appearance => render_appearance_modal(ctx, ui, app),
        },
    );
    if close_clicked {
        open = false;
    }

    if drag_delta != Vec2::ZERO {
        let moved = clamp_modal_rect(rect.translate(drag_delta), work_area, min_size);
        app.modal_rects.insert(modal.id_str(), moved);
    } else if app.modal_rects.contains_key(modal.id_str()) {
        app.modal_rects.insert(modal.id_str(), rect);
    }

    if !open {
        app.switch_modal(ctx, None);
    }
}

/// Renders a frameless custom-header modal whose outer window rect is strictly fixed to `rect`.
///
/// Workaround for egui 0.38.1 `Window` forcing `Resize::with_stroke(false)` + `resizable(false)`,
/// which causes `Resize::end` to size the window from `last_content_size` instead of `.fixed_size`
/// (N-44). Allocating the exact remaining body rect and isolating body layout in a clipped child
/// UI guarantees that actual `response.rect` always equals `rect` regardless of content height.
#[allow(clippy::too_many_arguments)]
fn show_fixed_modal_shell(
    ctx: &egui::Context,
    modal_id: egui::Id,
    title: &str,
    subtitle: Option<&str>,
    rect: Rect,
    shell_frame: egui::Frame,
    header_fill: Color32,
    hairline_strong: Color32,
    title_font_sz: f32,
    is_resizing: bool,
    scroll_body: bool,
    body_fn: impl FnOnce(&mut egui::Ui),
) -> (Option<egui::InnerResponse<Option<()>>>, bool, Vec2) {
    let mut close_clicked = false;
    let mut drag_delta = Vec2::ZERO;

    let win_resp = egui::Window::new(title)
        .id(modal_id)
        .title_bar(false)
        .movable(false)
        .resizable(false)
        .collapsible(false)
        .fixed_pos(rect.min)
        .fixed_size(rect.size())
        .frame(shell_frame)
        .show(ctx, |ui| {
            ui.set_min_size(rect.size());
            ui.set_max_size(rect.size());
            ui.spacing_mut().item_spacing.y = 0.0;

            // Custom bright frosted ice-blue modal header bar
            let header_frame = egui::Frame::new()
                .fill(header_fill)
                .corner_radius(CornerRadius {
                    nw: 14,
                    ne: 14,
                    sw: 0,
                    se: 0,
                })
                .inner_margin(egui::Margin {
                    left: 16,
                    right: 12,
                    top: 10,
                    bottom: 10,
                });
            let header_resp = header_frame.show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(title)
                            .strong()
                            .size(title_font_sz)
                            .color(TEXT_PRIMARY),
                    );
                    if let Some(src_name) = subtitle {
                        ui.label(RichText::new(src_name).small().color(TEXT_MUTED));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (close_rect, close_resp) =
                            ui.allocate_exact_size(Vec2::new(28.0, 24.0), Sense::click());
                        close_resp.widget_info(|| {
                            egui::WidgetInfo::labeled(egui::Role::Button, true, "关闭弹窗")
                        });
                        if close_resp.hovered() {
                            ui.painter().rect_filled(
                                close_rect,
                                CornerRadius::same(7),
                                Color32::from_rgba_unmultiplied(239, 68, 68, 210),
                            );
                        }
                        let c = close_rect.center();
                        let x_color = if close_resp.hovered() {
                            Color32::WHITE
                        } else {
                            TEXT_SECONDARY
                        };
                        let x_stroke = Stroke::new(1.4, x_color);
                        ui.painter().line_segment(
                            [
                                Pos2::new(c.x - 4.5, c.y - 4.5),
                                Pos2::new(c.x + 4.5, c.y + 4.5),
                            ],
                            x_stroke,
                        );
                        ui.painter().line_segment(
                            [
                                Pos2::new(c.x + 4.5, c.y - 4.5),
                                Pos2::new(c.x - 4.5, c.y + 4.5),
                            ],
                            x_stroke,
                        );
                        if close_resp.on_hover_text("关闭窗口 (Esc)").clicked() {
                            close_clicked = true;
                        }

                        // Header-only drag handle occupying remaining space between title and × button
                        let drag_w = ui.available_width().max(24.0);
                        let (_drag_rect, drag_resp) =
                            ui.allocate_exact_size(Vec2::new(drag_w, 24.0), Sense::drag());
                        if drag_resp.dragged() && !is_resizing {
                            drag_delta += drag_resp.drag_delta();
                        }
                    });
                });
            });
            let hr = header_resp.response.rect;
            ui.painter().line_segment(
                [hr.left_bottom(), hr.right_bottom()],
                Stroke::new(1.0, hairline_strong),
            );

            // Reserve the exact remaining body area so Window's `Resize::end` sees `rect.size()`,
            // while isolating body layout in a clipped child UI so tall content never stretches it.
            let body_h = (rect.height() - hr.height()).max(0.0);
            let body_size = Vec2::new(rect.width(), body_h);
            let (_, body_rect) = ui.allocate_space(body_size);
            let inner_margin = 14.0_f32;
            let inner_size = Vec2::new(
                (body_size.x - inner_margin * 2.0).max(0.0),
                (body_size.y - inner_margin * 2.0).max(0.0),
            );

            let mut body_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(body_rect)
                    .layout(egui::Layout::top_down(egui::Align::LEFT)),
            );
            body_ui.set_clip_rect(body_rect.intersect(ui.clip_rect()));
            egui::Frame::new()
                .inner_margin(egui::Margin::same(inner_margin as i8))
                .show(&mut body_ui, |ui| {
                    ui.set_min_size(inner_size);
                    ui.set_max_size(inner_size);
                    ui.spacing_mut().item_spacing.y = 6.0;
                    if scroll_body {
                        ScrollArea::vertical()
                            .id_salt(modal_id.with("body_scroll"))
                            .auto_shrink([false, false])
                            .max_width(inner_size.x)
                            .max_height(inner_size.y)
                            .show(ui, body_fn);
                    } else {
                        body_fn(ui);
                    }
                });
        });

    (win_resp, close_clicked, drag_delta)
}

fn modal_resize_cursor(edge: ModalResizeEdge) -> egui::CursorIcon {
    match edge {
        ModalResizeEdge::Left | ModalResizeEdge::Right => egui::CursorIcon::ResizeHorizontal,
        ModalResizeEdge::Top | ModalResizeEdge::Bottom => egui::CursorIcon::ResizeVertical,
        ModalResizeEdge::TopLeft | ModalResizeEdge::BottomRight => egui::CursorIcon::ResizeNwSe,
        ModalResizeEdge::TopRight | ModalResizeEdge::BottomLeft => egui::CursorIcon::ResizeNeSw,
    }
}

fn hit_test_modal_resize_edge(rect: Rect, pos: Pos2) -> Option<ModalResizeEdge> {
    let outer = rect.expand(4.0);
    if !outer.contains(pos) {
        return None;
    }
    let inner = rect.shrink(6.0);
    if inner.contains(pos) {
        return None;
    }
    let corner = 12.0;
    let left = (pos.x - rect.left()).abs() <= 6.0;
    let right = (rect.right() - pos.x).abs() <= 6.0;
    let top = (pos.y - rect.top()).abs() <= 6.0;
    let bottom = (rect.bottom() - pos.y).abs() <= 6.0;
    let c_left = pos.x - rect.left() <= corner;
    let c_right = rect.right() - pos.x <= corner;
    let c_top = pos.y - rect.top() <= corner;
    let c_bottom = rect.bottom() - pos.y <= corner;

    if c_top && c_left {
        Some(ModalResizeEdge::TopLeft)
    } else if c_top && c_right {
        Some(ModalResizeEdge::TopRight)
    } else if c_bottom && c_left {
        Some(ModalResizeEdge::BottomLeft)
    } else if c_bottom && c_right {
        Some(ModalResizeEdge::BottomRight)
    } else if left {
        Some(ModalResizeEdge::Left)
    } else if right {
        Some(ModalResizeEdge::Right)
    } else if top {
        Some(ModalResizeEdge::Top)
    } else if bottom {
        Some(ModalResizeEdge::Bottom)
    } else {
        None
    }
}

pub fn clamp_modal_rect(rect: Rect, work_area: Rect, min_size: Vec2) -> Rect {
    let w = rect.width().clamp(min_size.x, work_area.width());
    let h = rect.height().clamp(min_size.y, work_area.height());
    let x = rect.min.x.clamp(
        work_area.left(),
        (work_area.right() - w).max(work_area.left()),
    );
    let y = rect.min.y.clamp(
        work_area.top(),
        (work_area.bottom() - h).max(work_area.top()),
    );
    Rect::from_min_size(Pos2::new(x, y), Vec2::new(w, h))
}

/// Apply an edge/corner resize keeping the opposite edge strictly anchored (N-40).
pub fn apply_modal_resize(
    start_rect: Rect,
    edge: ModalResizeEdge,
    delta: Vec2,
    work_area: Rect,
    min_size: Vec2,
) -> Rect {
    let mut left = start_rect.left();
    let mut right = start_rect.right();
    let mut top = start_rect.top();
    let mut bottom = start_rect.bottom();

    match edge {
        ModalResizeEdge::Left | ModalResizeEdge::TopLeft | ModalResizeEdge::BottomLeft => {
            left = (left + delta.x).clamp(work_area.left(), right - min_size.x);
        }
        ModalResizeEdge::Right | ModalResizeEdge::TopRight | ModalResizeEdge::BottomRight => {
            right = (right + delta.x).clamp(left + min_size.x, work_area.right());
        }
        ModalResizeEdge::Top | ModalResizeEdge::Bottom => {}
    }
    match edge {
        ModalResizeEdge::Top | ModalResizeEdge::TopLeft | ModalResizeEdge::TopRight => {
            top = (top + delta.y).clamp(work_area.top(), bottom - min_size.y);
        }
        ModalResizeEdge::Bottom | ModalResizeEdge::BottomLeft | ModalResizeEdge::BottomRight => {
            bottom = (bottom + delta.y).clamp(top + min_size.y, work_area.bottom());
        }
        ModalResizeEdge::Left | ModalResizeEdge::Right => {}
    }
    Rect::from_min_max(Pos2::new(left, top), Pos2::new(right, bottom))
}

fn render_page_explorer(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("关键字:").small().color(TEXT_SECONDARY));
        let resp = ui.add(
            egui::TextEdit::singleline(&mut app.recovery_query)
                .hint_text("可选：服务端过滤关键字")
                .desired_width(220.0),
        );
        ui.add(
            egui::DragValue::new(&mut app.recovery_max_pages)
                .range(64..=32768)
                .prefix("最大页数 "),
        );
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if (ui
            .add_enabled(!app.recovering, egui::Button::new("扫描恢复"))
            .clicked()
            || enter)
            && !app.recovering
        {
            app.run_recovery(ctx);
        }
        if ui
            .add_enabled(!app.recovering, egui::Button::new("清空"))
            .clicked()
        {
            app.recovery_query.clear();
            app.recovery_applied_query.clear();
            app.recovery_report = None;
            app.recovery_req_id += 1;
        }
        if app.recovering {
            ui.spinner();
            ui.label(RichText::new("正在扫描…").small().color(TEXT_MUTED));
        }
    });

    ui.add_space(6.0);

    let mut jump_offset: Option<(RawTarget, u64)> = None;
    let sid = app.active_source_id.clone();

    if let Some(rep) = app.recovery_report.as_ref().map(Arc::clone) {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(
                &mut app.recovery_tab,
                0,
                format!("结构化记录 ({})", rep.records.len()),
            );
            ui.selectable_value(
                &mut app.recovery_tab,
                1,
                format!("文本片段 ({})", rep.fragments.len()),
            );
            ui.selectable_value(
                &mut app.recovery_tab,
                2,
                format!("页列表 ({})", app.pages_list.len()),
            );
            if !app.recovery_applied_query.is_empty() {
                ui.label(
                    RichText::new(format!("服务端已按「{}」过滤", app.recovery_applied_query))
                        .small()
                        .color(app.theme.accent()),
                );
            }
            // E-10: Show ALL truncation flags (`truncated_results`, `records_truncated`, `truncated_pages`, `wal_truncated`)
            let mut trunc_notes = Vec::new();
            if rep.truncated_results {
                trunc_notes.push("片段达上限");
            }
            if rep.records_truncated {
                trunc_notes.push("记录达上限");
            }
            if rep.truncated_pages {
                trunc_notes.push("页数达上限");
            }
            if rep.wal_truncated {
                trunc_notes.push("WAL 帧达上限");
            }
            if !trunc_notes.is_empty() {
                ui.label(
                    RichText::new(format!("⚠ 截断提示: {}", trunc_notes.join(" / ")))
                        .small()
                        .color(STATUS_WARN),
                );
            }
        });
        ui.add_space(4.0);

        match app.recovery_tab {
            0 => {
                ui.label(
                    RichText::new(
                        "覆盖被覆盖的已提交 WAL 旧帧、已映射表页 Freeblock 及 UnallocatedGap；Freelist 页仅提供文本片段。",
                    )
                    .small()
                    .color(TEXT_MUTED),
                );
                ui.add_space(2.0);
                ScrollArea::vertical()
                    .id_salt("recovery_records_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for rec in &rep.records {
                            let is_wal = rec.wal_frame_index.is_some();
                            let card_fill = if is_wal {
                                Color32::from_rgba_unmultiplied(255, 249, 236, 248)
                            } else {
                                Color32::from_rgba_unmultiplied(240, 249, 255, 246)
                            };
                            let card_stroke = if is_wal {
                                Stroke::new(1.0, Color32::from_rgba_unmultiplied(245, 158, 11, 78))
                            } else {
                                Stroke::new(1.0, Color32::from_rgba_unmultiplied(14, 165, 233, 64))
                            };
                            let copy_line = rec
                                .fields
                                .iter()
                                .map(|f| format!("{}={}", f.name, f.value))
                                .collect::<Vec<_>>()
                                .join(" | ");
                            let rowid_txt = if rec.rowid == -1 {
                                "未知(被覆盖)".to_string()
                            } else {
                                rec.rowid.to_string()
                            };
                            egui::Frame::new()
                                .fill(card_fill)
                                .stroke(card_stroke)
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(egui::Margin::symmetric(11, 9))
                                .show(ui, |ui| {
                                    // Record header row matching Electron Sky Glass layout
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 7.0;
                                        ui.label(
                                            RichText::new(
                                                rec.table_name.as_deref().unwrap_or("未知表"),
                                            )
                                            .size(app.theme.font_size)
                                            .strong()
                                            .color(
                                                if is_wal {
                                                    Color32::from_rgb(146, 64, 14)
                                                } else {
                                                    app.theme.accent()
                                                },
                                            ),
                                        );
                                        ui.label(
                                            RichText::new(format!("rowid={rowid_txt}"))
                                                .small()
                                                .color(TEXT_SECONDARY),
                                        );
                                        let badge_text = if let Some(wf) = rec.wal_frame_index {
                                            format!("WAL帧#{wf}")
                                        } else {
                                            rec.region_kind.clone()
                                        };
                                        let (badge_bg, badge_fg) = if is_wal {
                                            (
                                                Color32::from_rgba_unmultiplied(254, 243, 199, 245),
                                                Color32::from_rgb(180, 83, 9),
                                            )
                                        } else {
                                            (app.theme.accent_soft(34), app.theme.accent())
                                        };
                                        egui::Frame::new()
                                            .fill(badge_bg)
                                            .corner_radius(CornerRadius::same(6))
                                            .inner_margin(egui::Margin::symmetric(6, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(badge_text)
                                                        .size(11.0)
                                                        .strong()
                                                        .color(badge_fg),
                                                );
                                            });
                                        ui.label(
                                            RichText::new(format!(
                                                "P#{} · 0x{:X}",
                                                rec.page_number, rec.file_offset
                                            ))
                                            .small()
                                            .monospace()
                                            .color(TEXT_MUTED),
                                        );

                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                ui.spacing_mut().item_spacing.x = 5.0;
                                                if let Some(ref s) = sid {
                                                    let hex_btn = egui::Button::new(
                                                        RichText::new("Hex")
                                                            .size(11.5)
                                                            .color(TEXT_SECONDARY),
                                                    )
                                                    .fill(Color32::from_rgba_unmultiplied(
                                                        255, 255, 255, 232,
                                                    ))
                                                    .stroke(Stroke::new(
                                                        1.0,
                                                        app.theme.hairline_strong(),
                                                    ))
                                                    .corner_radius(CornerRadius::same(7));
                                                    if ui
                                                        .add(hex_btn)
                                                        .on_hover_text(format!(
                                                            "跳转至 Hex 偏移 0x{:X}",
                                                            rec.file_offset
                                                        ))
                                                        .clicked()
                                                    {
                                                        let target =
                                                            if rec.wal_frame_index.is_some() {
                                                                RawTarget::SourceWal(s.clone())
                                                            } else {
                                                                RawTarget::SourceMain(s.clone())
                                                            };
                                                        jump_offset =
                                                            Some((target, rec.file_offset));
                                                    }
                                                }
                                                let copy_btn = egui::Button::new(
                                                    RichText::new("复制")
                                                        .size(11.5)
                                                        .color(TEXT_SECONDARY),
                                                )
                                                .fill(Color32::from_rgba_unmultiplied(
                                                    255, 255, 255, 232,
                                                ))
                                                .stroke(Stroke::new(1.0, app.theme.hairline()))
                                                .corner_radius(CornerRadius::same(7));
                                                if ui.add(copy_btn).clicked() {
                                                    ctx.copy_text(copy_line.clone());
                                                }
                                            },
                                        );
                                    });

                                    ui.add_space(6.0);

                                    // Chip-per-field grid matching Electron screenshot
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = Vec2::new(5.0, 5.0);
                                        let chip_stroke = if is_wal {
                                            Stroke::new(
                                                1.0,
                                                Color32::from_rgba_unmultiplied(245, 158, 11, 46),
                                            )
                                        } else {
                                            Stroke::new(
                                                1.0,
                                                Color32::from_rgba_unmultiplied(14, 116, 180, 32),
                                            )
                                        };
                                        for f in &rec.fields {
                                            egui::Frame::new()
                                                .fill(Color32::from_rgba_unmultiplied(
                                                    255, 255, 255, 245,
                                                ))
                                                .stroke(chip_stroke)
                                                .corner_radius(CornerRadius::same(6))
                                                .inner_margin(egui::Margin::symmetric(6, 3))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 1.0;
                                                        ui.label(
                                                            RichText::new(format!("{}=", f.name))
                                                                .size(11.0)
                                                                .monospace()
                                                                .color(TEXT_MUTED),
                                                        );
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(&f.value)
                                                                    .size(11.0)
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
                            ui.add_space(6.0);
                        }
                    });
            }
            1 => {
                ScrollArea::vertical()
                    .id_salt("recovery_frags_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for frag in &rep.fragments {
                            ui.horizontal(|ui| {
                                if let Some(ref s) = sid {
                                    // E-10: Route WalOldFrame fragments to SourceWal, not SourceMain!
                                    let target = recovery_fragment_target(s, &frag.region_kind);
                                    let btn_label = if matches!(target, RawTarget::SourceWal(_)) {
                                        format!("WAL 0x{:X}", frag.file_offset)
                                    } else {
                                        format!("0x{:X}", frag.file_offset)
                                    };
                                    if ui.small_button(btn_label).clicked() {
                                        jump_offset = Some((target, frag.file_offset));
                                    }
                                }
                                ui.label(
                                    RichText::new(format!(
                                        "[{}] {}",
                                        frag.region_kind, frag.text_preview
                                    ))
                                    .small()
                                    .color(TEXT_PRIMARY),
                                );
                            });
                        }
                    });
            }
            _ => render_pages_list_body(ctx, ui, app, &mut jump_offset),
        }
    } else {
        render_pages_list_body(ctx, ui, app, &mut jump_offset);
    }

    if let Some((target, off)) = jump_offset {
        let span = ByteSpan {
            offset: off,
            len: 32,
        };
        app.jump_to_hex(ctx, target, off, Some(vec![span]));
        app.active_modal = None;
    }
}

/// E-10: Paginated page list + actual `PageData` detail preview panel.
fn render_pages_list_body(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    app: &mut FutileViewerApp,
    jump_offset: &mut Option<(RawTarget, u64)>,
) {
    let mut clicked_page: Option<u32> = None;
    let mut next_start: Option<u32> = None;

    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                app.pages_start > 1 && !app.pages_loading,
                egui::Button::new("上一批 512 页"),
            )
            .clicked()
        {
            next_start = Some(app.pages_start.saturating_sub(512).max(1));
        }
        if ui
            .add_enabled(
                app.pages_list.len() >= 512 && !app.pages_loading,
                egui::Button::new("下一批 512 页"),
            )
            .clicked()
        {
            next_start = Some(app.pages_start.saturating_add(512));
        }
        if ui.button("刷新").clicked() {
            next_start = Some(app.pages_start);
        }
        ui.label(
            RichText::new(format!(
                "起始页 #{} · 当前显示 {} 页",
                app.pages_start,
                app.pages_list.len()
            ))
            .small()
            .color(TEXT_MUTED),
        );
        if app.pages_loading {
            ui.spinner();
        }
    });
    ui.add_space(4.0);

    let sid = app.active_source_id.clone();
    let header_fill = app.theme.surface_header();
    let hairline = app.theme.hairline();
    let row_even = Color32::from_rgba_unmultiplied(255, 255, 255, 96);
    let row_odd = Color32::from_rgba_unmultiplied(226, 244, 255, 58);

    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(248, 253, 255, 224))
        .stroke(egui::Stroke::new(1.0, hairline))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(2))
        .show(ui, |ui| {
            let max_table_h = if app.page_detail.is_some() {
                260.0
            } else {
                410.0
            };
            ScrollArea::vertical()
                .id_salt("pages_table_scroll")
                .max_height(max_table_h)
                .show(ui, |ui| {
                    TableBuilder::new(ui)
                        .striped(false)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::initial(64.0).at_least(52.0))
                        .column(Column::initial(104.0).at_least(86.0))
                        .column(Column::initial(148.0).at_least(110.0))
                        .column(Column::initial(64.0).at_least(50.0))
                        .column(Column::initial(96.0).at_least(76.0))
                        .column(Column::remainder().at_least(120.0))
                        .column(Column::initial(84.0).at_least(72.0))
                        .header(26.0, |mut header| {
                            for title in [
                                "页号",
                                "文件偏移",
                                "页类型",
                                "Cell 数",
                                "空闲字节",
                                "备注 / 归属",
                                "操作",
                            ] {
                                header.col(|ui| {
                                    let rect = ui.max_rect();
                                    ui.painter().rect_filled(rect, 0.0, header_fill);
                                    ui.painter().line_segment(
                                        [rect.left_bottom(), rect.right_bottom()],
                                        egui::Stroke::new(1.0, app.theme.hairline_strong()),
                                    );
                                    ui.painter().text(
                                        egui::pos2(rect.left() + 8.0, rect.center().y),
                                        egui::Align2::LEFT_CENTER,
                                        title,
                                        egui::FontId::proportional(app.theme.font_size - 1.0),
                                        TEXT_PRIMARY,
                                    );
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(25.0, app.pages_list.len(), |mut row| {
                                let p = &app.pages_list[row.index()];
                                let sel = app.selected_page_no == Some(p.page_number);
                                let bg = if sel {
                                    app.theme.accent_soft(42)
                                } else if row.index() % 2 == 0 {
                                    row_even
                                } else {
                                    row_odd
                                };
                                let page_no = p.page_number;
                                let offset = p.offset;
                                let cells = [
                                    format!("#{page_no}"),
                                    format!("0x{offset:08X}"),
                                    p.page_kind.clone(),
                                    p.cell_count
                                        .map(|c| c.to_string())
                                        .unwrap_or_else(|| "–".to_string()),
                                    p.freebytes
                                        .map(|f| f.to_string())
                                        .unwrap_or_else(|| "–".to_string()),
                                    p.label.clone().unwrap_or_default(),
                                ];
                                for (i, text) in cells.iter().enumerate() {
                                    row.col(|ui| {
                                        let rect = ui.max_rect();
                                        let resp = ui.allocate_rect(rect, egui::Sense::click());
                                        ui.painter().rect_filled(
                                            rect,
                                            0.0,
                                            if resp.hovered() && !sel {
                                                app.theme.accent_soft(22)
                                            } else {
                                                bg
                                            },
                                        );
                                        ui.painter().line_segment(
                                            [rect.left_bottom(), rect.right_bottom()],
                                            egui::Stroke::new(0.5, hairline),
                                        );
                                        let col = match i {
                                            0 => app.theme.accent(),
                                            1 => TEXT_SECONDARY,
                                            5 => STATUS_OK,
                                            _ => TEXT_PRIMARY,
                                        };
                                        ui.painter()
                                            .with_clip_rect(rect.shrink2(egui::vec2(6.0, 0.0)))
                                            .text(
                                                egui::pos2(rect.left() + 8.0, rect.center().y),
                                                egui::Align2::LEFT_CENTER,
                                                text,
                                                if i == 1 {
                                                    egui::FontId::monospace(
                                                        app.theme.font_size - 1.5,
                                                    )
                                                } else {
                                                    egui::FontId::proportional(
                                                        app.theme.font_size - 1.0,
                                                    )
                                                },
                                                col,
                                            );
                                        if resp.clicked() {
                                            clicked_page = Some(page_no);
                                        }
                                    });
                                }
                                row.col(|ui| {
                                    let rect = ui.max_rect();
                                    ui.painter().rect_filled(rect, 0.0, bg);
                                    ui.painter().line_segment(
                                        [rect.left_bottom(), rect.right_bottom()],
                                        egui::Stroke::new(0.5, hairline),
                                    );
                                    if let Some(ref src_id) = sid {
                                        if ui.small_button("跳至 Hex").clicked() {
                                            *jump_offset = Some((
                                                RawTarget::SourceMain(src_id.clone()),
                                                offset,
                                            ));
                                        }
                                    }
                                });
                            });
                        });
                });
        });

    if app.page_detail.is_some() || app.page_detail_loading {
        ui.add_space(6.0);
        glass_card_frame(&app.theme).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("页结构详情").strong().color(TEXT_PRIMARY));
                if app.page_detail_loading {
                    ui.spinner();
                }
            });
            if let Some(detail) = app.page_detail.as_ref().map(Arc::clone) {
                let s = &detail.summary;
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "页 #{} · 类型: {} · 偏移: 0x{:X} · 大小: {} B",
                            s.page_number, s.page_kind, s.offset, s.len
                        ))
                        .small()
                        .color(TEXT_SECONDARY),
                    );
                    if let Some(cells) = s.cell_count {
                        ui.label(
                            RichText::new(format!(
                                "Cell: {cells} · 空闲字节: {}",
                                s.freebytes.unwrap_or(0)
                            ))
                            .small()
                            .color(TEXT_MUTED),
                        );
                    }
                    if let Some(ref lbl) = s.label {
                        ui.label(
                            RichText::new(format!("归属: {lbl}"))
                                .small()
                                .color(STATUS_OK),
                        );
                    }
                    if let Some(ref src_id) = sid {
                        if ui.small_button("在 Hex 视图中打开此页").clicked() {
                            *jump_offset = Some((RawTarget::SourceMain(src_id.clone()), s.offset));
                        }
                    }
                    if ui.small_button("复制 Hex").clicked() {
                        let preview_len = detail.raw_bytes.len().min(512);
                        let dump = detail.raw_bytes[..preview_len]
                            .chunks(16)
                            .enumerate()
                            .map(|(row_i, chunk)| {
                                let off = s.offset + (row_i as u64) * 16;
                                let hex: String = chunk
                                    .iter()
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let ascii: String = chunk
                                    .iter()
                                    .map(|&b| {
                                        if (0x20..=0x7E).contains(&b) {
                                            b as char
                                        } else {
                                            '.'
                                        }
                                    })
                                    .collect();
                                format!("{off:08X}  {hex:<47}  |{ascii}|")
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                        ctx.copy_text(dump);
                        app.set_toast(false, "已复制页前 512 字节 Hex");
                    }
                });
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt("page_detail_hex")
                    .max_height(150.0)
                    .show(ui, |ui| {
                        let preview_len = detail.raw_bytes.len().min(512);
                        for (row_i, chunk) in detail.raw_bytes[..preview_len].chunks(16).enumerate()
                        {
                            let off = s.offset + (row_i as u64) * 16;
                            let hex: String = chunk
                                .iter()
                                .map(|b| format!("{b:02X}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            let ascii: String = chunk
                                .iter()
                                .map(|&b| {
                                    if (0x20..=0x7E).contains(&b) {
                                        b as char
                                    } else {
                                        '.'
                                    }
                                })
                                .collect();
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{off:08X}  {hex:<47}  |{ascii}|"))
                                        .monospace()
                                        .small()
                                        .color(TEXT_PRIMARY),
                                )
                                .selectable(true),
                            );
                        }
                    });
            }
        });
    }

    if let Some(start) = next_start {
        app.load_pages(ctx, start);
    }
    if let Some(pno) = clicked_page {
        app.load_page_detail(ctx, pno);
    }
}

fn render_byte_search(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    // E-02: Single-flight throttled poll (never spawns threads on every frame)
    app.poll_byte_search_if_due(ctx);

    ui.horizontal_wrapped(|ui| {
        ui.selectable_value(&mut app.search_target_kind, 0, "主文件");
        ui.selectable_value(&mut app.search_target_kind, 1, "WAL");
        ui.separator();
        ui.selectable_value(&mut app.search_mode_kind, 0, "文本");
        ui.selectable_value(&mut app.search_mode_kind, 1, "Hex");
        ui.selectable_value(&mut app.search_mode_kind, 2, "正则");
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        let resp = ui.add(
            egui::TextEdit::singleline(&mut app.search_query)
                .hint_text("输入搜索文本 / Hex 字节序列 / 正则…")
                .desired_width(340.0),
        );
        if app.search_mode_kind == 0 {
            ui.checkbox(&mut app.search_ignore_case, "忽略大小写");
        }
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("开始搜索").clicked() || enter {
            app.start_byte_search(ctx);
        }
        if app
            .search_status
            .as_ref()
            .is_some_and(|s| s.state == "running")
            && ui.button("取消").clicked()
        {
            app.cancel_and_reset_byte_search();
        }
    });

    if let Some(st) = &app.search_status {
        ui.label(
            RichText::new(format!(
                "状态: {} · 命中 {} 处 · 已扫描 {} / {} B",
                st.state, st.hit_count, st.scanned_bytes, st.total_bytes
            ))
            .small()
            .color(TEXT_MUTED),
        );
    }

    ui.add_space(6.0);
    let mut jump: Option<(RawTarget, u64, u64)> = None;
    let target_opt = app.active_search_target.clone();
    let show_wal = app.search_hits.iter().any(|h| h.wal_frame.is_some());

    ScrollArea::vertical()
        .id_salt("byte_search_hits")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for hit in &app.search_hits {
                ui.horizontal(|ui| {
                    if let Some(ref t) = target_opt {
                        if ui
                            .selectable_label(
                                false,
                                RichText::new(format!("0x{:08X}", hit.offset))
                                    .monospace()
                                    .color(TYPE_INT),
                            )
                            .clicked()
                        {
                            jump = Some((t.clone(), hit.offset, hit.len as u64));
                        }
                    }
                    if show_wal {
                        if let Some(wf) = hit.wal_frame {
                            ui.label(
                                RichText::new(format!("WAL#{wf}"))
                                    .small()
                                    .color(STATUS_WARN),
                            );
                        }
                    }
                    ui.label(
                        RichText::new(&hit.preview_hex)
                            .small()
                            .monospace()
                            .color(TEXT_PRIMARY),
                    );
                });
            }
            if app.search_has_more && !app.search_poll_inflight && ui.button("加载更多").clicked()
            {
                app.search_page += 1;
                app.poll_byte_search(ctx, app.search_page);
            }
        });

    if let Some((target, off, len)) = jump {
        let span = ByteSpan {
            offset: off,
            len: len.max(1),
        };
        app.jump_to_hex(ctx, target, off, Some(vec![span]));
        app.cancel_and_reset_byte_search();
        app.active_modal = None;
    }
}

fn render_sql_console(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    ui.label(
        RichText::new(
            "仅允许只读 SELECT / PRAGMA（受 SQLite query_only=ON、Authorizer 与 30 秒超时保护）",
        )
        .small()
        .color(TEXT_MUTED),
    );
    ui.add(
        egui::TextEdit::multiline(&mut app.sql_input)
            .code_editor()
            .desired_rows(4)
            .desired_width(f32::INFINITY),
    );
    ui.horizontal(|ui| {
        ui.add(
            egui::DragValue::new(&mut app.sql_limit)
                .range(10..=5000)
                .prefix("最多返回 "),
        );
        if ui
            .add_enabled(!app.sql_loading, egui::Button::new("执行 SQL"))
            .clicked()
        {
            app.execute_sql(ctx);
        }
        if app.sql_loading {
            ui.spinner();
            if ui.button("取消").clicked() {
                app.sql_cancel.store(true, Ordering::Relaxed);
                app.sql_req_id += 1;
                app.sql_loading = false;
            }
        }
    });
    ui.add_space(6.0);

    if let Some(res) = app.sql_result.as_ref().map(Arc::clone) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "返回 {} 行 · {} 列 · 耗时 {} ms",
                    res.rows.len(),
                    res.columns.len(),
                    res.elapsed_ms
                ))
                .small()
                .color(STATUS_OK),
            );
            // E-12: Show truncated badge clearly
            if res.truncated {
                ui.label(
                    RichText::new("⚠ 结果已按行数上限截断")
                        .small()
                        .color(STATUS_WARN),
                );
            }
        });
        ui.add_space(4.0);
        // E-12: Virtualized TableBuilder renders ALL returned rows smoothly (no silent .take(200))
        ScrollArea::horizontal()
            .id_salt("sql_res_hscroll")
            .show(ui, |ui| {
                let mut builder = TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .min_scrolled_height(160.0);
                for _ in &res.columns {
                    builder = builder.column(Column::initial(140.0).at_least(60.0).clip(true));
                }
                builder
                    .header(24.0, |mut header| {
                        for col in &res.columns {
                            header.col(|ui| {
                                ui.label(RichText::new(col).strong().small().color(TEXT_PRIMARY));
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(22.0, res.rows.len(), |mut row| {
                            let r = &res.rows[row.index()];
                            for cell in &r.values {
                                row.col(|ui| {
                                    ui.label(RichText::new(format_cell_short(cell)).small());
                                });
                            }
                        });
                    });
            });
    }
}

fn render_sqlcipher_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    if !app.service.as_ref().is_some_and(|s| s.supports_sqlcipher()) {
        ui.label(
            RichText::new("当前构建未启用 `sqlcipher` feature，打开加密库将返回不支持提示。")
                .small()
                .color(STATUS_WARN),
        );
    }
    ui.horizontal(|ui| {
        ui.label("数据库文件:");
        ui.add(egui::TextEdit::singleline(&mut app.sqlcipher_path).desired_width(290.0));
        if ui.button("浏览…").clicked() {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                app.sqlcipher_path = p.to_string_lossy().into_owned();
            }
        }
    });
    ui.horizontal(|ui| {
        ui.label("预设方案:");
        let preset_name = app
            .sqlcipher_presets
            .get(app.sqlcipher_selected_preset)
            .map(|p| p.label_zh)
            .unwrap_or("自定义");
        egui::ComboBox::from_id_salt("sqlcipher_preset_cb")
            .selected_text(preset_name)
            .show_ui(ui, |ui| {
                for (i, p) in app.sqlcipher_presets.iter().enumerate() {
                    if ui
                        .selectable_value(&mut app.sqlcipher_selected_preset, i, p.label_zh)
                        .clicked()
                    {
                        app.sqlcipher_kdf_iter =
                            p.kdf_iter.map(|v| v.to_string()).unwrap_or_default();
                        app.sqlcipher_page_size = p
                            .cipher_page_size
                            .map(|v| v.to_string())
                            .unwrap_or_default();
                        // E-07: Sync raw_hex_key from preset!
                        app.sqlcipher_raw_hex = p.raw_hex_key;
                    }
                }
            });
    });
    ui.horizontal(|ui| {
        ui.label("密钥 / 口令:");
        ui.add(
            egui::TextEdit::singleline(&mut app.sqlcipher_key)
                .password(true)
                .desired_width(290.0),
        );
    });
    ui.checkbox(
        &mut app.sqlcipher_raw_hex,
        "原始十六进制密钥（支持 64 位纯 Hex / 0x... / x'...'）",
    );
    ui.horizontal(|ui| {
        ui.label("KDF Iter:");
        ui.add(egui::TextEdit::singleline(&mut app.sqlcipher_kdf_iter).desired_width(100.0));
        ui.label("Page Size:");
        ui.add(egui::TextEdit::singleline(&mut app.sqlcipher_page_size).desired_width(80.0));
    });
    ui.horizontal(|ui| {
        ui.label("HMAC:");
        ui.add(egui::TextEdit::singleline(&mut app.sqlcipher_hmac_algo).desired_width(120.0));
        ui.label("KDF Algo:");
        ui.add(egui::TextEdit::singleline(&mut app.sqlcipher_kdf_algo).desired_width(120.0));
    });
    ui.add_space(8.0);
    if ui.button("以只读方式解密打开").clicked() {
        if app.sqlcipher_path.trim().is_empty() || app.sqlcipher_key.is_empty() {
            app.set_toast(true, "请填写加密数据库路径与密钥");
            return;
        }
        // E-07: Normalize 0x... / x'...' / plain hex cleanly
        let (norm_key, is_raw_hex) =
            normalize_sqlcipher_key(&app.sqlcipher_key, app.sqlcipher_raw_hex);
        let params = SqlCipherParams {
            key: norm_key,
            key_is_raw_hex: is_raw_hex,
            kdf_iter: app.sqlcipher_kdf_iter.trim().parse().ok(),
            cipher_page_size: app.sqlcipher_page_size.trim().parse().ok(),
            hmac_algorithm: (!app.sqlcipher_hmac_algo.trim().is_empty())
                .then(|| app.sqlcipher_hmac_algo.trim().to_string()),
            kdf_algorithm: (!app.sqlcipher_kdf_algo.trim().is_empty())
                .then(|| app.sqlcipher_kdf_algo.trim().to_string()),
            cipher_compatibility: app
                .sqlcipher_presets
                .get(app.sqlcipher_selected_preset)
                .and_then(|p| p.cipher_compatibility.map(|v| v as u8)),
        };
        let path = app.sqlcipher_path.clone();
        app.open_sqlcipher_path(ctx, path, params);
        app.active_modal = None;
    }
}

fn render_export_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    if let Some(ref bq) = app.bound_query {
        ui.label(
            RichText::new(format!("绑定数据集: {}", bq.dataset_id.0))
                .small()
                .color(TEXT_SECONDARY),
        );
    }
    ui.horizontal(|ui| {
        ui.label("导出格式:");
        ui.selectable_value(&mut app.export_format, ExportFormat::Csv, "CSV");
        ui.selectable_value(
            &mut app.export_format,
            ExportFormat::JsonLines,
            "JSON Lines",
        );
    });
    ui.horizontal(|ui| {
        ui.label("BLOB 编码:");
        ui.selectable_value(&mut app.export_blob_mode, BlobExportMode::Hex, "Hex");
        ui.selectable_value(&mut app.export_blob_mode, BlobExportMode::Base64, "Base64");
        ui.selectable_value(&mut app.export_blob_mode, BlobExportMode::Skip, "跳过");
    });
    ui.horizontal(|ui| {
        ui.label("保存路径:");
        ui.add(egui::TextEdit::singleline(&mut app.export_out_path).desired_width(270.0));
        if ui.button("选择…").clicked() {
            let ext = match app.export_format {
                ExportFormat::Csv => "csv",
                ExportFormat::JsonLines => "jsonl",
            };
            if let Some(p) = rfd::FileDialog::new()
                .set_file_name(format!("export.{ext}"))
                .save_file()
            {
                app.export_out_path = p.to_string_lossy().into_owned();
            }
        }
    });
    ui.add_space(8.0);
    // N-28: Show explicit hash verification state in Export modal too
    match app.active_source_hash_state() {
        Some(HashState::Failed { error }) => {
            ui.label(
                RichText::new(format!("✕ 原件 SHA-256 校验失败，已禁止导出: {error}"))
                    .small()
                    .color(STATUS_DANGER),
            );
            ui.add_space(4.0);
        }
        Some(HashState::Pending) | Some(HashState::Computing { .. }) => {
            ui.label(
                RichText::new("⏳ 正在计算原件 SHA-256，校验完成后才允许导出…")
                    .small()
                    .color(STATUS_WARN),
            );
            ui.add_space(4.0);
        }
        _ => {}
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                app.can_export_current_table(),
                egui::Button::new("开始导出（附带溯源 .meta.json）"),
            )
            .clicked()
        {
            app.run_export(ctx);
        }
        if app.exporting {
            ui.spinner();
        }
    });
    if let Some(res) = &app.last_export {
        ui.label(
            RichText::new(format!("✓ 已写入 {} 行 -> {}", res.row_count, res.path))
                .small()
                .color(STATUS_OK),
        );
    }
}

fn render_plugin_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    ui.horizontal(|ui| {
        ui.label("插件目录:");
        ui.add(egui::TextEdit::singleline(&mut app.plugins_dir).desired_width(340.0));
        if ui.button("刷新").clicked() {
            app.discover_plugins(ctx);
        }
    });
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label("选择插件:");
        let sel_name = app
            .selected_plugin_idx
            .and_then(|i| app.plugins.get(i))
            .map(|p| format!("{} ({})", p.name, p.id))
            .unwrap_or_else(|| "无可用插件".to_string());
        egui::ComboBox::from_id_salt("plugin_select")
            .selected_text(sel_name)
            .show_ui(ui, |ui| {
                for (i, p) in app.plugins.iter().enumerate() {
                    ui.selectable_value(
                        &mut app.selected_plugin_idx,
                        Some(i),
                        format!("{} ({})", p.name, p.id),
                    );
                }
            });
    });
    if let Some(report) = app
        .selected_plugin_idx
        .and_then(|i| app.plugin_reports.get(i))
    {
        ui.horizontal_wrapped(|ui| {
            let (int_txt, int_color, int_tip) = match &report.integrity {
                futileviewer_plugin_host::PluginIntegrityStatus::Verified {
                    scope, file, ..
                } => {
                    if scope == "entry_and_helpers" {
                        (
                            "✓ 入口与依赖哈希通过",
                            STATUS_OK,
                            format!("已校验 {file} 及 manifest.files_sha256 中列出的依赖文件"),
                        )
                    } else if scope == "helpers_only" {
                        (
                            "✓ 依赖哈希通过（入口未配置）",
                            STATUS_WARN,
                            "仅校验 manifest.files_sha256，入口文件未固定 sha256".to_string(),
                        )
                    } else {
                        (
                            "✓ 入口哈希通过（未含导入模块）",
                            STATUS_OK,
                            format!(
                                "仅校验单文件 {file}；Python/Node 等运行时导入模块不在哈希范围内"
                            ),
                        )
                    }
                }
                futileviewer_plugin_host::PluginIntegrityStatus::Unconfigured => (
                    "○ 未配置 sha256",
                    TEXT_MUTED,
                    "可在 manifest.json 配置 sha256/files_sha256 开启启动前校验".to_string(),
                ),
                futileviewer_plugin_host::PluginIntegrityStatus::Mismatch {
                    file,
                    expected,
                    actual,
                } => (
                    "✕ 哈希/入口不匹配（禁止启动）",
                    STATUS_DANGER,
                    format!("{file}: 期望 {expected}，实际 {actual}"),
                ),
                futileviewer_plugin_host::PluginIntegrityStatus::MissingEntry { file, reason } => (
                    "⚠ 入口/依赖校验失败（禁止启动）",
                    STATUS_WARN,
                    format!("{file}: {reason}"),
                ),
            };
            ui.label(RichText::new(int_txt).small().color(int_color))
                .on_hover_text(int_tip);
            let (rt_txt, rt_color, rt_tip) = match report.runtime.status {
                futileviewer_plugin_host::PluginRuntimeStatus::Available => {
                    if let Some(ref err) = report.runtime.error {
                        (
                            format!("⚠ 运行时探测异常: {}", report.runtime.command),
                            STATUS_WARN,
                            err.clone(),
                        )
                    } else {
                        let txt = match report.runtime.version.as_deref() {
                            Some(ver) => format!("✓ 运行时就绪: {ver}"),
                            None => format!("✓ 运行时就绪: {}", report.runtime.command),
                        };
                        (
                            txt,
                            STATUS_OK,
                            report.runtime.resolved_path.clone().unwrap_or_default(),
                        )
                    }
                }
                futileviewer_plugin_host::PluginRuntimeStatus::SkippedIntegrityFailed => (
                    "⊘ 已跳过运行时探测（校验未通过）".to_string(),
                    STATUS_WARN,
                    report.runtime.error.clone().unwrap_or_default(),
                ),
                futileviewer_plugin_host::PluginRuntimeStatus::PathInvalid => (
                    format!("✕ 运行时路径非法: {}", report.runtime.command),
                    STATUS_DANGER,
                    report.runtime.error.clone().unwrap_or_default(),
                ),
                futileviewer_plugin_host::PluginRuntimeStatus::Unavailable => (
                    format!("✕ 缺失运行时: {}", report.runtime.command),
                    STATUS_DANGER,
                    report.runtime.error.clone().unwrap_or_default(),
                ),
            };
            let rt_label = ui.label(RichText::new(rt_txt).small().color(rt_color));
            if !rt_tip.is_empty() {
                rt_label.on_hover_text(rt_tip);
            }
        });
    }
    ui.horizontal(|ui| {
        ui.label("方法:");
        ui.add(egui::TextEdit::singleline(&mut app.plugin_method).desired_width(220.0));
        if ui
            .add_enabled(
                !app.plugin_running && app.selected_plugin_idx.is_some(),
                egui::Button::new("调用"),
            )
            .clicked()
        {
            app.call_selected_plugin(ctx);
        }
        if ui
            .add_enabled(
                app.plugin_output.contains("\"events\""),
                egui::Button::new("在时间线中打开"),
            )
            .clicked()
        {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&app.plugin_output) {
                match crate::timeline::parse_timeline_events(&val) {
                    Ok(ev) => {
                        app.timeline_events = ev;
                        app.timeline_day_filter = None;
                        app.timeline_source_filter.clear();
                        app.timeline_category_filter.clear();
                        app.timeline_range_start = 0;
                        app.timeline_range_end = usize::MAX;
                        app.switch_modal(ctx, Some(ModalKind::Timeline));
                    }
                    Err(e) => app.set_toast(true, e),
                }
            }
        }
        if app.plugin_running {
            ui.spinner();
        }
    });
    ui.label(RichText::new("参数 JSON:").small().color(TEXT_SECONDARY));
    ui.add(
        egui::TextEdit::multiline(&mut app.plugin_params_json)
            .code_editor()
            .desired_rows(3)
            .desired_width(f32::INFINITY),
    );
    ui.label(RichText::new("返回结果:").small().color(TEXT_SECONDARY));
    ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
        ui.add(
            egui::TextEdit::multiline(&mut app.plugin_output)
                .code_editor()
                .desired_rows(8)
                .desired_width(f32::INFINITY),
        );
    });
    if !app.local_history.plugin_history.is_empty() {
        ui.add_space(6.0);
        let mut restore_entry: Option<(String, String, String)> = None;
        let mut clear_history = false;
        egui::CollapsingHeader::new(
            RichText::new(format!(
                "最近运行历史 ({})",
                app.local_history.plugin_history.len()
            ))
            .small()
            .color(TEXT_SECONDARY),
        )
        .show(ui, |ui| {
            if ui.small_button("清空历史").clicked() {
                clear_history = true;
            }
            for rec in &app.local_history.plugin_history {
                ui.horizontal_wrapped(|ui| {
                    let (mark, col) = if rec.ok {
                        ("✓", STATUS_OK)
                    } else {
                        ("✕", STATUS_DANGER)
                    };
                    ui.label(RichText::new(mark).small().color(col));
                    ui.label(
                        RichText::new(format!("{} · {}", rec.plugin_id, rec.method))
                            .small()
                            .monospace()
                            .color(TEXT_PRIMARY),
                    );
                    if ui.small_button("回填").clicked() {
                        restore_entry = Some((
                            rec.plugin_id.clone(),
                            rec.method.clone(),
                            rec.params_json.clone(),
                        ));
                    }
                });
            }
        });
        if clear_history {
            app.local_history.plugin_history.clear();
        }
        if let Some((pid, method, params)) = restore_entry {
            if let Some(pos) = app.plugins.iter().position(|p| p.id == pid) {
                app.selected_plugin_idx = Some(pos);
            }
            app.plugin_method = method;
            app.plugin_params_json = if params.is_empty() {
                "{}".to_string()
            } else {
                params
            };
        }
    }
}

fn render_command_palette(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let resp = ui.add(
        egui::TextEdit::singleline(&mut app.palette_query)
            .hint_text("输入命令名或最近打开的文件路径…")
            .desired_width(f32::INFINITY),
    );
    if app.palette_query.is_empty() {
        resp.request_focus();
    }
    ui.add_space(6.0);
    let q = app.palette_query.trim().to_lowercase();
    let has_source = app.active_source_id.is_some();

    enum PaletteAction {
        OpenDialog,
        OpenModal(ModalKind),
        OpenRecent(String),
        ToggleSidebar,
        ToggleInspector,
    }

    let mut items: Vec<(String, String, bool, PaletteAction)> = vec![
        (
            "打开检材文件…".into(),
            "Ctrl+O".into(),
            true,
            PaletteAction::OpenDialog,
        ),
        (
            "SQLite 页结构与删除恢复".into(),
            "工具".into(),
            has_source,
            PaletteAction::OpenModal(ModalKind::PageExplorer),
        ),
        (
            "跨表 / WAL 差异对比 (Diff)".into(),
            "工具".into(),
            has_source,
            PaletteAction::OpenModal(ModalKind::Diff),
        ),
        (
            "原始字节搜索".into(),
            "Ctrl+F".into(),
            has_source,
            PaletteAction::OpenModal(ModalKind::ByteSearch),
        ),
        (
            "只读 SQL 控制台".into(),
            "工具".into(),
            has_source,
            PaletteAction::OpenModal(ModalKind::SqlConsole),
        ),
        (
            "打开 SQLCipher 加密库".into(),
            "工具".into(),
            true,
            PaletteAction::OpenModal(ModalKind::SqlCipher),
        ),
        (
            "导出当前查询结果".into(),
            "工具".into(),
            has_source,
            PaletteAction::OpenModal(ModalKind::Export),
        ),
        (
            "独立进程插件".into(),
            "工具".into(),
            true,
            PaletteAction::OpenModal(ModalKind::Plugin),
        ),
        (
            "通用取证时间线".into(),
            "工具".into(),
            true,
            PaletteAction::OpenModal(ModalKind::Timeline),
        ),
        (
            "字段值别名便签".into(),
            "工具".into(),
            true,
            PaletteAction::OpenModal(ModalKind::Alias),
        ),
        (
            "审计日志与哈希链".into(),
            "工具".into(),
            true,
            PaletteAction::OpenModal(ModalKind::SessionLog),
        ),
        (
            "外观与壁纸设置".into(),
            "设置".into(),
            true,
            PaletteAction::OpenModal(ModalKind::Appearance),
        ),
        (
            "切换左侧栏固定/自动隐藏".into(),
            "布局".into(),
            true,
            PaletteAction::ToggleSidebar,
        ),
        (
            "切换右侧检视器固定/自动隐藏".into(),
            "布局".into(),
            true,
            PaletteAction::ToggleInspector,
        ),
    ];
    for p in &app.local_history.recent_files {
        items.push((
            p.clone(),
            "最近打开".into(),
            true,
            PaletteAction::OpenRecent(p.clone()),
        ));
    }

    let mut chosen: Option<PaletteAction> = None;
    ScrollArea::vertical()
        .id_salt("cmd_palette_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for (label, tag, enabled, action) in items {
                if !q.is_empty()
                    && !label.to_lowercase().contains(&q)
                    && !tag.to_lowercase().contains(&q)
                {
                    continue;
                }
                let btn = egui::Button::new(
                    RichText::new(format!("[{tag}]  {label}"))
                        .small()
                        .color(if enabled { TEXT_PRIMARY } else { TEXT_MUTED }),
                )
                .fill(app.theme.surface_card())
                .min_size(Vec2::new(ui.available_width(), 28.0));
                if ui.add_enabled(enabled, btn).clicked() {
                    chosen = Some(action);
                }
                ui.add_space(2.0);
            }
        });

    if let Some(act) = chosen {
        app.palette_query.clear();
        app.switch_modal(ctx, None);
        match act {
            PaletteAction::OpenDialog => {
                if let Some(paths) = rfd::FileDialog::new()
                    .set_title("选择取证数据库或证据文件（只读打开）")
                    .pick_files()
                {
                    for p in paths {
                        app.open_path(ctx, p.to_string_lossy().into_owned());
                    }
                }
            }
            PaletteAction::OpenModal(m) => {
                app.switch_modal(ctx, Some(m));
            }
            PaletteAction::OpenRecent(path) => {
                app.open_path(ctx, path);
            }
            PaletteAction::ToggleSidebar => {
                app.theme.sidebar_pinned = !app.theme.sidebar_pinned;
            }
            PaletteAction::ToggleInspector => {
                app.theme.inspector_pinned = !app.theme.inspector_pinned;
            }
        }
    }
}

fn render_alias_modal(ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut app.alias_new_key)
                .hint_text("原始值 (如 wxid_xxx)")
                .desired_width(170.0),
        );
        ui.add(
            egui::TextEdit::singleline(&mut app.alias_new_val)
                .hint_text("别名备注")
                .desired_width(150.0),
        );
        if ui.button("添加").clicked()
            && !app.alias_new_key.trim().is_empty()
            && !app.alias_new_val.trim().is_empty()
        {
            app.aliases.insert(
                app.alias_new_key.trim().to_string(),
                app.alias_new_val.trim().to_string(),
            );
            app.alias_new_key.clear();
            app.alias_new_val.clear();
        }
    });
    ui.add_space(6.0);
    let mut to_remove: Option<String> = None;
    ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
        for (k, v) in &app.aliases {
            ui.horizontal(|ui| {
                ui.label(RichText::new(k).monospace().color(TEXT_PRIMARY));
                ui.label("→");
                ui.label(RichText::new(v).strong().color(app.theme.accent()));
                if ui.small_button("删除").clicked() {
                    to_remove = Some(k.clone());
                }
            });
        }
    });
    if let Some(k) = to_remove {
        app.aliases.remove(&k);
    }
}

fn render_session_log_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    ui.horizontal(|ui| {
        if ui.button("刷新与校验哈希链").clicked() {
            app.load_session_log(ctx);
        }
        if let Some(ch) = &app.audit_chain {
            let (txt, color) = if ch.valid {
                (
                    format!("✓ 哈希链完整 ({} 条事件)", ch.total_entries),
                    STATUS_OK,
                )
            } else {
                (
                    format!("✕ 哈希链校验异常: {:?}", ch.first_broken_line),
                    STATUS_DANGER,
                )
            };
            ui.label(RichText::new(txt).small().strong().color(color));
        }
    });
    ui.add_space(6.0);
    ScrollArea::vertical()
        .id_salt("session_log_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for ev in app.session_events.iter().rev().take(200) {
                let meta_str = ev
                    .meta
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                ui.label(
                    RichText::new(format!("[{}] {} · {}", ev.ts_utc, ev.kind, meta_str))
                        .small()
                        .monospace()
                        .color(TEXT_PRIMARY),
                );
            }
        });
}

fn render_appearance_modal(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let mut changed = false;

    ui.horizontal(|ui| {
        ui.label("预设主题:");
        if ui
            .selectable_label(
                app.theme.preset == ThemePreset::SkyGlass,
                "晴空冰透浅蓝 (Sky Glass)",
            )
            .clicked()
        {
            let keep_wall = app.theme.wallpaper_path.clone();
            let keep_sp = app.theme.sidebar_pinned;
            let keep_ip = app.theme.inspector_pinned;
            app.theme = ThemeConfig::sky_glass();
            app.theme.wallpaper_path = keep_wall;
            app.theme.sidebar_pinned = keep_sp;
            app.theme.inspector_pinned = keep_ip;
            changed = true;
        }
        if ui
            .selectable_label(
                app.theme.preset == ThemePreset::GlacialCyan,
                "冰川青雾 (Glacial Cyan)",
            )
            .clicked()
        {
            let keep_sp = app.theme.sidebar_pinned;
            let keep_ip = app.theme.inspector_pinned;
            app.theme = ThemeConfig::glacial_cyan();
            app.theme.sidebar_pinned = keep_sp;
            app.theme.inspector_pinned = keep_ip;
            changed = true;
        }
    });

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label("强调色:");
        for (name, rgb) in ACCENT_SWATCHES {
            let color = Color32::from_rgb(rgb[0], rgb[1], rgb[2]);
            let selected = app.theme.accent_rgb == rgb;
            let btn = egui::Button::new(RichText::new(name).small().color(Color32::WHITE))
                .fill(color)
                .corner_radius(CornerRadius::same(8));
            if ui
                .add(btn)
                .on_hover_text(if selected {
                    "当前强调色"
                } else {
                    "点击切换"
                })
                .clicked()
            {
                app.theme.accent_rgb = rgb;
                changed = true;
            }
        }
    });

    ui.add_space(6.0);
    // E-12: Display & export timezone selector
    ui.horizontal(|ui| {
        ui.label("显示与导出时区:");
        let current_label = TIMEZONE_OPTIONS
            .iter()
            .find(|(_, off)| *off == app.tz_offset_secs)
            .map(|(lbl, _)| *lbl)
            .unwrap_or("自定义时区");
        egui::ComboBox::from_id_salt("tz_select")
            .selected_text(current_label)
            .show_ui(ui, |ui| {
                for (lbl, off) in TIMEZONE_OPTIONS {
                    ui.selectable_value(&mut app.tz_offset_secs, off, lbl);
                }
            });
    });

    ui.add_space(6.0);
    // Sidebar display mode: pinned always-open vs natural edge-hover auto-reveal
    ui.horizontal_wrapped(|ui| {
        ui.label("侧栏显示模式:");
        if ui
            .checkbox(
                &mut app.theme.sidebar_pinned,
                "左侧栏常驻（关闭=左边缘悬停弹出）",
            )
            .changed()
        {
            app.sidebar_peek_open = false;
            app.sidebar_leave_at = None;
        }
        if ui
            .checkbox(
                &mut app.theme.inspector_pinned,
                "右侧检视器常驻（关闭=右边缘悬停弹出）",
            )
            .changed()
        {
            app.inspector_peek_open = false;
            app.inspector_leave_at = None;
        }
    });

    ui.add_space(6.0);
    changed |= ui
        .add(egui::Slider::new(&mut app.theme.panel_opacity, 0.12..=0.95).text("玻璃面板不透明度"))
        .changed();
    changed |= ui
        .add(egui::Slider::new(&mut app.theme.font_size, 12.0..=16.0).text("界面字号"))
        .changed();
    changed |= ui
        .add(egui::Slider::new(&mut app.theme.wallpaper_tint, 0.0..=0.65).text("壁纸浅蓝柔光遮罩"))
        .changed();
    // N-24: Only trigger expensive wallpaper decode+blur on release/commit, never every drag frame.
    let blur_resp = ui
        .add(egui::Slider::new(&mut app.theme.wallpaper_blur, 0.0..=10.0).text("壁纸模糊度 (px)"));
    let blur_committed = blur_resp.drag_stopped()
        || blur_resp.lost_focus()
        || (blur_resp.changed() && !blur_resp.dragged());
    let mut need_wallpaper_sync = false;
    if blur_committed {
        need_wallpaper_sync = true;
    }

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if ui.button("选择自定义壁纸…").clicked() {
            if let Some(p) = rfd::FileDialog::new()
                .add_filter("图片", &["jpg", "jpeg", "png", "webp"])
                .pick_file()
            {
                app.theme.wallpaper_path = p.to_string_lossy().into_owned();
                app.theme.wallpaper_disabled = false;
                // N-11 item 8: force reload even if the same path was selected before.
                app.force_reload_wallpaper(ctx);
            }
        }
        if ui.button("清除壁纸（纯晴空渐变）").clicked() {
            app.theme.wallpaper_path.clear();
            app.theme.wallpaper_disabled = true;
            app.force_reload_wallpaper(ctx);
        }
        if ui
            .button("重试 / 重新探测壁纸")
            .on_hover_text("清空壁纸加载缓存并重新加载当前路径，或重新探测默认壁纸")
            .clicked()
        {
            app.force_reload_wallpaper(ctx);
        }
    });

    if changed {
        apply_visuals(ctx, &app.theme);
        need_wallpaper_sync = true;
    }
    if need_wallpaper_sync {
        app.sync_wallpaper_async(ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_modal_rect(
        ctx: &egui::Context,
        modal_id: egui::Id,
        target: Rect,
        scroll_body: bool,
        mut body_fn: impl FnMut(&mut egui::Ui),
    ) -> Rect {
        let raw_input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1360.0, 860.0))),
            ..Default::default()
        };
        let mut actual = Rect::NOTHING;
        for _ in 0..2 {
            let mut body_opt = Some(&mut body_fn);
            let mut out = ctx.run_ui(raw_input.clone(), |ctx| {
                let (win_resp, _, _) = show_fixed_modal_shell(
                    ctx,
                    modal_id,
                    "测试弹窗",
                    None,
                    target,
                    egui::Frame::new(),
                    Color32::WHITE,
                    Color32::GRAY,
                    14.0,
                    false,
                    scroll_body,
                    |ui| {
                        if let Some(f) = body_opt.take() {
                            f(ui);
                        }
                    },
                );
                if let Some(resp) = win_resp {
                    actual = resp.response.rect;
                }
            });
            out.textures_delta.clear();
        }
        actual
    }

    #[test]
    fn n44_fixed_modal_shell_matches_target_rect_for_short_tall_and_scroll_content() {
        let ctx = egui::Context::default();
        let id = egui::Id::NULL.with("n44_test_modal");

        // 1) Short 1-line content must keep exact requested height (never shrink to ~92px).
        let r_short_target = Rect::from_min_size(Pos2::new(340.0, 200.0), Vec2::new(520.0, 420.0));
        let r_short = run_modal_rect(&ctx, id.with("short"), r_short_target, true, |ui| {
            ui.label("single line");
        });
        assert!(
            (r_short.size() - r_short_target.size()).length() <= 1.0,
            "short modal mismatch: expected {:?}, got {:?}",
            r_short_target,
            r_short
        );

        // 2) Export-style content resized dynamically must follow both width and height.
        let r_exp_a = Rect::from_min_size(Pos2::new(340.0, 239.0), Vec2::new(520.0, 340.0));
        let got_a = run_modal_rect(&ctx, id.with("export"), r_exp_a, true, |ui| {
            ui.label("格式: CSV");
            ui.label("BLOB 模式: Hex");
            ui.label("输出路径: out.csv");
            let _ = ui.button("开始导出");
        });
        assert!(
            (got_a.size() - r_exp_a.size()).length() <= 1.0,
            "export modal A mismatch: expected {:?}, got {:?}",
            r_exp_a,
            got_a
        );
        let r_exp_b = Rect::from_min_size(Pos2::new(340.0, 239.0), Vec2::new(620.0, 440.0));
        let got_b = run_modal_rect(&ctx, id.with("export"), r_exp_b, true, |ui| {
            ui.label("格式: CSV");
            ui.label("BLOB 模式: Hex");
            ui.label("输出路径: out.csv");
            let _ = ui.button("开始导出");
        });
        assert!(
            (got_b.size() - r_exp_b.size()).length() <= 1.0,
            "export modal B mismatch: expected {:?}, got {:?}",
            r_exp_b,
            got_b
        );

        // 3) Tall content requested inside shorter rect must NOT expand window beyond target rect.
        let r_tall_target = Rect::from_min_size(Pos2::new(300.0, 180.0), Vec2::new(520.0, 220.0));
        let r_tall = run_modal_rect(&ctx, id.with("tall"), r_tall_target, true, |ui| {
            ui.allocate_space(Vec2::new(380.0, 600.0));
        });
        assert!(
            (r_tall.size() - r_tall_target.size()).length() <= 1.0,
            "tall modal overflowed: expected {:?}, got {:?}",
            r_tall_target,
            r_tall
        );

        // 4) Non-wrapped ScrollArea modal (PageExplorer/ByteSearch/SessionLog style) stays exact.
        let r_scroll_target = Rect::from_min_size(Pos2::new(200.0, 120.0), Vec2::new(700.0, 360.0));
        let r_scroll = run_modal_rect(&ctx, id.with("scroll"), r_scroll_target, false, |ui| {
            ui.label("header controls");
            ScrollArea::vertical()
                .id_salt("n44_inner_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for i in 0..40 {
                        ui.label(format!("row {i}"));
                    }
                });
        });
        assert!(
            (r_scroll.size() - r_scroll_target.size()).length() <= 1.0,
            "scroll modal mismatch: expected {:?}, got {:?}",
            r_scroll_target,
            r_scroll
        );

        // 5) Resizing all 4 edges via apply_modal_resize keeps opposite edge anchored on real Window rect.
        let work = Rect::from_min_max(Pos2::new(10.0, 50.0), Pos2::new(1300.0, 820.0));
        let min_sz = Vec2::new(360.0, 220.0);
        let start = Rect::from_min_max(Pos2::new(400.0, 200.0), Pos2::new(820.0, 520.0));
        for (edge, delta) in [
            (ModalResizeEdge::Left, Vec2::new(-80.0, 0.0)),
            (ModalResizeEdge::Right, Vec2::new(100.0, 0.0)),
            (ModalResizeEdge::Top, Vec2::new(0.0, -60.0)),
            (ModalResizeEdge::Bottom, Vec2::new(0.0, 90.0)),
        ] {
            let expected = apply_modal_resize(start, edge, delta, work, min_sz);
            let actual = run_modal_rect(&ctx, id.with("resize"), expected, true, |ui| {
                ui.label("resize test");
            });
            assert!(
                (actual.min - expected.min).length() <= 1.0
                    && (actual.max - expected.max).length() <= 1.0,
                "edge {:?} mismatch: expected {:?}, got {:?}",
                edge,
                expected,
                actual
            );
        }
    }
}
