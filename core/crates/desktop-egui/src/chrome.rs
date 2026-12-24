use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, Layout, Pos2, ResizeDirection, RichText, Sense,
    Stroke, Vec2, ViewportCommand,
};
use futileviewer_service::HashState;

use crate::state::{format_bytes, FutileViewerApp, ModalKind};
use crate::theme::{
    segmented_pair, STATUS_DANGER, STATUS_OK, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};

/// Viewport width threshold below which the titlebar wraps into two clean non-overlapping rows.
/// Raised to 1380px to guarantee single-row pills never wrap/clip at 1220–1360px widths (N-31).
pub const TITLEBAR_TWO_ROW_THRESHOLD: f32 = 1380.0;

pub fn should_wrap_titlebar(viewport_width: f32) -> bool {
    viewport_width < TITLEBAR_TWO_ROW_THRESHOLD
}

/// Invisible 8-direction resize hit zones along the frameless window perimeter.
pub fn handle_frameless_resize(ctx: &egui::Context) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if is_maximized {
        return;
    }
    let rect = ctx.content_rect();
    let edge = 5.0;
    let corner = 10.0;

    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    if !rect.contains(pos) {
        return;
    }

    let left = pos.x - rect.left() < edge;
    let right = rect.right() - pos.x < edge;
    let top = pos.y - rect.top() < edge;
    let bottom = rect.bottom() - pos.y < edge;

    let c_left = pos.x - rect.left() < corner;
    let c_right = rect.right() - pos.x < corner;
    let c_top = pos.y - rect.top() < corner;
    let c_bottom = rect.bottom() - pos.y < corner;

    let dir = if c_top && c_left {
        Some((ResizeDirection::NorthWest, CursorIcon::ResizeNwSe))
    } else if c_top && c_right {
        Some((ResizeDirection::NorthEast, CursorIcon::ResizeNeSw))
    } else if c_bottom && c_left {
        Some((ResizeDirection::SouthWest, CursorIcon::ResizeNeSw))
    } else if c_bottom && c_right {
        Some((ResizeDirection::SouthEast, CursorIcon::ResizeNwSe))
    } else if left {
        Some((ResizeDirection::West, CursorIcon::ResizeHorizontal))
    } else if right {
        Some((ResizeDirection::East, CursorIcon::ResizeHorizontal))
    } else if top {
        Some((ResizeDirection::North, CursorIcon::ResizeVertical))
    } else if bottom {
        Some((ResizeDirection::South, CursorIcon::ResizeVertical))
    } else {
        None
    };

    if let Some((resize_dir, cursor)) = dir {
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(resize_dir));
        }
    }
}

/// Seamless, integrated Sky Glass top titlebar with responsive two-row fallback so pills
/// never overlap window controls at smaller window widths.
pub fn render_titlebar(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    let viewport_w = ctx.content_rect().width();
    let wrap_two_rows = should_wrap_titlebar(viewport_w) || app.theme.font_size >= 14.5;
    let bar_frame = egui::Frame::new()
        .fill(app.theme.surface_titlebar())
        .inner_margin(egui::Margin {
            left: 12,
            right: 8,
            top: 6,
            bottom: 6,
        });

    egui::Panel::top("integrated_titlebar")
        .frame(bar_frame)
        .show_separator_line(false)
        .show(ui, |ui| {
            let bar_rect = ui.max_rect();

            if wrap_two_rows {
                // Row 1: Brand + draggable spacer + panel pin pills + window controls
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    render_brand(ui, app);
                    render_right_controls(ctx, ui, app, is_maximized);
                });
                ui.add_space(4.0);
                // Row 2: Open + dual segmented mode toggles + tool pills (gracefully wraps)
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                    render_action_and_tool_pills(ctx, ui, app);
                });
            } else {
                // Wide window: single clean row with right-side width strictly reserved
                // and flexible height so wrapped pills can never clip or collide (N-31).
                let total_w = ui.available_width();
                let right_reserve = 228.0;
                let left_max_w = (total_w - right_reserve).max(200.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.vertical(|ui| {
                        ui.set_max_width(left_max_w);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);
                            render_brand(ui, app);
                            ui.add_space(2.0);
                            render_action_and_tool_pills(ctx, ui, app);
                        });
                    });
                    render_right_controls(ctx, ui, app, is_maximized);
                });
            }

            let actual_bottom = ui.min_rect().bottom() + 6.0;
            app.titlebar_height = (actual_bottom - (bar_rect.top() - 6.0)).max(40.0);
            ui.painter().line_segment(
                [
                    Pos2::new(bar_rect.left() - 12.0, actual_bottom),
                    Pos2::new(bar_rect.right() + 8.0, actual_bottom),
                ],
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(14, 116, 180, 26)),
            );
        });
}

fn render_brand(ui: &mut egui::Ui, app: &FutileViewerApp) {
    let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter()
        .circle_filled(dot_rect.center(), 4.5, app.theme.accent());
    ui.painter().circle_stroke(
        dot_rect.center(),
        4.5,
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 190)),
    );

    ui.label(
        RichText::new("futileviewer")
            .strong()
            .size(app.theme.font_size + 0.5)
            .color(TEXT_PRIMARY),
    );
    ui.label(
        RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
            .small()
            .color(TEXT_MUTED),
    );
}

fn render_action_and_tool_pills(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    // Primary Open button (borderless Sky Glass accent pill)
    let open_btn = egui::Button::new(
        RichText::new("打开检材")
            .size((app.theme.font_size - 0.5).max(11.0))
            .strong()
            .color(Color32::WHITE),
    )
    .fill(app.theme.accent())
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(9));
    if ui.add_enabled(!app.opening_source, open_btn).clicked() {
        if let Some(paths) = rfd::FileDialog::new()
            .set_title("选择取证数据库或证据文件（只读打开）")
            .pick_files()
        {
            for p in paths {
                app.open_path(ctx, p.to_string_lossy().into_owned());
            }
        }
    }

    // Dual segmented control: both options always visible side by side
    if let Some(zero_copy) = segmented_pair(
        ui,
        &app.theme,
        "工作副本",
        "零拷贝",
        app.zero_copy_mode,
        true,
        "打开模式：工作副本（自动隔离复制，支持 WAL 回放）或零拷贝只读（immutable=1）",
    ) {
        app.zero_copy_mode = zero_copy;
    }

    // Dual segmented control for companion WAL/SHM/Journal linking
    if let Some(single_only) = segmented_pair(
        ui,
        &app.theme,
        "关联WAL",
        "单文件",
        !app.auto_link_companions,
        true,
        "伴随文件：关联WAL（自动携带同目录 -wal/-shm/-journal）或单文件（仅打开选中文件）",
    ) {
        app.auto_link_companions = !single_only;
    }

    // Compact tool pills
    let has_source = app.active_source_id.is_some();
    tool_pill(ui, app, "加密库", ModalKind::SqlCipher, true);
    tool_pill(ui, app, "字节搜索", ModalKind::ByteSearch, has_source);
    if tool_pill(ui, app, "页与恢复", ModalKind::PageExplorer, has_source) {
        app.load_pages(ctx, 1);
    }
    tool_pill(ui, app, "SQL", ModalKind::SqlConsole, has_source);
    if tool_pill(ui, app, "插件", ModalKind::Plugin, true) && app.plugins.is_empty() {
        app.discover_plugins(ctx);
    }
    tool_pill(ui, app, "时间线", ModalKind::Timeline, true);
    tool_pill(ui, app, "别名", ModalKind::Alias, true);
    if tool_pill(ui, app, "审计链", ModalKind::SessionLog, true) {
        app.load_session_log(ctx);
    }
    tool_pill(ui, app, "外观", ModalKind::Appearance, true);
}

fn render_right_controls(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    app: &mut FutileViewerApp,
    is_maximized: bool,
) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;

        if window_ctrl_btn(ui, WinBtnKind::Close, "关闭窗口") {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        let max_kind = if is_maximized {
            WinBtnKind::Restore
        } else {
            WinBtnKind::Maximize
        };
        if window_ctrl_btn(ui, max_kind, "最大化 / 还原") {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
        }
        if window_ctrl_btn(ui, WinBtnKind::Minimize, "最小化") {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }

        ui.add_space(6.0);

        // Pin / Edge-hover auto-reveal mode toggles
        if panel_pin_pill(
            ui,
            &app.theme,
            "检视",
            app.theme.inspector_pinned,
            "右侧检视器：高亮=常驻显示；关闭=鼠标移至右边缘自动弹出",
        ) {
            app.theme.inspector_pinned = !app.theme.inspector_pinned;
            app.inspector_peek_open = false;
            app.inspector_leave_at = None;
        }
        if panel_pin_pill(
            ui,
            &app.theme,
            "侧栏",
            app.theme.sidebar_pinned,
            "左侧证据栏：高亮=常驻显示；关闭=鼠标移至左边缘自动弹出",
        ) {
            app.theme.sidebar_pinned = !app.theme.sidebar_pinned;
            app.sidebar_peek_open = false;
            app.sidebar_leave_at = None;
        }

        let drag_width = ui.available_width().max(16.0);
        let (_drag_rect, drag_resp) =
            ui.allocate_exact_size(Vec2::new(drag_width, 26.0), Sense::click_and_drag());
        if drag_resp.double_clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
        } else if drag_resp.drag_started_by(egui::PointerButton::Primary) {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
    });
}

fn panel_pin_pill(
    ui: &mut egui::Ui,
    theme: &crate::theme::ThemeConfig,
    label: &str,
    pinned: bool,
    tooltip: &str,
) -> bool {
    let btn = egui::Button::new(
        RichText::new(label)
            .size((theme.font_size - 0.8).max(11.0))
            .color(if pinned {
                theme.accent()
            } else {
                TEXT_SECONDARY
            }),
    )
    .fill(if pinned {
        theme.accent_soft(46)
    } else {
        Color32::from_rgba_unmultiplied(244, 251, 255, 132)
    })
    .stroke(if pinned {
        Stroke::new(1.0, theme.accent_soft(80))
    } else {
        Stroke::NONE
    })
    .corner_radius(CornerRadius::same(8));
    ui.add(btn).on_hover_text(tooltip).clicked()
}

fn tool_pill(
    ui: &mut egui::Ui,
    app: &mut FutileViewerApp,
    label: &str,
    kind: ModalKind,
    enabled: bool,
) -> bool {
    let active = app.active_modal == Some(kind);
    let btn = egui::Button::new(RichText::new(label).size(app.theme.font_size - 0.5).color(
        if active {
            app.theme.accent()
        } else if enabled {
            TEXT_SECONDARY
        } else {
            TEXT_MUTED
        },
    ))
    .fill(if active {
        app.theme.accent_soft(46)
    } else {
        Color32::from_rgba_unmultiplied(244, 251, 255, 132)
    })
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(9));

    if ui.add_enabled(enabled, btn).clicked() {
        let prev = app.active_modal;
        // N-11 item 7: cancel byte search when toggling it off OR switching
        // directly from ByteSearch to a different modal (`prev` was ByteSearch).
        if prev == Some(ModalKind::ByteSearch) {
            app.cancel_and_reset_byte_search();
        }
        app.active_modal = if active { None } else { Some(kind) };
        return app.active_modal == Some(kind);
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WinBtnKind {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn window_ctrl_btn(ui: &mut egui::Ui, kind: WinBtnKind, tooltip: &str) -> bool {
    let size = Vec2::new(32.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hovered = resp.hovered();
    let is_close = kind == WinBtnKind::Close;
    if hovered {
        let fill = if is_close {
            Color32::from_rgba_unmultiplied(239, 68, 68, 215)
        } else {
            Color32::from_rgba_unmultiplied(14, 165, 233, 46)
        };
        ui.painter().rect_filled(rect, CornerRadius::same(7), fill);
    }
    let color = if hovered && is_close {
        Color32::WHITE
    } else {
        TEXT_SECONDARY
    };
    let stroke = Stroke::new(1.3, color);
    let c = rect.center();
    match kind {
        WinBtnKind::Minimize => {
            ui.painter().line_segment(
                [Pos2::new(c.x - 5.0, c.y), Pos2::new(c.x + 5.0, c.y)],
                stroke,
            );
        }
        WinBtnKind::Maximize => {
            let box_rect = egui::Rect::from_center_size(c, Vec2::splat(9.0));
            ui.painter().rect_stroke(
                box_rect,
                CornerRadius::same(1),
                stroke,
                egui::StrokeKind::Inside,
            );
        }
        WinBtnKind::Restore => {
            let front = egui::Rect::from_center_size(c + Vec2::new(-1.5, 1.5), Vec2::splat(7.5));
            let back = egui::Rect::from_center_size(c + Vec2::new(1.5, -1.5), Vec2::splat(7.5));
            ui.painter().rect_stroke(
                back,
                CornerRadius::same(1),
                stroke,
                egui::StrokeKind::Inside,
            );
            ui.painter().rect_stroke(
                front,
                CornerRadius::same(1),
                stroke,
                egui::StrokeKind::Inside,
            );
        }
        WinBtnKind::Close => {
            ui.painter().line_segment(
                [
                    Pos2::new(c.x - 4.5, c.y - 4.5),
                    Pos2::new(c.x + 4.5, c.y + 4.5),
                ],
                stroke,
            );
            ui.painter().line_segment(
                [
                    Pos2::new(c.x + 4.5, c.y - 4.5),
                    Pos2::new(c.x - 4.5, c.y + 4.5),
                ],
                stroke,
            );
        }
    }
    resp.on_hover_text(tooltip).clicked()
}

pub fn render_status_bar(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let frame = egui::Frame::new()
        .fill(app.theme.surface_titlebar())
        .inner_margin(egui::Margin::symmetric(12, 4));

    egui::Panel::bottom("status_bar")
        .frame(frame)
        .show_separator_line(false)
        .show(ui, |ui| {
            let rect = ui.max_rect();
            ui.painter().line_segment(
                [
                    Pos2::new(rect.left() - 12.0, rect.top() - 4.0),
                    Pos2::new(rect.right() + 12.0, rect.top() - 4.0),
                ],
                Stroke::new(1.0, Color32::from_rgba_unmultiplied(14, 116, 180, 26)),
            );

            ui.horizontal(|ui| {
                if let Some(src) = app.active_source().cloned() {
                    ui.label(
                        RichText::new(format!("{} · {}", src.name, src.format))
                            .small()
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!("大小 {}", format_bytes(src.size_bytes)))
                            .small()
                            .color(TEXT_MUTED),
                    );
                    if let Some(wal_sz) = src.wal_size_bytes {
                        ui.label(
                            RichText::new(format!("WAL {}", format_bytes(wal_sz)))
                                .small()
                                .color(STATUS_WARN),
                        );
                    }
                    let hash_txt = match app.hash_states.get(&src.id.0) {
                        Some(HashState::Ready { sha256 }) => {
                            format!("SHA-256: {}…", &sha256[..12.min(sha256.len())])
                        }
                        Some(HashState::Computing { progress }) => {
                            format!("SHA-256: {:.0}%", progress * 100.0)
                        }
                        Some(HashState::Pending) => "SHA-256: 计算中…".to_string(),
                        Some(HashState::Failed { error }) => format!("哈希失败: {error}"),
                        None => "SHA-256: 就绪".to_string(),
                    };
                    ui.label(RichText::new(hash_txt).small().color(STATUS_OK));
                    if ui.small_button("校验原件").clicked() {
                        app.verify_source(ctx, src.id);
                    }
                    if app.closing_source || app.switching_view_mode {
                        ui.spinner();
                    }
                } else {
                    ui.label(
                        RichText::new(
                            "就绪 · 拖入文件或点击「打开检材」以只读方式分析数据库与取证文件",
                        )
                        .small()
                        .color(TEXT_MUTED),
                    );
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(toast) = app.toast.clone() {
                        if ui.small_button("✕").clicked() {
                            app.toast = None;
                        }
                        let color = if toast.is_error {
                            STATUS_DANGER
                        } else {
                            STATUS_OK
                        };
                        ui.label(RichText::new(toast.message).small().color(color));
                    }
                });
            });
        });
}
