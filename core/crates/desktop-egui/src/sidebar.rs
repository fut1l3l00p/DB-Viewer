use std::path::Path;

use eframe::egui::{
    self, Color32, CornerRadius, Order, Pos2, Rect, RichText, ScrollArea, Stroke, Vec2,
};
use futileviewer_service::{DatasetId, SourceId, ViewMode};

use crate::state::{format_bytes, FutileViewerApp};
use crate::theme::{
    glass_panel_frame, glass_panel_overlay_frame, segmented_pair, STATUS_OK, STATUS_WARN,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};

pub fn render_sidebar_docked(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    if !app.theme.sidebar_pinned {
        return;
    }

    egui::Panel::left("left_sidebar")
        .resizable(true)
        .default_size(app.theme.sidebar_width)
        .size_range(190.0..=380.0)
        .frame(egui::Frame::NONE.inner_margin(egui::Margin {
            left: 8,
            right: 4,
            top: 8,
            bottom: 8,
        }))
        .show_separator_line(false)
        .show(ui, |ui| {
            app.theme.sidebar_width = ui.available_width().clamp(190.0, 380.0);
            glass_panel_frame(&app.theme).show(ui, |ui| {
                ui.set_min_height(ui.available_height());
                render_sidebar_contents(ctx, ui, app);
            });
        });
}

pub fn render_sidebar_peek_overlay(
    ctx: &egui::Context,
    app: &mut FutileViewerApp,
    full_rect: Rect,
) {
    if app.theme.sidebar_pinned {
        app.sidebar_hover_rect = None;
        return;
    }
    let top_y = full_rect.top() + app.titlebar_height + 6.0;
    let bottom_y = (full_rect.bottom() - 32.0).max(top_y + 120.0);
    let height = (bottom_y - top_y).max(120.0);

    if !app.sidebar_peek_open {
        app.sidebar_hover_rect = None;
        if app.active_modal.is_none() {
            // Subtle discoverable sky-glass edge strip along the left border.
            let mid_y = (top_y + bottom_y) * 0.5;
            let bar_rect = Rect::from_min_max(
                Pos2::new(full_rect.left() + 1.0, mid_y - 44.0),
                Pos2::new(full_rect.left() + 5.0, mid_y + 44.0),
            );
            ctx.layer_painter(egui::LayerId::new(
                Order::Foreground,
                egui::Id::unique("left_edge_peek_hint"),
            ))
            .rect_filled(bar_rect, CornerRadius::same(3), app.theme.accent_soft(135));
        }
        return;
    }

    let width = app.theme.sidebar_width.clamp(220.0, 360.0);
    let area_resp = egui::Area::new(egui::Id::unique("left_sidebar_peek_overlay"))
        .order(Order::Foreground)
        .fixed_pos(Pos2::new(full_rect.left() + 6.0, top_y))
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.set_height(height);
            glass_panel_overlay_frame(&app.theme).show(ui, |ui| {
                ui.set_width((width - 20.0).max(160.0));
                ui.set_min_height((height - 20.0).max(100.0));
                ui.set_max_height((height - 20.0).max(100.0));
                render_sidebar_contents(ctx, ui, app);
            });
        });
    app.sidebar_hover_rect = Some(area_resp.response.rect);
}

fn render_sidebar_contents(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let mut select_src: Option<SourceId> = None;
    let mut close_src: Option<SourceId> = None;
    let mut switch_view: Option<(SourceId, ViewMode)> = None;
    let mut open_sibling: Option<String> = None;
    let mut select_ds: Option<DatasetId> = None;

    ui.horizontal(|ui| {
        ui.label(RichText::new("证据源").strong().color(TEXT_PRIMARY));
        ui.label(
            RichText::new(format!("({})", app.sources.len()))
                .small()
                .color(TEXT_MUTED),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let pin_label = if app.theme.sidebar_pinned {
                "自动隐藏"
            } else {
                "固定常驻"
            };
            let pin_btn = egui::Button::new(
                RichText::new(pin_label)
                    .size((app.theme.font_size - 2.0).max(10.0))
                    .color(if app.theme.sidebar_pinned {
                        TEXT_MUTED
                    } else {
                        app.theme.accent()
                    }),
            )
            .fill(if app.theme.sidebar_pinned {
                app.theme.surface_subtle()
            } else {
                app.theme.accent_soft(42)
            })
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(0.0, 18.0));
            if ui
                .add(pin_btn)
                .on_hover_text(if app.theme.sidebar_pinned {
                    "切换为自动隐藏：鼠标移至窗口左边缘时弹出"
                } else {
                    "固定左侧栏常驻显示"
                })
                .clicked()
            {
                app.theme.sidebar_pinned = !app.theme.sidebar_pinned;
                app.sidebar_peek_open = false;
                app.sidebar_leave_at = None;
            }
        });
    });
    ui.add_space(4.0);

    if app.sources.is_empty() {
        ui.label(
            RichText::new(
                "尚未打开检材\n支持 SQLite / Plist / LevelDB / MMKV / Protobuf / 日志 / $I",
            )
            .small()
            .color(TEXT_MUTED),
        );
        if !app.local_history.recent_files.is_empty() {
            ui.add_space(6.0);
            let mut open_recent: Option<String> = None;
            let mut clear_recent = false;
            egui::CollapsingHeader::new(
                RichText::new(format!(
                    "最近打开 ({})",
                    app.local_history.recent_files.len()
                ))
                .small()
                .color(TEXT_SECONDARY),
            )
            .default_open(true)
            .show(ui, |ui| {
                for p in &app.local_history.recent_files {
                    let name = Path::new(p)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| p.clone());
                    if ui.small_button(name).on_hover_text(p).clicked() {
                        open_recent = Some(p.clone());
                    }
                }
                if ui.small_button("清空最近记录").clicked() {
                    clear_recent = true;
                }
            });
            if clear_recent {
                app.local_history.recent_files.clear();
            }
            if let Some(p) = open_recent {
                app.open_path(ctx, p);
            }
        }
    } else {
        let active_id = app.active_source_id.as_ref();
        ScrollArea::vertical()
            .id_salt("sources_scroll")
            .max_height(180.0)
            .show(ui, |ui| {
                for src in &app.sources {
                    let selected = active_id == Some(&src.id);
                    let card_fill = if selected {
                        app.theme.accent_soft(42)
                    } else {
                        app.theme.surface_card()
                    };
                    let card_stroke = if selected {
                        Stroke::new(1.0, app.theme.accent())
                    } else {
                        Stroke::new(1.0, app.theme.hairline())
                    };
                    egui::Frame::new()
                        .fill(card_fill)
                        .stroke(card_stroke)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if ui
                                    .selectable_label(
                                        selected,
                                        RichText::new(&src.name).strong().color(TEXT_PRIMARY),
                                    )
                                    .clicked()
                                    && !selected
                                {
                                    select_src = Some(src.id.clone());
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add_enabled(
                                                !app.closing_source,
                                                egui::Button::new("×").small(),
                                            )
                                            .on_hover_text("异步安全关闭并校验原件")
                                            .clicked()
                                        {
                                            close_src = Some(src.id.clone());
                                        }
                                    },
                                );
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(&src.format).small().color(app.theme.accent()),
                                );
                                let mode_str = if src.working_copy_dir.is_some() {
                                    "副本"
                                } else {
                                    "零拷贝"
                                };
                                ui.label(RichText::new(mode_str).small().color(STATUS_OK));
                                ui.label(
                                    RichText::new(format_bytes(src.size_bytes))
                                        .small()
                                        .color(TEXT_MUTED),
                                );
                                if src.wal_size_bytes.is_some() {
                                    ui.label(RichText::new("WAL").small().color(STATUS_WARN));
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
            });
    }

    // Active source view mode + sibling DB quick-open (E-01: async view mode switch)
    if let Some(active) = app.active_source() {
        if active.wal_size_bytes.is_some() || active.format == "sqlite" {
            // N-02 / N-11 item 11: zero-copy mode never replays WAL, so disable toggles.
            let zero_copy = active.working_copy_dir.is_none();
            const ZERO_COPY_NOTE: &str = "零拷贝不重放 WAL，仅主库视图";
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("视图:").small().color(TEXT_MUTED));
                let is_wal = active.view_mode == ViewMode::MainWithWal;
                let can_toggle = !app.switching_view_mode && !zero_copy;
                let tip = if zero_copy {
                    ZERO_COPY_NOTE
                } else {
                    "切换 SQLite WAL 回放视图（主库+WAL / 仅主库）"
                };
                if let Some(main_only_clicked) = segmented_pair(
                    ui,
                    &app.theme,
                    "主库+WAL",
                    "仅主库",
                    !is_wal,
                    can_toggle,
                    tip,
                ) {
                    let target = if main_only_clicked {
                        ViewMode::MainOnly
                    } else {
                        ViewMode::MainWithWal
                    };
                    switch_view = Some((active.id.clone(), target));
                }
            });
            if zero_copy {
                ui.label(RichText::new(ZERO_COPY_NOTE).small().color(TEXT_MUTED));
            }
        }

        if !active.sibling_dbs.is_empty() {
            ui.add_space(4.0);
            egui::CollapsingHeader::new(
                RichText::new(format!("同目录关联库 ({})", active.sibling_dbs.len()))
                    .small()
                    .color(TEXT_SECONDARY),
            )
            .show(ui, |ui| {
                for sib in &active.sibling_dbs {
                    let sib_name = Path::new(sib)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| sib.clone());
                    if ui
                        .small_button(format!("↗ {sib_name}"))
                        .on_hover_text(sib)
                        .clicked()
                    {
                        open_sibling = Some(sib.clone());
                    }
                }
            });
        }
    }

    ui.add_space(8.0);
    ui.separator();
    ui.add_space(4.0);

    ui.horizontal(|ui| {
        ui.label(RichText::new("数据集 / 表").strong().color(TEXT_PRIMARY));
        ui.label(
            RichText::new(format!("({})", app.datasets.len()))
                .small()
                .color(TEXT_MUTED),
        );
    });
    ui.add_space(4.0);
    ui.add(
        egui::TextEdit::singleline(&mut app.dataset_filter)
            .hint_text("筛选表名…")
            .desired_width(f32::INFINITY),
    );
    ui.add_space(4.0);

    let filter_lower = app.dataset_filter.trim().to_lowercase();
    let active_ds = app.active_dataset_id.as_ref();

    ScrollArea::vertical()
        .id_salt("datasets_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            for ds in &app.datasets {
                if !filter_lower.is_empty() && !ds.name.to_lowercase().contains(&filter_lower) {
                    continue;
                }
                let selected = active_ds == Some(&ds.id);
                let full_label = match ds.row_count_estimate {
                    Some(cnt) => format!("{} ({cnt})", ds.name),
                    None => ds.name.clone(),
                };
                let desired = egui::vec2(ui.available_width(), 25.0);
                let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
                if ui.is_rect_visible(rect) {
                    let fill = if selected {
                        app.theme.accent_soft(42)
                    } else if resp.hovered() {
                        app.theme.accent_soft(22)
                    } else {
                        egui::Color32::TRANSPARENT
                    };
                    if fill != Color32::TRANSPARENT {
                        ui.painter().rect_filled(rect, CornerRadius::same(7), fill);
                    }
                    if selected {
                        let bar = egui::Rect::from_min_max(
                            egui::pos2(rect.left() + 2.0, rect.top() + 5.0),
                            egui::pos2(rect.left() + 5.0, rect.bottom() - 5.0),
                        );
                        ui.painter()
                            .rect_filled(bar, CornerRadius::same(2), app.theme.accent());
                    }
                    let text_color = if selected {
                        app.theme.accent()
                    } else {
                        TEXT_PRIMARY
                    };
                    let count_txt = ds.row_count_estimate.map(|c| format!("{c}"));
                    let right_pad = if count_txt.is_some() { 48.0 } else { 8.0 };
                    let text_rect = egui::Rect::from_min_max(
                        egui::pos2(rect.left() + 10.0, rect.top()),
                        egui::pos2(
                            (rect.right() - right_pad).max(rect.left() + 20.0),
                            rect.bottom(),
                        ),
                    );
                    ui.painter().with_clip_rect(text_rect).text(
                        egui::pos2(text_rect.left(), text_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        &ds.name,
                        egui::FontId::proportional(app.theme.font_size - 0.5),
                        text_color,
                    );
                    if let Some(cnt) = count_txt {
                        ui.painter().text(
                            egui::pos2(rect.right() - 8.0, rect.center().y),
                            egui::Align2::RIGHT_CENTER,
                            cnt,
                            egui::FontId::proportional((app.theme.font_size - 2.0).max(10.0)),
                            TEXT_MUTED,
                        );
                    }
                }
                let resp = resp.on_hover_text(&full_label);
                if resp.clicked() && !selected {
                    select_ds = Some(ds.id.clone());
                }
            }
        });

    if let Some(sid) = select_src {
        app.select_source(ctx, sid);
    }
    if let Some(sid) = close_src {
        app.close_source_async(ctx, sid);
    }
    if let Some((sid, mode)) = switch_view {
        app.set_view_mode_async(ctx, sid, mode);
    }
    if let Some(path) = open_sibling {
        app.open_path(ctx, path);
    }
    if let Some(did) = select_ds {
        app.select_dataset(ctx, did);
    }
}
