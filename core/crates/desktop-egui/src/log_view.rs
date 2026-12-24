use std::sync::atomic::Ordering;

use eframe::egui::{self, RichText, ScrollArea};
use futileviewer_model::ByteSpan;
use futileviewer_service::RawTarget;

use crate::state::FutileViewerApp;
use crate::theme::{
    glass_card_frame, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TYPE_INT,
};

pub fn render_log_view(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let Some(source_id) = app.active_source_id.clone() else {
        ui.centered_and_justified(|ui| {
            ui.label(RichText::new("请先打开文本/日志文件进行流式搜索").color(TEXT_MUTED));
        });
        return;
    };

    glass_card_frame(&app.theme).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("日志流式检索").strong().color(TEXT_PRIMARY));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut app.log_query)
                    .hint_text("输入关键字或正则表达式…")
                    .desired_width(240.0),
            );
            ui.checkbox(&mut app.log_regex, "正则");
            ui.checkbox(&mut app.log_ignore_case, "忽略大小写");
            ui.checkbox(&mut app.log_strip_ansi, "去 ANSI");

            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui
                .add_enabled(!app.log_loading, egui::Button::new("搜索"))
                .clicked()
                || enter)
                && !app.log_loading
            {
                app.run_log_search(ctx);
            }
            if app.log_loading {
                ui.spinner();
                if ui.button("取消").clicked() {
                    // E-08: Real backend cancellation wired to search_log_with_cancel
                    app.log_cancel.store(true, Ordering::Relaxed);
                    app.log_req_id += 1;
                    app.log_loading = false;
                }
            }
        });
    });

    ui.add_space(6.0);

    let mut load_window_req: Option<(u64, u64)> = None;
    let mut jump_hex_offset: Option<u64> = None;

    ui.columns(2, |cols| {
        glass_card_frame(&app.theme).show(&mut cols[0], |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("命中列表").strong().color(TEXT_PRIMARY));
                if let Some(res) = &app.log_result {
                    ui.label(
                        RichText::new(format!(
                            "展示 {} / 共 {} 处{}",
                            res.matches.len(),
                            res.total_matches,
                            if res.truncated { " (已截断)" } else { "" }
                        ))
                        .small()
                        .color(if res.truncated {
                            STATUS_WARN
                        } else {
                            TEXT_MUTED
                        }),
                    );
                    if res.truncated_lines > 0 {
                        ui.label(
                            RichText::new(format!(
                                "⚠ {} 行超 256KiB 已分块扫描",
                                res.truncated_lines
                            ))
                            .small()
                            .color(STATUS_WARN),
                        );
                    }
                }
            });
            ui.add_space(4.0);
            ScrollArea::vertical()
                .id_salt("log_matches_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if let Some(res) = &app.log_result {
                        for m in &res.matches {
                            ui.horizontal(|ui| {
                                if ui
                                    .selectable_label(
                                        false,
                                        RichText::new(format!(
                                            "L{} @0x{:X}",
                                            m.line_no, m.byte_offset
                                        ))
                                        .monospace()
                                        .small()
                                        .color(TYPE_INT),
                                    )
                                    .clicked()
                                {
                                    load_window_req = Some((m.byte_offset, m.line_no));
                                }
                                if ui.small_button("Hex").clicked() {
                                    jump_hex_offset = Some(m.byte_offset);
                                }
                                ui.label(RichText::new(&m.preview).small().color(TEXT_PRIMARY));
                            });
                        }
                    } else {
                        ui.label(
                            RichText::new(
                                "支持大文件有界分块扫描与实时取消，点击命中行查看前后文上下文",
                            )
                            .small()
                            .color(TEXT_MUTED),
                        );
                    }
                });
        });

        glass_card_frame(&app.theme).show(&mut cols[1], |ui| {
            ui.label(
                RichText::new("前后文上下文窗口")
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ScrollArea::both()
                .id_salt("log_window_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if !app.log_window.is_empty() {
                        for line in &app.log_window {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{:>6}", line.line_no))
                                        .monospace()
                                        .small()
                                        .color(TEXT_SECONDARY),
                                );
                                ui.label(
                                    RichText::new(&line.preview)
                                        .monospace()
                                        .small()
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        }
                    } else {
                        ui.label(
                            RichText::new("点击左侧命中行加载前 15 行 + 后 25 行上下文")
                                .small()
                                .color(TEXT_MUTED),
                        );
                    }
                });
        });
    });

    if let Some((off, line_no)) = load_window_req {
        app.load_log_window(ctx, off, line_no);
    }
    if let Some(off) = jump_hex_offset {
        let span = ByteSpan {
            offset: off,
            len: 32,
        };
        app.jump_to_hex(ctx, RawTarget::SourceMain(source_id), off, Some(vec![span]));
    }
}
