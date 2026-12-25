use eframe::egui::{self, Color32, RichText, ScrollArea};
use futileviewer_model::ByteSpan;
use futileviewer_service::RawTarget;

use crate::state::{format_bytes, FutileViewerApp, STRING_SCAN_MAX_BYTES};
use crate::theme::{
    glass_card_frame, STATUS_WARN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TYPE_INT,
};

pub fn render_hex_view(ctx: &egui::Context, ui: &mut egui::Ui, app: &mut FutileViewerApp) {
    let Some(target) = app.effective_hex_target() else {
        ui.centered_and_justified(|ui| {
            ui.label(RichText::new("请先打开检材以查看原始字节").color(TEXT_MUTED));
        });
        return;
    };

    // Top control bar
    glass_card_frame(&app.theme).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            // Target selector
            if let Some(sid) = app.active_source_id.clone() {
                let is_main = matches!(target, RawTarget::SourceMain(_));
                let is_wal = matches!(target, RawTarget::SourceWal(_));
                if ui.selectable_label(is_main, "主文件").clicked() && !is_main {
                    app.jump_to_hex(ctx, RawTarget::SourceMain(sid.clone()), 0, None);
                }
                let has_wal = app.active_source().and_then(|s| s.wal_size_bytes).is_some();
                if has_wal && ui.selectable_label(is_wal, "WAL 文件").clicked() && !is_wal {
                    app.jump_to_hex(ctx, RawTarget::SourceWal(sid), 0, None);
                }
                if let RawTarget::Blob(ref bid) = target {
                    ui.label(
                        RichText::new(format!("当前目标: BLOB {}", bid.0))
                            .small()
                            .color(app.theme.accent()),
                    );
                }
            }

            ui.separator();

            ui.label(RichText::new("偏移:").small().color(TEXT_SECONDARY));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut app.hex_offset_input)
                    .desired_width(110.0)
                    .hint_text("0x0 或十进制"),
            );
            let go = ui.button("跳转").clicked()
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if go {
                if let Some(off) = parse_offset(&app.hex_offset_input) {
                    app.hex_offset = off;
                    app.load_hex(ctx);
                } else {
                    app.set_toast(true, "偏移格式无效（支持 0x... 或十进制）");
                }
            }

            let step = app.hex_page_size as u64;
            if ui
                .add_enabled(app.hex_offset > 0, egui::Button::new("上页"))
                .clicked()
            {
                app.hex_offset = app.hex_offset.saturating_sub(step);
                app.hex_offset_input = format!("0x{:x}", app.hex_offset);
                app.load_hex(ctx);
            }
            if ui
                .add_enabled(
                    app.hex_offset.saturating_add(step) < app.hex_total_size,
                    egui::Button::new("下页"),
                )
                .clicked()
            {
                app.hex_offset = app.hex_offset.saturating_add(step);
                app.hex_offset_input = format!("0x{:x}", app.hex_offset);
                app.load_hex(ctx);
            }

            ui.label(
                RichText::new(format!(
                    "总大小: {} · 已加载 {} B",
                    format_bytes(app.hex_total_size),
                    app.hex_bytes.len()
                ))
                .small()
                .color(TEXT_MUTED),
            );

            // A-16: Only show highlight count if bound target matches current effective target!
            if let Some((ref hl_target, ref spans)) = app.hex_highlights {
                if hl_target == &target && !spans.is_empty() {
                    ui.label(
                        RichText::new(format!("高亮 {} 处", spans.len()))
                            .small()
                            .color(STATUS_WARN),
                    );
                    if ui.small_button("清除高亮").clicked() {
                        app.hex_highlights = None;
                    }
                }
            }
        });
    });

    ui.add_space(6.0);

    // Split Hex dump (left) + String Extraction panel (right)
    let avail_w = ui.available_width();
    let show_side_by_side = avail_w >= 760.0;

    if show_side_by_side {
        ui.columns(2, |cols| {
            render_hex_dump(&mut cols[0], app, &target);
            render_string_extractor(ctx, &mut cols[1], app, &target);
        });
    } else {
        render_hex_dump(ui, app, &target);
        ui.add_space(6.0);
        render_string_extractor(ctx, ui, app, &target);
    }
}

fn render_hex_dump(ui: &mut egui::Ui, app: &FutileViewerApp, target: &RawTarget) {
    // A-16: strictly verify highlight target matches current effective target
    let active_spans: &[ByteSpan] = match &app.hex_highlights {
        Some((hl_target, spans)) if hl_target == target => spans.as_slice(),
        _ => &[],
    };

    glass_card_frame(&app.theme).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("十六进制视图").strong().color(TEXT_PRIMARY));
            if app.hex_loading {
                ui.spinner();
            }
        });
        ui.add_space(4.0);

        ScrollArea::both()
            .id_salt("hex_dump_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let rows = app.hex_bytes.len().div_ceil(16);
                for r in 0..rows {
                    let row_start = app.hex_offset + (r as u64) * 16;
                    let slice_start = r * 16;
                    let slice_end = (slice_start + 16).min(app.hex_bytes.len());
                    let chunk = &app.hex_bytes[slice_start..slice_end];

                    let row_highlighted = active_spans.iter().any(|sp| {
                        let row_end = row_start + chunk.len() as u64;
                        let sp_end = sp.offset.saturating_add(sp.len);
                        sp.offset < row_end && sp_end > row_start
                    });

                    let mut hex_str = String::with_capacity(48);
                    let mut ascii_str = String::with_capacity(16);
                    for (i, &b) in chunk.iter().enumerate() {
                        if i == 8 {
                            hex_str.push(' ');
                        }
                        use std::fmt::Write as _;
                        let _ = write!(hex_str, "{b:02X} ");
                        if (0x20..=0x7E).contains(&b) {
                            ascii_str.push(b as char);
                        } else {
                            ascii_str.push('.');
                        }
                    }
                    let line = format!("{row_start:08X}  {hex_str:<49}  |{ascii_str}|");
                    let mut text = RichText::new(line).monospace().color(if row_highlighted {
                        STATUS_WARN
                    } else {
                        TEXT_PRIMARY
                    });
                    if row_highlighted {
                        text = text
                            .background_color(Color32::from_rgba_unmultiplied(250, 204, 21, 78));
                    }
                    ui.label(text);
                }
            });
    });
}

fn render_string_extractor(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    app: &mut FutileViewerApp,
    target: &RawTarget,
) {
    let mut jump_req: Option<(u64, u64)> = None;

    glass_card_frame(&app.theme).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("字符串提取").strong().color(TEXT_PRIMARY));
            egui::ComboBox::from_id_salt("str_enc_combo")
                .selected_text(&app.strings_encoding)
                .width(84.0)
                .show_ui(ui, |ui| {
                    for enc in ["utf-8", "ascii", "utf-16le", "utf-16be"] {
                        ui.selectable_value(&mut app.strings_encoding, enc.to_string(), enc);
                    }
                });
            ui.add(
                egui::DragValue::new(&mut app.strings_min_len)
                    .range(2..=64)
                    .prefix("最小长度 "),
            );
            // A-13: Always enabled whenever effective_hex_target() is Some!
            if ui
                .add_enabled(!app.strings_loading, egui::Button::new("提取"))
                .clicked()
            {
                app.extract_strings(ctx);
            }
            if app.strings_loading {
                ui.spinner();
            }
        });

        // N-11 item 9: show the actual scanned window (offset .. offset + 4 MiB).
        let scan_start = app.strings_scan_offset.unwrap_or(app.hex_offset);
        let scan_end = scan_start.saturating_add(u64::from(STRING_SCAN_MAX_BYTES));
        ui.label(
            RichText::new(format!(
                "{}扫描范围: 0x{:X} .. 0x{:X}（4 MiB 窗口）",
                if app.strings_scan_offset.is_some() {
                    "已"
                } else {
                    "待"
                },
                scan_start,
                scan_end
            ))
            .small()
            .color(TEXT_MUTED),
        );

        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut app.strings_filter)
                .hint_text("过滤已提取字符串…")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(4.0);

        let q = app.strings_filter.trim().to_lowercase();
        ScrollArea::vertical()
            .id_salt("extracted_strings_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if app.extracted_strings.is_empty() {
                    ui.label(
                        RichText::new("点击「提取」扫描当前目标中的可打印字符串（支持 UTF-8 / ASCII / UTF-16LE / UTF-16BE）")
                            .small()
                            .color(TEXT_MUTED),
                    );
                } else {
                    for (idx, item) in app.extracted_strings.iter().enumerate() {
                        if !q.is_empty()
                            && !app
                                .extracted_strings_lower
                                .get(idx)
                                .is_some_and(|haystack| haystack.contains(&q))
                        {
                            continue;
                        }
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(
                                    false,
                                    RichText::new(format!("0x{:X}", item.offset))
                                        .monospace()
                                        .small()
                                        .color(TYPE_INT),
                                )
                                .clicked()
                            {
                                jump_req = Some((item.offset, item.len as u64));
                            }
                            if item.truncated {
                                ui.label(RichText::new("[截断]").small().color(STATUS_WARN));
                            }
                            ui.label(RichText::new(&item.text).small().color(TEXT_PRIMARY));
                        });
                    }
                }
            });
    });

    if let Some((off, len)) = jump_req {
        let span = ByteSpan {
            offset: off,
            len: len.max(1),
        };
        app.jump_to_hex(ctx, target.clone(), off, Some(vec![span]));
    }
}

fn parse_offset(input: &str) -> Option<u64> {
    let s = input.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}
