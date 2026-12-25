#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod chrome;
mod diff_view;
mod hex_view;
mod inspector;
mod log_view;
mod modals;
mod sidebar;
mod state;
mod table_view;
mod theme;
mod timeline;

use eframe::egui::{self, CornerRadius, RichText, ViewportCommand};
use state::{CenterTab, FutileViewerApp, ModalKind, HISTORY_STORAGE_KEY};
use theme::{
    glass_panel_frame, paint_backdrop, STATUS_DANGER, TEXT_PRIMARY, TEXT_SECONDARY,
    THEME_STORAGE_KEY,
};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        // Disable eframe's persisted window geometry on frameless Windows windows:
        // restoring saved `maximized: true` / `scale_factor` caused tiny startup slivers.
        persist_window: false,
        viewport: egui::ViewportBuilder::default()
            .with_title("futileviewer")
            .with_decorations(false)
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([960.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        "futileviewer",
        options,
        Box::new(|cc| {
            let mut app = FutileViewerApp::new(cc);
            // E-12: Open all existing argv paths and report missing ones clearly
            for arg_path in std::env::args().skip(1) {
                if std::path::Path::new(&arg_path).exists() {
                    app.open_path(&cc.egui_ctx, arg_path);
                } else {
                    app.set_toast(true, format!("启动参数路径不存在: {arg_path}"));
                }
            }
            Ok(Box::new(app))
        }),
    )
}

impl eframe::App for FutileViewerApp {
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        if let Ok(json) = serde_json::to_string(&self.theme) {
            storage.set_string(THEME_STORAGE_KEY, json);
        }
        if let Ok(json) = serde_json::to_string(&self.local_history) {
            storage.set_string(HISTORY_STORAGE_KEY, json);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // E-03: Cleanly close all open sources & verify original evidence on normal exit
        self.close_all_sources_on_exit();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Drain async worker results + run debounced filter validation (E-01)
        self.drain_results(&ctx);
        self.poll_debounced_filter_validation(&ctx);

        // Global keyboard shortcuts (Ctrl+K command palette, Ctrl+O open, Ctrl+F byte search)
        if !ctx.egui_wants_keyboard_input() {
            let (open_palette, open_file, open_search) = ctx.input(|i| {
                (
                    i.modifiers.command && i.key_pressed(egui::Key::K),
                    i.modifiers.command && i.key_pressed(egui::Key::O),
                    i.modifiers.command && i.key_pressed(egui::Key::F),
                )
            });
            if open_palette {
                self.switch_modal(&ctx, Some(ModalKind::CommandPalette));
            } else if open_file {
                if let Some(paths) = rfd::FileDialog::new()
                    .set_title("选择取证数据库或证据文件（只读打开）")
                    .pick_files()
                {
                    for p in paths {
                        self.open_path(&ctx, p.to_string_lossy().into_owned());
                    }
                }
            } else if open_search && self.active_source_id.is_some() {
                self.switch_modal(&ctx, Some(ModalKind::ByteSearch));
            }
        }

        // E-12: Open ALL dropped files on multi-file drag-and-drop
        let dropped: Vec<String> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| {
                    let p = f.path();
                    (!p.as_os_str().is_empty()).then(|| p.to_string_lossy().into_owned())
                })
                .collect()
        });
        for path in dropped {
            self.open_path(&ctx, path);
        }

        // Paint seamless full-bleed Sky Glass backdrop (gradient + optional wallpaper)
        let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        let is_minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        let full_rect = ctx.content_rect();
        if !self.startup_size_checked && !is_minimized && !is_maximized {
            self.startup_size_checked = true;
            if full_rect.width() < 900.0 || full_rect.height() < 560.0 {
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(egui::vec2(1360.0, 860.0)));
            }
        }
        paint_backdrop(
            &ctx,
            full_rect,
            &self.theme,
            self.wallpaper_tex.as_ref(),
            is_maximized,
        );

        // 8-direction invisible edge resize handles for frameless window
        chrome::handle_frameless_resize(&ctx);

        // Update edge-hover auto-reveal state before drawing sidebars/chrome
        self.update_edge_peek_state(&ctx, full_rect);

        // Seamless integrated top bar & bottom status bar
        chrome::render_titlebar(&ctx, ui, self);
        chrome::render_status_bar(&ctx, ui, self);

        // E-12: Graceful init error screen instead of panicking at startup
        if let Some(ref err) = self.init_error {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.inner_margin(egui::Margin::same(24)))
                .show(ui, |ui| {
                    glass_panel_frame(&self.theme).show(ui, |ui| {
                        ui.centered_and_justified(|ui| {
                            ui.label(RichText::new(err).size(16.0).color(STATUS_DANGER));
                        });
                    });
                });
            return;
        }

        // Docked left & right glass panels (when pinned); edge-hover overlays render after CentralPanel.
        sidebar::render_sidebar_docked(&ctx, ui, self);
        inspector::render_inspector_docked(&ctx, ui, self);

        // Center workspace glass panel (extra outer margin when unpinned so row clicks clear the 14px peek band, N-32)
        let center_left_margin = if self.theme.sidebar_pinned { 4 } else { 16 };
        let center_right_margin = if self.theme.inspector_pinned { 4 } else { 16 };
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.inner_margin(egui::Margin {
                left: center_left_margin,
                right: center_right_margin,
                top: 8,
                bottom: 8,
            }))
            .show(ui, |ui| {
                glass_panel_frame(&self.theme).show(ui, |ui| {
                    ui.set_min_height(ui.available_height());

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let tabs = [
                            (CenterTab::Table, "数据表"),
                            (CenterTab::Tree, "树视图"),
                            (CenterTab::Hex, "十六进制 / 字符串"),
                            (CenterTab::Log, "日志检索"),
                        ];
                        for (tab, label) in tabs {
                            let active = self.center_tab == tab;
                            let btn =
                                egui::Button::new(RichText::new(label).strong().color(if active {
                                    self.theme.accent()
                                } else {
                                    TEXT_SECONDARY
                                }))
                                .fill(if active {
                                    self.theme.accent_soft(46)
                                } else {
                                    self.theme.surface_subtle()
                                })
                                .stroke(egui::Stroke::NONE)
                                .corner_radius(CornerRadius::same(9));
                            if ui.add(btn).clicked() {
                                self.center_tab = tab;
                                if tab == CenterTab::Hex && self.hex_bytes.is_empty() {
                                    self.load_hex(&ctx);
                                } else if tab == CenterTab::Tree && self.tree_root.is_none() {
                                    self.load_tree(&ctx);
                                }
                            }
                        }

                        if let Some(ds) = self.active_dataset_id.as_ref() {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(format!("当前表: {}", ds.0))
                                            .small()
                                            .color(TEXT_PRIMARY),
                                    );
                                },
                            );
                        }
                    });

                    ui.add_space(6.0);

                    match self.center_tab {
                        CenterTab::Table => table_view::render_table_view(&ctx, ui, self),
                        CenterTab::Tree => table_view::render_tree_view(&ctx, ui, self),
                        CenterTab::Hex => hex_view::render_hex_view(&ctx, ui, self),
                        CenterTab::Log => log_view::render_log_view(&ctx, ui, self),
                    }
                });
            });

        // Edge-hover auto-reveal floating sidebars & subtle edge handles (when unpinned)
        sidebar::render_sidebar_peek_overlay(&ctx, self, full_rect);
        inspector::render_inspector_peek_overlay(&ctx, self, full_rect);

        // Floating Sky Glass modals/drawers (centered cleanly below titlebar)
        modals::render_active_modal(&ctx, self);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use futileviewer_format_sqlite::{RecoveredRecord, RecoveredRecordField, RecoveryReport};
    use futileviewer_service::{
        CellValue, DatasetId, DatasetSchema, FieldSchema, PageResult, RawTarget, RowData, SourceId,
    };

    use crate::state::{
        cell_contains_truncated_line_marker, count_truncated_line_cells, extract_tombstone_context,
        normalize_sqlcipher_key, page_has_next_page, partition_tombstone_records,
        plan_tombstone_recovery, recovery_fragment_target, TombstoneRecoveryPlan,
        TRUNCATED_LINE_MARKER,
    };

    fn make_field(name: &str) -> FieldSchema {
        FieldSchema {
            name: name.to_string(),
            declared_type: "TEXT".to_string(),
            storage_affinity: "TEXT".to_string(),
            semantic: None,
            pushdown: true,
        }
    }

    #[test]
    fn e07_normalize_sqlcipher_key_handles_prefix_and_raw_flag() {
        assert_eq!(
            normalize_sqlcipher_key("0xDEADBEEF", false),
            ("DEADBEEF".to_string(), true)
        );
        assert_eq!(
            normalize_sqlcipher_key("x'0123abcd'", false),
            ("0123abcd".to_string(), true)
        );
        assert_eq!(
            normalize_sqlcipher_key("X'CAFEBABE'", false),
            ("CAFEBABE".to_string(), true)
        );
        assert_eq!(
            normalize_sqlcipher_key("aabbccdd", true),
            ("aabbccdd".to_string(), true)
        );
        assert_eq!(
            normalize_sqlcipher_key("my-passphrase", false),
            ("my-passphrase".to_string(), false)
        );
    }

    #[test]
    fn e09_extract_tombstone_context_reads_zchangedentity_and_ztombstone_tokens() {
        let schema = DatasetSchema {
            source_id: SourceId::new("s1"),
            dataset_id: DatasetId::new("ACHANGE"),
            fields: vec![
                make_field("ZCHANGEDENTITY"),
                make_field("ZENTITYPK"),
                make_field("ZCHANGETYPE"),
                make_field("ZTOMBSTONE0"),
                make_field("ZTOMBSTONE1"),
            ],
            rowid_column: Some("rowid".to_string()),
            primary_key: vec![],
        };
        let row = RowData {
            rowid: Some(1),
            values: vec![
                CellValue::Int(18),
                CellValue::Int(42),
                CellValue::Int(2),
                CellValue::Null,
                CellValue::Text("A1B2C3D4-1111-2222-3333-444455556666".to_string()),
            ],
        };
        let mut ent_map = HashMap::new();
        ent_map.insert(18, "ZASSET".to_string());

        let ctx = extract_tombstone_context(&schema, &row, Some(&ent_map))
            .expect("should detect ACHANGE tombstone context");
        assert_eq!(ctx.entity_id, Some(18));
        assert_eq!(ctx.entity_pk, 42);
        assert_eq!(ctx.change_type, Some(2));
        assert_eq!(ctx.resolved_table.as_deref(), Some("ZASSET"));
        assert_eq!(
            ctx.best_token.as_deref(),
            Some("A1B2C3D4-1111-2222-3333-444455556666")
        );
    }

    #[test]
    fn e09_partition_never_marks_unresolved_table_as_exact_match() {
        let rec = RecoveredRecord {
            page_number: 5,
            wal_frame_index: Some(1),
            file_offset: 4096,
            table_name: Some("ZOTHER".to_string()),
            rowid: 42,
            region_kind: "WalOldFrame".to_string(),
            fields: vec![RecoveredRecordField {
                name: "col".to_string(),
                value: "v".to_string(),
            }],
        };
        let report = RecoveryReport {
            pages_scanned: 10,
            total_pages: 10,
            freelist_trunks_scanned: 0,
            freelist_leaves_scanned: 0,
            wal_frames_total: 1,
            wal_frames_scanned: 1,
            wal_old_frames_scanned: 1,
            wal_truncated: false,
            truncated_pages: false,
            truncated_results: false,
            records_truncated: false,
            fragments: vec![],
            records: vec![rec],
        };

        // When resolved_table is None, rowid=42 must go to unresolved_table_matches, NOT exact_matches!
        let view = partition_tombstone_records(None, 42, None, None, None, report.clone());
        assert!(view.exact_matches.is_empty());
        assert_eq!(view.unresolved_table_matches.len(), 1);

        // When resolved_table matches ZOTHER, it is an exact match.
        let exact = partition_tombstone_records(
            Some(9),
            42,
            Some("ZOTHER".to_string()),
            None,
            None,
            report,
        );
        assert_eq!(exact.exact_matches.len(), 1);
        assert!(exact.unresolved_table_matches.is_empty());
    }

    #[test]
    fn e10_recovery_fragment_target_routes_wal_old_frame_to_source_wal() {
        let sid = SourceId::new("src-1");
        assert_eq!(
            recovery_fragment_target(&sid, "WalOldFrame"),
            RawTarget::SourceWal(sid.clone())
        );
        assert_eq!(
            recovery_fragment_target(&sid, "Freeblock"),
            RawTarget::SourceMain(sid)
        );
    }

    #[test]
    fn n05_partition_keeps_table_rowid_exact_when_token_absent_from_row_fields() {
        let token = "TOKEN-NOT-IN-ROW-FIELDS".to_string();
        let rec = RecoveredRecord {
            page_number: 7,
            wal_frame_index: Some(3),
            file_offset: 8192,
            table_name: Some("ZASSET".to_string()),
            rowid: 42,
            region_kind: "WalOldFrame".to_string(),
            fields: vec![RecoveredRecordField {
                name: "ZNAME".to_string(),
                value: "unrelated-value".to_string(),
            }],
        };
        let report = RecoveryReport {
            pages_scanned: 12,
            total_pages: 12,
            freelist_trunks_scanned: 0,
            freelist_leaves_scanned: 0,
            wal_frames_total: 2,
            wal_frames_scanned: 2,
            wal_old_frames_scanned: 1,
            wal_truncated: false,
            truncated_pages: false,
            truncated_results: false,
            records_truncated: false,
            fragments: vec![],
            records: vec![rec],
        };

        let view = partition_tombstone_records(
            Some(18),
            42,
            Some("ZASSET".to_string()),
            Some(token.clone()),
            None,
            report,
        );
        assert_eq!(view.exact_matches.len(), 1);
        assert!(view.unresolved_table_matches.is_empty());
        assert!(view.fallback_candidates.is_empty());
        assert_eq!(view.query_token.as_deref(), Some(token.as_str()));
        assert!(!view.exact_matches[0]
            .fields
            .iter()
            .any(|f| f.value.contains(&token)));
    }

    #[test]
    fn n05_plan_uses_targeted_lookup_without_token_filter_when_target_known() {
        assert_eq!(
            plan_tombstone_recovery(
                Some("tok".to_string()),
                Some("ZASSET".to_string()),
                Some(42)
            ),
            TombstoneRecoveryPlan::Targeted {
                query: None,
                target_table: Some("ZASSET".to_string()),
                target_rowid: Some(42),
            }
        );
        assert_eq!(
            plan_tombstone_recovery(Some("tok".to_string()), Some("ZASSET".to_string()), None),
            TombstoneRecoveryPlan::Targeted {
                query: None,
                target_table: Some("ZASSET".to_string()),
                target_rowid: None,
            }
        );
        assert_eq!(
            plan_tombstone_recovery(Some("tok".to_string()), None, None),
            TombstoneRecoveryPlan::Filtered {
                query: Some("tok".to_string()),
            }
        );
        assert_eq!(
            plan_tombstone_recovery(Some("   ".to_string()), None, None),
            TombstoneRecoveryPlan::Filtered { query: None }
        );
    }

    #[test]
    fn n04_truncation_marker_and_next_page_helpers() {
        let marker_row = RowData {
            rowid: Some(1),
            values: vec![CellValue::Text(format!("abc ... {TRUNCATED_LINE_MARKER}"))],
        };
        let normal_row = RowData {
            rowid: Some(2),
            values: vec![CellValue::Text("normal".to_string())],
        };
        assert!(cell_contains_truncated_line_marker(&marker_row.values[0]));
        assert!(!cell_contains_truncated_line_marker(&normal_row.values[0]));
        assert_eq!(count_truncated_line_cells(&[marker_row, normal_row]), 1);

        let more: PageResult<RowData> = PageResult {
            rows: vec![],
            next_cursor: Some("2".to_string()),
            has_more: true,
            total_estimate: Some(100),
            type_mismatch_count: 0,
        };
        assert!(page_has_next_page(&more));
        let no_more = PageResult {
            next_cursor: None,
            has_more: false,
            ..more.clone()
        };
        assert!(!page_has_next_page(&no_more));
        let missing_cursor = PageResult {
            next_cursor: None,
            has_more: true,
            ..more
        };
        assert!(!page_has_next_page(&missing_cursor));
    }

    #[test]
    fn tombstone_separates_same_table_freeblock_overwritten_rows() {
        let fb = RecoveredRecord {
            page_number: 12,
            wal_frame_index: None,
            file_offset: 4096,
            table_name: Some("ZASSET".to_string()),
            rowid: -1,
            region_kind: "Freeblock".to_string(),
            fields: vec![RecoveredRecordField {
                name: "ZFILENAME".to_string(),
                value: "IMG_0042.JPG".to_string(),
            }],
        };
        let report = RecoveryReport {
            pages_scanned: 16,
            total_pages: 16,
            freelist_trunks_scanned: 0,
            freelist_leaves_scanned: 0,
            wal_frames_total: 0,
            wal_frames_scanned: 0,
            wal_old_frames_scanned: 0,
            wal_truncated: false,
            truncated_pages: false,
            truncated_results: false,
            records_truncated: false,
            fragments: vec![],
            records: vec![fb],
        };
        let view = partition_tombstone_records(
            Some(3),
            42,
            Some("ZASSET".to_string()),
            None,
            None,
            report,
        );
        assert!(view.exact_matches.is_empty());
        assert_eq!(view.same_table_freeblock_matches.len(), 1);
        assert!(view.fallback_candidates.is_empty());
    }

    #[test]
    fn n21_tombstone_includes_unallocated_gap_rowid_unknown_candidates() {
        let gap = RecoveredRecord {
            page_number: 14,
            wal_frame_index: None,
            file_offset: 5120,
            table_name: Some("ZASSET".to_string()),
            rowid: -1,
            region_kind: "UnallocatedGap".to_string(),
            fields: vec![RecoveredRecordField {
                name: "ZFILENAME".to_string(),
                value: "IMG_0099.JPG".to_string(),
            }],
        };
        let report = RecoveryReport {
            pages_scanned: 16,
            total_pages: 16,
            freelist_trunks_scanned: 0,
            freelist_leaves_scanned: 0,
            wal_frames_total: 0,
            wal_frames_scanned: 0,
            wal_old_frames_scanned: 0,
            wal_truncated: false,
            truncated_pages: false,
            truncated_results: false,
            records_truncated: false,
            fragments: vec![],
            records: vec![gap],
        };
        let view = partition_tombstone_records(
            Some(3),
            99,
            Some("ZASSET".to_string()),
            None,
            None,
            report,
        );
        assert!(view.exact_matches.is_empty());
        assert_eq!(view.same_table_freeblock_matches.len(), 1);
        assert!(view.fallback_candidates.is_empty());
    }

    #[test]
    fn n22_build_filter_eq_expr_backtick_quotes_special_columns() {
        use crate::table_view::build_filter_eq_expr;

        assert_eq!(
            build_filter_eq_expr("lower", &CellValue::Text("x".to_string())),
            Some("`lower` == \"x\"".to_string())
        );
        assert_eq!(
            build_filter_eq_expr("weird col", &CellValue::Text("v".to_string())),
            Some("`weird col` == \"v\"".to_string())
        );
        assert_eq!(
            build_filter_eq_expr("a\"b", &CellValue::Text("q\"z".to_string())),
            Some("`a\"b` == \"q\\\"z\"".to_string())
        );
        assert_eq!(
            build_filter_eq_expr("tick`col", &CellValue::Null),
            Some("`tick\\`col` is null".to_string())
        );
        assert_eq!(
            build_filter_eq_expr("select", &CellValue::Int(7)),
            Some("`select` == 7".to_string())
        );
    }

    #[test]
    fn titlebar_wrap_threshold_prevents_narrow_overlap() {
        use crate::chrome::should_wrap_titlebar;

        assert!(should_wrap_titlebar(960.0));
        assert!(should_wrap_titlebar(1220.0));
        assert!(should_wrap_titlebar(1360.0));
        assert!(!should_wrap_titlebar(1440.0));
    }

    #[test]
    fn edge_peek_transition_handles_hover_grace_and_modal_block() {
        use std::time::{Duration, Instant};

        use crate::state::{
            compute_edge_peek_transition, EDGE_PEEK_CLOSE_GRACE, EDGE_PEEK_OPEN_DELAY,
        };

        let t0 = Instant::now();
        // Closed + away from edge -> stays closed
        assert_eq!(
            compute_edge_peek_transition(false, None, None, false, false, false, false, false, t0),
            (false, None, None)
        );
        // Closed + pointer down at edge (e.g. border resize) -> stays closed (N-32)
        assert_eq!(
            compute_edge_peek_transition(false, None, None, true, false, true, false, false, t0),
            (false, None, None)
        );
        // Closed + near edge -> starts dwell timer before opening (N-32)
        assert_eq!(
            compute_edge_peek_transition(false, None, None, true, false, false, false, false, t0),
            (false, Some(t0), None)
        );
        // Closed + dwell elapsed -> opens
        let t_open = t0 + EDGE_PEEK_OPEN_DELAY;
        assert_eq!(
            compute_edge_peek_transition(
                false,
                Some(t0),
                None,
                true,
                false,
                false,
                false,
                false,
                t_open
            ),
            (true, None, None)
        );
        // Open + pointer leaves panel -> starts grace timer
        assert_eq!(
            compute_edge_peek_transition(true, None, None, false, false, false, false, false, t0),
            (true, None, Some(t0))
        );
        // Open + before grace elapsed -> stays open
        let t_mid = t0 + Duration::from_millis(100);
        assert_eq!(
            compute_edge_peek_transition(
                true,
                None,
                Some(t0),
                false,
                false,
                false,
                false,
                false,
                t_mid
            ),
            (true, None, Some(t0))
        );
        // Open + pointer re-enters panel -> clears grace timer
        assert_eq!(
            compute_edge_peek_transition(
                true,
                None,
                Some(t0),
                false,
                true,
                false,
                false,
                false,
                t_mid
            ),
            (true, None, None)
        );
        // Open + after grace elapsed -> closes cleanly
        let t_after = t0 + EDGE_PEEK_CLOSE_GRACE;
        assert_eq!(
            compute_edge_peek_transition(
                true,
                None,
                Some(t0),
                false,
                false,
                false,
                false,
                false,
                t_after
            ),
            (false, None, None)
        );
        // Hold open (popup/drag) -> never closes
        assert_eq!(
            compute_edge_peek_transition(
                true,
                None,
                Some(t0),
                false,
                false,
                false,
                true,
                false,
                t_after
            ),
            (true, None, None)
        );
        // Modal open -> forces closed
        assert_eq!(
            compute_edge_peek_transition(
                true,
                Some(t0),
                Some(t0),
                true,
                true,
                false,
                true,
                true,
                t0
            ),
            (false, None, None)
        );
    }

    #[test]
    fn n40_modal_resize_anchors_opposite_edge_on_all_four_sides() {
        use crate::modals::apply_modal_resize;
        use crate::state::ModalResizeEdge;
        use eframe::egui::{pos2, vec2, Rect};

        let work = Rect::from_min_max(pos2(10.0, 50.0), pos2(1200.0, 800.0));
        let start = Rect::from_min_max(pos2(400.0, 200.0), pos2(800.0, 500.0));
        let min_sz = vec2(300.0, 200.0);

        // Left edge expands left while right stays strictly at 800
        let r_left =
            apply_modal_resize(start, ModalResizeEdge::Left, vec2(-80.0, 0.0), work, min_sz);
        assert_eq!(r_left.left(), 320.0);
        assert_eq!(r_left.right(), 800.0);
        assert_eq!(r_left.top(), 200.0);
        assert_eq!(r_left.bottom(), 500.0);

        // Right edge expands right while left stays strictly at 400 (no symmetric drift)
        let r_right = apply_modal_resize(
            start,
            ModalResizeEdge::Right,
            vec2(100.0, 0.0),
            work,
            min_sz,
        );
        assert_eq!(r_right.left(), 400.0);
        assert_eq!(r_right.right(), 900.0);

        // Top edge expands up while bottom stays strictly at 500
        let r_top = apply_modal_resize(start, ModalResizeEdge::Top, vec2(0.0, -60.0), work, min_sz);
        assert_eq!(r_top.top(), 140.0);
        assert_eq!(r_top.bottom(), 500.0);

        // Bottom edge expands down while top stays strictly at 200
        let r_bot = apply_modal_resize(
            start,
            ModalResizeEdge::Bottom,
            vec2(0.0, 90.0),
            work,
            min_sz,
        );
        assert_eq!(r_bot.top(), 200.0);
        assert_eq!(r_bot.bottom(), 590.0);

        // Corner respects min size
        let r_min = apply_modal_resize(
            start,
            ModalResizeEdge::TopLeft,
            vec2(500.0, 500.0),
            work,
            min_sz,
        );
        assert_eq!(r_min.width(), 300.0);
        assert_eq!(r_min.height(), 200.0);
        assert_eq!(r_min.right(), 800.0);
        assert_eq!(r_min.bottom(), 500.0);
    }

    #[test]
    fn k04_k06_k10_k12_state_guards_regression() {
        use crate::diff_view::RecoveryRecordIdentity;
        use crate::state::{BgResult, FutileViewerApp, LocalHistory, ModalKind};
        use eframe::egui;
        use futileviewer_service::DecodeNode;

        let ctx = egui::Context::default();
        let mut app = FutileViewerApp::new_headless_for_test();

        // K-10: Plugin params must NEVER appear in persisted JSON history.
        app.local_history.push_plugin_run(
            "demo".to_string(),
            "run".to_string(),
            r#"{"token":"SUPER_SECRET_SENTINEL_12345"}"#.to_string(),
            true,
        );
        let serialized = serde_json::to_string(&app.local_history).unwrap();
        assert!(
            !serialized.contains("SUPER_SECRET_SENTINEL_12345"),
            "secret leaked into serialized LocalHistory: {serialized}"
        );
        let restored: LocalHistory = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.plugin_history.len(), 1);
        assert!(restored.plugin_history[0].params_json.is_empty());

        // K-06: Stale descriptor decode result with old generation must be ignored.
        app.pb_descriptor_gen = 2;
        app.blob_decode_req_id = 10;
        let target = RawTarget::SourceMain(SourceId::new("s1"));
        app.blob_decode_target = Some(target.clone());
        // Superseded earlier req_id must NOT clear loading while newer req_id=10 is in flight.
        app.blob_decode_loading = true;
        let _ = app.tx.send(BgResult::BlobDecoded {
            req_id: 9,
            descriptor_gen: Some(2),
            msg_name: None,
            target: target.clone(),
            result: Ok(vec![]),
        });
        app.drain_results(&ctx);
        assert!(app.blob_decode_loading);

        // K-06: Stale descriptor decode result for active req_id=10 with old generation
        // must be ignored AND end loading state (GLM-03).
        let _ = app.tx.send(BgResult::BlobDecoded {
            req_id: 10,
            descriptor_gen: Some(1), // stale!
            msg_name: None,
            target: target.clone(),
            result: Ok(vec![DecodeNode {
                kind: "protobuf_typed".to_string(),
                label: "stale".to_string(),
                offset: 0,
                len: 0,
                preview: None,
                value: None,
                children: vec![],
            }]),
        });
        app.drain_results(&ctx);
        assert!(app.blob_decode_nodes.is_empty());
        // GLM-03: receiving any decode response ends loading; stale one is dropped.
        assert!(!app.blob_decode_loading);

        // K-04: Stale RecordDiffLiveLoaded for a different recovery record identity must be ignored.
        let sid = SourceId::new("s1");
        app.active_source_id = Some(sid.clone());
        app.diff_mode = 1;
        app.diff_req_id = 5;
        let id_new = RecoveryRecordIdentity {
            page_number: 2,
            file_offset: 8192,
            wal_frame_index: Some(4),
            table_name: Some("t".to_string()),
            rowid: 9,
        };
        let id_old = RecoveryRecordIdentity {
            page_number: 1,
            file_offset: 4096,
            wal_frame_index: Some(1),
            table_name: Some("t".to_string()),
            rowid: 9,
        };
        app.diff_selected_rec_identity = Some(id_new.clone());
        let _ = app.tx.send(BgResult::RecordDiffLiveLoaded {
            req_id: 5,
            source_id: sid,
            identity: id_old,
            result: Ok(vec![(
                "col".to_string(),
                crate::diff_view::DiffValue::Text("wrong-row".to_string()),
            )]),
        });
        app.drain_results(&ctx);
        assert!(app.diff_record_live.is_empty());

        // K-12: switch_modal cancels active ByteSearch state when replacing via Ctrl+K path.
        app.active_modal = Some(ModalKind::ByteSearch);
        app.search_req_id = 3;
        app.search_hits.clear();
        app.active_search_target = Some(target);
        app.switch_modal(&ctx, Some(ModalKind::CommandPalette));
        assert_eq!(app.active_modal, Some(ModalKind::CommandPalette));
        assert!(app.active_search_target.is_none());
        assert!(app.search_req_id > 3);

        // DS-09: switching from ByteSearch to Export also runs cancel cleanup.
        app.active_modal = Some(ModalKind::ByteSearch);
        app.search_req_id = 7;
        app.active_search_target = Some(RawTarget::SourceMain(SourceId::new("s1")));
        app.switch_modal(&ctx, Some(ModalKind::Export));
        assert_eq!(app.active_modal, Some(ModalKind::Export));
        assert!(app.active_search_target.is_none());
        assert!(app.search_req_id > 7);

        // DS-04: changing diff table params invalidates displayed/selected diff state.
        app.update_diff_table_params(
            "left_old".to_string(),
            "right_old".to_string(),
            "id".to_string(),
        );
        let req_before = app.diff_req_id;
        app.diff_record_live = vec![(
            "col".to_string(),
            crate::diff_view::DiffValue::Text("stale".to_string()),
        )];
        app.diff_selected_rec_idx = Some(0);
        app.diff_selected_rec_identity = Some(id_new.clone());
        app.update_diff_table_params(
            "left_new".to_string(),
            "right_new".to_string(),
            "id".to_string(),
        );
        assert!(app.diff_req_id > req_before);
        assert!(app.diff_record_live.is_empty());
        assert!(app.diff_selected_rec_idx.is_none());
        assert!(app.diff_selected_rec_identity.is_none());

        // GLM-02: recovery report update invalidates selected diff identity/live rows.
        app.recovery_req_id = 3;
        app.diff_record_live = vec![(
            "col".to_string(),
            crate::diff_view::DiffValue::Text("old".to_string()),
        )];
        app.diff_selected_rec_identity = Some(id_new.clone());
        let _ = app.tx.send(BgResult::RecoveryLoaded {
            req_id: 3,
            source_id: SourceId::new("s1"),
            query: "where rowid = 1".to_string(),
            result: Err("stale".to_string()),
        });
        app.drain_results(&ctx);
        assert!(app.diff_record_live.is_empty());
        assert!(app.diff_selected_rec_identity.is_none());
    }

    #[test]
    fn batch_d_hex_row_timeline_and_descriptor_guards() {
        use crate::state::{BgResult, CenterTab, FutileViewerApp};
        use crate::timeline::{parse_timeline_events_with_truncation, TimelineParseResult};
        use eframe::egui;
        use futileviewer_service::{DatasetId, DecodeNode, LocateResult, RawTarget, SourceId};

        let ctx = egui::Context::default();
        let mut app = FutileViewerApp::new_headless_for_test();
        let sid = SourceId::new("s1");
        app.active_source_id = Some(sid.clone());
        let tmain = RawTarget::SourceMain(sid.clone());

        // DS-16: new offset load clears stale bytes immediately; Err clears bytes and
        // never commits new offset/size; Ok commits all fields together.
        app.hex_target = Some(tmain.clone());
        app.hex_bytes = vec![1, 2, 3];
        app.hex_total_size = 99;
        app.load_hex(&ctx);
        assert!(app.hex_bytes.is_empty());

        app.hex_req_id = 7;
        app.hex_offset = 0x10;
        app.hex_bytes = vec![9];
        app.hex_total_size = 123;
        app.hex_loading = true;
        let _ = app.tx.send(BgResult::LoadedHex {
            req_id: 7,
            target: tmain.clone(),
            offset: 0x20,
            total_size: 200,
            bytes: Err("boom".to_string()),
        });
        app.drain_results(&ctx);
        assert!(app.hex_bytes.is_empty());
        assert_eq!(app.hex_offset, 0x10);
        assert_eq!(app.hex_total_size, 123);
        assert!(!app.hex_loading);

        app.hex_req_id = 8;
        app.hex_loading = true;
        let _ = app.tx.send(BgResult::LoadedHex {
            req_id: 8,
            target: tmain.clone(),
            offset: 0x20,
            total_size: 200,
            bytes: Ok(vec![0xaa, 0xbb]),
        });
        app.drain_results(&ctx);
        assert_eq!(app.hex_offset, 0x20);
        assert_eq!(app.hex_total_size, 200);
        assert_eq!(app.hex_bytes, vec![0xaa, 0xbb]);

        // Target switch clears both bytes and total size.
        app.jump_to_hex(&ctx, RawTarget::SourceWal(sid.clone()), 0, None);
        assert!(app.hex_bytes.is_empty());
        assert_eq!(app.hex_total_size, 0);

        // DS-17: RowLocated is bound to dataset_id; stale dataset response is ignored.
        app.center_tab = CenterTab::Table;
        app.active_dataset_id = Some(DatasetId::new("t1"));
        app.hex_target = None;
        app.hex_offset = 0;
        app.row_locate_req_id = 11;
        let loc_other = LocateResult {
            offset: 0x1234,
            page: 2,
            page_size: 4096,
            kind: "table".to_string(),
            table: Some("t1".to_string()),
            rowid: Some(1),
            region: None,
            description: None,
        };
        let _ = app.tx.send(BgResult::RowLocated {
            req_id: 11,
            source_id: sid.clone(),
            dataset_id: DatasetId::new("other"),
            result: Ok(loc_other),
        });
        app.drain_results(&ctx);
        assert_eq!(app.center_tab, CenterTab::Table);
        assert_eq!(app.hex_offset, 0);

        app.row_locate_req_id = 12;
        let loc_ok = LocateResult {
            offset: 0x2222,
            page: 3,
            page_size: 4096,
            kind: "table".to_string(),
            table: Some("t1".to_string()),
            rowid: Some(1),
            region: None,
            description: None,
        };
        let _ = app.tx.send(BgResult::RowLocated {
            req_id: 12,
            source_id: sid.clone(),
            dataset_id: DatasetId::new("t1"),
            result: Ok(loc_ok),
        });
        app.drain_results(&ctx);
        assert_eq!(app.center_tab, CenterTab::Hex);
        assert_eq!(app.hex_offset, 0x2222);

        let rl_before = app.row_locate_req_id;
        app.invalidate_dataset_state();
        assert!(app.row_locate_req_id > rl_before);

        // DS-10: stale TimelineFileLoaded response cannot overwrite cleared/new events;
        // clear_timeline bumps request id.
        let parsed = parse_timeline_events_with_truncation(&serde_json::json!({
            "events": [{"timestamp": "2026-01-01T00:00:00Z", "summary": "new"}]
        }))
        .unwrap();
        app.timeline_load_req_id = 20;
        app.timeline_events.clear();
        app.timeline_truncated = false;
        let _ = app.tx.send(BgResult::TimelineFileLoaded {
            req_id: 19,
            result: Ok(TimelineParseResult {
                events: parsed.events.clone(),
                truncated: true,
            }),
        });
        app.drain_results(&ctx);
        assert!(app.timeline_events.is_empty());
        let _ = app.tx.send(BgResult::TimelineFileLoaded {
            req_id: 20,
            result: Ok(parsed),
        });
        app.drain_results(&ctx);
        assert_eq!(app.timeline_events.len(), 1);
        assert!(!app.timeline_truncated);
        app.clear_timeline();
        let req_after_clear = app.timeline_load_req_id;
        let _ = app.tx.send(BgResult::TimelineFileLoaded {
            req_id: 20,
            result: Ok(TimelineParseResult {
                events: vec![],
                truncated: false,
            }),
        });
        app.drain_results(&ctx);
        assert!(app.timeline_events.is_empty());
        assert!(req_after_clear > 20);

        // DS-07: clearing/loading descriptor invalidates blob decode state; message
        // type switch bumps req_id; stale msg response resets loading and drops nodes.
        let node = DecodeNode {
            kind: "protobuf_typed".to_string(),
            label: "old".to_string(),
            offset: 0,
            len: 0,
            preview: None,
            value: None,
            children: vec![],
        };
        app.blob_decode_req_id = 30;
        app.blob_decode_loading = true;
        app.blob_decode_target = Some(tmain.clone());
        app.blob_decode_nodes = vec![node.clone()];
        app.clear_pb_descriptor();
        assert!(!app.blob_decode_loading);
        assert_eq!(app.blob_decode_req_id, 31);
        assert!(app.blob_decode_target.is_none());
        assert!(app.blob_decode_nodes.is_empty());

        // Loading a new descriptor also purges old decode results immediately.
        app.blob_decode_req_id = 35;
        app.blob_decode_loading = true;
        app.blob_decode_target = Some(tmain.clone());
        app.blob_decode_nodes = vec![node.clone()];
        let desc_gen_before = app.pb_descriptor_gen;
        app.load_pb_descriptor(&ctx, "dummy.binpb".to_string());
        assert!(!app.blob_decode_loading);
        assert_eq!(app.blob_decode_req_id, 36);
        assert!(app.blob_decode_target.is_none());
        assert!(app.blob_decode_nodes.is_empty());
        assert!(app.pb_descriptor_gen > desc_gen_before);

        app.pb_descriptor_selected_msg = "A".to_string();
        app.blob_decode_req_id = 40;
        app.blob_decode_loading = true;
        app.blob_decode_target = Some(tmain.clone());
        app.blob_decode_nodes = vec![node.clone()];
        app.set_pb_descriptor_message("B".to_string());
        assert_eq!(app.pb_descriptor_selected_msg, "B");
        assert!(app.blob_decode_nodes.is_empty());
        assert_eq!(app.blob_decode_req_id, 41);

        app.blob_decode_loading = true;
        let _ = app.tx.send(BgResult::BlobDecoded {
            req_id: 41,
            descriptor_gen: None,
            msg_name: Some("A".to_string()),
            target: tmain,
            result: Ok(vec![node]),
        });
        app.drain_results(&ctx);
        assert!(app.blob_decode_nodes.is_empty());
        assert!(!app.blob_decode_loading);
    }

    #[test]
    fn batch_d_table_diff_error_clears_old_results_and_checks_snapshot() {
        use crate::diff_view::{DiffRowEntry, DiffTableParams};
        use crate::state::{BgResult, FutileViewerApp};
        use eframe::egui;
        use futileviewer_service::SourceId;

        let ctx = egui::Context::default();
        let mut app = FutileViewerApp::new_headless_for_test();
        let sid = SourceId::new("s1");
        app.active_source_id = Some(sid.clone());
        app.diff_mode = 0;
        app.diff_left_dataset = "l1".to_string();
        app.diff_right_dataset = "r1".to_string();
        app.diff_key_col = "rowid".to_string();
        let params = DiffTableParams {
            left_dataset: "l1".to_string(),
            right_dataset: "r1".to_string(),
            key_col: "rowid".to_string(),
        };
        app.diff_req_id = 50;
        app.diff_loading = true;
        app.diff_table_params = Some(params.clone());
        app.diff_table_entries = vec![DiffRowEntry {
            key: "rowid:1".to_string(),
            kind: crate::diff_view::DiffKind::Modified,
            fields: vec![],
        }];
        app.diff_table_warnings = (1, 2, 3);
        app.diff_table_has_more = (true, false);

        // Stale response for an old parameter snapshot is ignored.
        let stale_params = DiffTableParams {
            left_dataset: "old-left".to_string(),
            right_dataset: "r1".to_string(),
            key_col: "rowid".to_string(),
        };
        let _ = app.tx.send(BgResult::TableDiffLoaded {
            req_id: 50,
            source_id: sid.clone(),
            params: stale_params,
            left_has_more: false,
            right_has_more: false,
            result: Ok(crate::diff_view::TableDiffReport::default()),
        });
        // Matching response with error clears old entries/warnings/has_more.
        let _ = app.tx.send(BgResult::TableDiffLoaded {
            req_id: 50,
            source_id: sid,
            params,
            left_has_more: true,
            right_has_more: false,
            result: Err("boom".to_string()),
        });
        app.drain_results(&ctx);
        assert!(app.diff_table_entries.is_empty());
        assert_eq!(app.diff_table_warnings, (0, 0, 0));
        assert_eq!(app.diff_table_has_more, (false, false));
        assert!(!app.diff_loading);
        assert!(app.toast.as_ref().is_some_and(|t| t.is_error));
    }
}
