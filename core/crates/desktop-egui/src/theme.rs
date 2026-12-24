use std::path::{Path, PathBuf};
use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, LayerId, Pos2,
    Rect, RichText, Shadow, Stroke, TextureHandle, TextureOptions, Vec2, Visuals,
};
use serde::{Deserialize, Serialize};

pub const THEME_STORAGE_KEY: &str = "futileviewer.egui.theme.v2";
const MAX_WALLPAPER_BYTES: u64 = 20 * 1024 * 1024; // 20 MiB cap (E-11)
const MAX_WALLPAPER_DIM: u32 = 3840;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemePreset {
    SkyGlass,
    GlacialCyan,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ThemeConfig {
    pub preset: ThemePreset,
    pub accent_rgb: [u8; 3],
    /// 0.12 ..= 0.95
    pub panel_opacity: f32,
    /// 12.0 ..= 16.0
    pub font_size: f32,
    /// Optional custom wallpaper image path. Empty = auto-probe local-bg.jpg or gradient only.
    pub wallpaper_path: String,
    /// Whether to disable auto-probing local-bg.jpg when wallpaper_path is empty.
    pub wallpaper_disabled: bool,
    /// Background image blur radius (0.0 ..= 12.0).
    pub wallpaper_blur: f32,
    /// Sky-blue veil opacity over wallpaper (0.0 ..= 0.65).
    pub wallpaper_tint: f32,
    pub sidebar_width: f32,
    pub inspector_width: f32,
    pub sidebar_open: bool,
    pub inspector_open: bool,
    /// When true, left sidebar stays docked open; when false, hovering left edge reveals it.
    #[serde(default = "default_true")]
    pub sidebar_pinned: bool,
    /// When true, right inspector stays docked open; when false, hovering right edge reveals it.
    #[serde(default = "default_true")]
    pub inspector_pinned: bool,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self::sky_glass()
    }
}

impl ThemeConfig {
    pub fn sky_glass() -> Self {
        Self {
            preset: ThemePreset::SkyGlass,
            accent_rgb: [14, 165, 233], // #0ea5e9
            panel_opacity: 0.28,
            font_size: 13.0,
            wallpaper_path: String::new(),
            wallpaper_disabled: false,
            wallpaper_blur: 1.5,
            wallpaper_tint: 0.12,
            sidebar_width: 238.0,
            inspector_width: 320.0,
            sidebar_open: true,
            inspector_open: true,
            sidebar_pinned: true,
            inspector_pinned: true,
        }
    }

    pub fn glacial_cyan() -> Self {
        Self {
            preset: ThemePreset::GlacialCyan,
            accent_rgb: [6, 166, 189], // #06a6bd
            panel_opacity: 0.64,
            font_size: 13.0,
            wallpaper_path: String::new(),
            wallpaper_disabled: true,
            wallpaper_blur: 0.0,
            wallpaper_tint: 0.08,
            sidebar_width: 238.0,
            inspector_width: 320.0,
            sidebar_open: true,
            inspector_open: true,
            sidebar_pinned: true,
            inspector_pinned: true,
        }
    }

    pub fn accent(&self) -> Color32 {
        Color32::from_rgb(self.accent_rgb[0], self.accent_rgb[1], self.accent_rgb[2])
    }

    pub fn accent_soft(&self, alpha: u8) -> Color32 {
        Color32::from_rgba_unmultiplied(
            self.accent_rgb[0],
            self.accent_rgb[1],
            self.accent_rgb[2],
            alpha,
        )
    }

    pub fn surface_alpha(&self, boost: f32) -> u8 {
        ((self.panel_opacity + boost).clamp(0.10, 0.96) * 255.0).round() as u8
    }

    /// Matches Electron `--surface-glass: rgba(232, 246, 255, var(--panel-opacity))`.
    pub fn surface_glass(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(238, 248, 255, self.surface_alpha(0.14))
    }

    /// Crisp frosted modal surface — high opacity so outer shadows never bleed muddy gray into the body.
    pub fn surface_strong(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(247, 252, 255, 250)
    }

    /// Bright ice-blue modal header fill matching Electron Sky Glass modals.
    pub fn surface_modal_header(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(234, 246, 255, 255)
    }

    /// Floating card inside a glass panel (bright airy ice-white).
    pub fn surface_card(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(250, 253, 255, self.surface_alpha(0.32).max(168))
    }

    /// Soft sky-tinted table header strip matching `--surface-header`.
    pub fn surface_header(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(226, 244, 255, self.surface_alpha(0.36).max(196))
    }

    /// Borderless subtle button/pill fill matching `--surface-subtle`.
    pub fn surface_subtle(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(208, 236, 254, self.surface_alpha(0.22).min(165))
    }

    /// Soft bright input field fill matching `--surface-input`.
    pub fn surface_input(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(249, 253, 255, self.surface_alpha(0.42).max(204))
    }

    pub fn surface_titlebar(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(232, 247, 255, self.surface_alpha(0.24).max(120))
    }

    pub fn hairline(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(14, 116, 180, 34)
    }

    pub fn hairline_strong(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(14, 116, 180, 56)
    }

    pub fn specular_white(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(255, 255, 255, 190)
    }
}

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(7, 36, 59);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(21, 69, 102);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(45, 98, 133);
pub const TYPE_INT: Color32 = Color32::from_rgb(3, 105, 161);
pub const TYPE_BLOB: Color32 = Color32::from_rgb(109, 40, 217);
pub const TYPE_NULL: Color32 = Color32::from_rgb(71, 116, 148);
pub const STATUS_OK: Color32 = Color32::from_rgb(4, 120, 87);
pub const STATUS_WARN: Color32 = Color32::from_rgb(180, 83, 9);
pub const STATUS_DANGER: Color32 = Color32::from_rgb(185, 28, 28);

pub const ACCENT_SWATCHES: [(&str, [u8; 3]); 5] = [
    ("晴空蓝", [14, 165, 233]),
    ("明澈蓝", [56, 189, 248]),
    ("深海蓝", [2, 132, 199]),
    ("冰川青", [6, 166, 189]),
    ("柔和靛", [99, 102, 241]),
];

/// Load system CJK & monospace fonts so Chinese text and Hex dumps render crisply.
pub fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let mut cjk_candidates: Vec<PathBuf> = Vec::new();
    let mut mono_candidates: Vec<PathBuf> = Vec::new();

    if let Ok(windir) = std::env::var("WINDIR") {
        let dir = PathBuf::from(windir).join("Fonts");
        cjk_candidates.push(dir.join("msyh.ttc"));
        cjk_candidates.push(dir.join("msyhl.ttc"));
        cjk_candidates.push(dir.join("simhei.ttf"));
        cjk_candidates.push(dir.join("simsun.ttc"));
        mono_candidates.push(dir.join("CascadiaMono.ttf"));
        mono_candidates.push(dir.join("consola.ttf"));
    }
    for p in [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
    ] {
        cjk_candidates.push(PathBuf::from(p));
    }
    for p in [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ] {
        mono_candidates.push(PathBuf::from(p));
    }

    if let Some(bytes) = cjk_candidates.iter().find_map(|p| std::fs::read(p).ok()) {
        fonts
            .font_data
            .insert("sys_cjk".to_owned(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "sys_cjk".to_owned());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("sys_cjk".to_owned());
    }

    if let Some(bytes) = mono_candidates.iter().find_map(|p| std::fs::read(p).ok()) {
        fonts
            .font_data
            .insert("sys_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "sys_mono".to_owned());
    }

    ctx.set_fonts(fonts);
}

pub fn apply_visuals(ctx: &egui::Context, cfg: &ThemeConfig) {
    let mut visuals = Visuals::light();
    let accent = cfg.accent();

    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.window_fill = cfg.surface_strong();
    visuals.window_stroke = Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 255, 255, 210));
    visuals.window_corner_radius = CornerRadius::same(14);
    // Keep shadow subtle and cool-tinted so it never turns translucent modals muddy gray.
    visuals.window_shadow = Shadow {
        offset: [0, 10],
        blur: 28,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(12, 74, 110, 28),
    };
    visuals.popup_shadow = Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(12, 74, 110, 26),
    };
    visuals.extreme_bg_color = cfg.surface_input();
    visuals.faint_bg_color = Color32::from_rgba_unmultiplied(224, 243, 255, 64);

    visuals.selection.bg_fill = cfg.accent_soft(46);
    visuals.selection.stroke = Stroke::new(1.0, accent);

    // Noninteractive containers / separators — subtle sky hairline, never harsh gray
    visuals.widgets.noninteractive.bg_fill = Color32::TRANSPARENT;
    visuals.widgets.noninteractive.weak_bg_fill = Color32::TRANSPARENT;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, cfg.hairline());
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(9);

    // Borderless soft sky-blue controls matching desktop/src/styles.css
    visuals.widgets.inactive.bg_fill = cfg.surface_subtle();
    visuals.widgets.inactive.weak_bg_fill = cfg.surface_subtle();
    visuals.widgets.inactive.bg_stroke = Stroke::NONE;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(9);

    visuals.widgets.hovered.bg_fill = cfg.accent_soft(42);
    visuals.widgets.hovered.weak_bg_fill = cfg.accent_soft(34);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, cfg.accent_soft(96));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.2, TEXT_PRIMARY);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(9);

    visuals.widgets.active.bg_fill = cfg.accent_soft(64);
    visuals.widgets.active.weak_bg_fill = cfg.accent_soft(52);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, cfg.accent_soft(150));
    visuals.widgets.active.fg_stroke = Stroke::new(1.4, TEXT_PRIMARY);
    visuals.widgets.active.corner_radius = CornerRadius::same(9);

    visuals.widgets.open.bg_fill = cfg.surface_modal_header();
    visuals.widgets.open.weak_bg_fill = cfg.surface_modal_header();
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, cfg.hairline_strong());
    visuals.widgets.open.corner_radius = CornerRadius::same(9);

    let mut style = (*ctx.global_style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(7.0, 6.0);
    style.spacing.button_padding = Vec2::new(11.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(14);
    style.spacing.menu_margin = egui::Margin::same(6);
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::new(cfg.font_size, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::new(cfg.font_size, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        FontId::new((cfg.font_size - 1.5).max(10.5), FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Heading,
        FontId::new(cfg.font_size + 3.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        FontId::new((cfg.font_size - 0.5).max(11.0), FontFamily::Monospace),
    );
    // Lock theme to Light and update BOTH light/dark style slots so OS theme sync
    // (`fallback_theme: Dark`) can never revert widgets or window headers to stock gray.
    ctx.set_theme(egui::Theme::Light);
    ctx.all_styles_mut(|s| {
        *s = style.clone();
    });
}

pub fn glass_panel_frame(cfg: &ThemeConfig) -> egui::Frame {
    egui::Frame::new()
        .fill(cfg.surface_glass())
        .stroke(Stroke::new(1.0, cfg.specular_white()))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::same(10))
}

pub fn glass_panel_overlay_frame(cfg: &ThemeConfig) -> egui::Frame {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            238,
            248,
            255,
            cfg.surface_alpha(0.56).max(228),
        ))
        .stroke(Stroke::new(1.0, cfg.specular_white()))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::same(10))
        .shadow(Shadow {
            offset: [0, 8],
            blur: 24,
            spread: 0,
            color: Color32::from_rgba_unmultiplied(12, 74, 110, 42),
        })
}

pub fn glass_card_frame(cfg: &ThemeConfig) -> egui::Frame {
    egui::Frame::new()
        .fill(cfg.surface_card())
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(255, 255, 255, 165),
        ))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(8))
}

pub fn glass_modal_shell_frame(cfg: &ThemeConfig) -> egui::Frame {
    egui::Frame::new()
        .fill(cfg.surface_strong())
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(255, 255, 255, 235),
        ))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(egui::Margin::same(0))
        .shadow(Shadow {
            offset: [0, 12],
            blur: 32,
            spread: 0,
            color: Color32::from_rgba_unmultiplied(12, 74, 110, 32),
        })
}

/// Crisp dual segmented capsule control so both mutually-exclusive options are always visible.
/// Returns `Some(true)` when right option clicked, `Some(false)` when left option clicked.
pub fn segmented_pair(
    ui: &mut egui::Ui,
    cfg: &ThemeConfig,
    left_label: &str,
    right_label: &str,
    right_active: bool,
    enabled: bool,
    tooltip: &str,
) -> Option<bool> {
    let mut clicked = None;
    let capsule = egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(198, 229, 250, 148))
        .stroke(Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(255, 255, 255, 165),
        ))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(2));
    let resp = capsule.show(ui, |ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        ui.horizontal(|ui| {
            let font_sz = (cfg.font_size - 0.8).max(11.0);
            for (is_right, label) in [(false, left_label), (true, right_label)] {
                let active = right_active == is_right;
                let text_color = if !enabled {
                    TEXT_MUTED
                } else if active {
                    cfg.accent()
                } else {
                    TEXT_SECONDARY
                };
                let fill = if active {
                    Color32::from_rgba_unmultiplied(255, 255, 255, 244)
                } else {
                    Color32::TRANSPARENT
                };
                let stroke = if active {
                    Stroke::new(1.0, cfg.accent_soft(76))
                } else {
                    Stroke::NONE
                };
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(font_sz)
                        .strong()
                        .color(text_color),
                )
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(8))
                .min_size(Vec2::new(0.0, 20.0));
                let b_resp = ui.add_enabled(enabled, btn);
                if b_resp.clicked() && !active {
                    clicked = Some(is_right);
                }
            }
        });
    });
    if !tooltip.is_empty() {
        resp.response.on_hover_text(tooltip);
    }
    clicked
}

/// Probe default local wallpaper next to the executable, its ancestors (for target/debug or target/release),
/// or current working directory.
pub fn probe_default_wallpaper() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    let names = ["local-bg.jpg", "local-bg.png", "local-bg.webp"];

    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(4) {
            for name in names {
                candidates.push(ancestor.join(name));
                candidates.push(ancestor.join("desktop").join("public").join(name));
                candidates.push(ancestor.join("assets").join(name));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for name in names {
            candidates.push(cwd.join(name));
            candidates.push(cwd.join("desktop").join("public").join(name));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Probe default plugins directory relative to exe or cwd (E-12).
pub fn probe_default_plugins_dir() -> String {
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(4) {
            let p = ancestor.join("plugins");
            if p.is_dir() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let p = cwd.join("plugins");
        if p.is_dir() {
            return p.to_string_lossy().into_owned();
        }
    }
    "plugins".to_string()
}

/// Decode wallpaper off the UI thread with file-size, pre-decode pixel limits, and optional Gaussian blur (N-24).
pub fn decode_wallpaper_image(path: &Path, blur_sigma: f32) -> Result<egui::ColorImage, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("读取壁纸元数据失败: {e}"))?;
    if meta.len() > MAX_WALLPAPER_BYTES {
        return Err(format!(
            "壁纸文件超过 {} MiB 上限",
            MAX_WALLPAPER_BYTES / (1024 * 1024)
        ));
    }
    let mut reader = image::ImageReader::open(path)
        .map_err(|e| format!("打开壁纸失败: {e}"))?
        .with_guessed_format()
        .map_err(|e| format!("识别壁纸格式失败: {e}"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(10_000);
    limits.max_image_height = Some(10_000);
    limits.max_alloc = Some(256 * 1024 * 1024); // 256 MiB decompression bomb guard
    reader.limits(limits.clone());
    if let Ok((w, h)) = reader.into_dimensions() {
        if u64::from(w).saturating_mul(u64::from(h)) > 40_000_000 {
            return Err("壁纸像素超过 4000 万上限".to_string());
        }
    }
    let mut reader = image::ImageReader::open(path)
        .map_err(|e| format!("打开壁纸失败: {e}"))?
        .with_guessed_format()
        .map_err(|e| format!("识别壁纸格式失败: {e}"))?;
    reader.limits(limits.clone());
    let mut img = reader.decode().map_err(|e| format!("解码壁纸失败: {e}"))?;
    let max_dim = if blur_sigma > 0.2 {
        1280.min(MAX_WALLPAPER_DIM)
    } else {
        MAX_WALLPAPER_DIM
    };
    if img.width() > max_dim || img.height() > max_dim {
        img = img.thumbnail(max_dim, max_dim);
    }
    if blur_sigma > 0.2 {
        img = img.blur(blur_sigma.clamp(0.2, 12.0));
    }
    let rgba = img.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    Ok(egui::ColorImage::from_rgba_unmultiplied(
        size,
        rgba.as_raw(),
    ))
}

pub fn upload_wallpaper_texture(ctx: &egui::Context, image: egui::ColorImage) -> TextureHandle {
    ctx.load_texture("futileviewer_wallpaper", image, TextureOptions::LINEAR)
}

/// Paint seamless full-bleed Sky Glass backdrop (gradient + optional cover-cropped wallpaper + sky veil)
/// across the entire window including the integrated top bar.
pub fn paint_backdrop(
    ctx: &egui::Context,
    rect: Rect,
    cfg: &ThemeConfig,
    wallpaper: Option<&TextureHandle>,
    is_maximized: bool,
) {
    let painter = ctx.layer_painter(LayerId::background());

    let mut mesh = egui::Mesh::default();
    let tl = Color32::from_rgb(212, 238, 254);
    let tr = Color32::from_rgb(232, 246, 255);
    let bl = Color32::from_rgb(224, 243, 255);
    let br = Color32::from_rgb(198, 232, 254);
    mesh.colored_vertex(rect.left_top(), tl);
    mesh.colored_vertex(rect.right_top(), tr);
    mesh.colored_vertex(rect.right_bottom(), br);
    mesh.colored_vertex(rect.left_bottom(), bl);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(mesh));

    painter.circle_filled(
        Pos2::new(
            rect.left() + rect.width() * 0.14,
            rect.top() + rect.height() * 0.06,
        ),
        rect.width().max(rect.height()) * 0.34,
        Color32::from_rgba_unmultiplied(125, 211, 252, 54),
    );
    painter.circle_filled(
        Pos2::new(
            rect.left() + rect.width() * 0.88,
            rect.top() + rect.height() * 0.90,
        ),
        rect.width().max(rect.height()) * 0.32,
        Color32::from_rgba_unmultiplied(147, 197, 253, 46),
    );

    if let Some(tex) = wallpaper {
        let tex_size = tex.resolution_vec2();
        if tex_size.x > 0.0 && tex_size.y > 0.0 && rect.width() > 0.0 && rect.height() > 0.0 {
            let win_aspect = rect.width() / rect.height();
            let img_aspect = tex_size.x / tex_size.y;
            let uv = if img_aspect > win_aspect {
                let keep = win_aspect / img_aspect;
                let margin = (1.0 - keep) * 0.5;
                Rect::from_min_max(Pos2::new(margin, 0.0), Pos2::new(1.0 - margin, 1.0))
            } else {
                let keep = img_aspect / win_aspect;
                let margin = (1.0 - keep) * 0.5;
                Rect::from_min_max(Pos2::new(0.0, margin), Pos2::new(1.0, 1.0 - margin))
            };
            painter.image(tex.id(), rect, uv, Color32::WHITE);

            let veil_alpha = (cfg.wallpaper_tint.clamp(0.0, 0.75) * 255.0).round() as u8;
            painter.rect_filled(
                rect,
                0.0,
                Color32::from_rgba_unmultiplied(222, 243, 255, veil_alpha),
            );
        }
    }

    if !is_maximized {
        painter.rect_stroke(
            rect.shrink(0.5),
            0.0,
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(14, 116, 180, 56)),
            egui::StrokeKind::Inside,
        );
    }
}
