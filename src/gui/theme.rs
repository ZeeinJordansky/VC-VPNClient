//! Визуальная система VC: нейтральная графитовая основа и один акцент —
//! бирюзово-зелёный цвет логотипа. Статусы (ошибка, ожидание) имеют свои цвета
//! и используются только по смыслу.

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle, Visuals};
use vc::model::{AccentColor, Theme};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub surface: Color32,
    pub surface_hover: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_strong: Color32,
    pub on_accent: Color32,
    pub accent_soft: Color32,
    pub warn: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
}

pub const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x12, 0x17, 0x1A),
    sidebar: Color32::from_rgb(0x0E, 0x13, 0x16),
    surface: Color32::from_rgb(0x19, 0x20, 0x24),
    surface_hover: Color32::from_rgb(0x20, 0x29, 0x2E),
    border: Color32::from_rgb(0x2A, 0x34, 0x3A),
    text: Color32::from_rgb(0xE6, 0xEC, 0xEE),
    muted: Color32::from_rgb(0x8C, 0x9A, 0xA1),
    accent: Color32::from_rgb(0x25, 0xB8, 0x94),
    accent_strong: Color32::from_rgb(0x1F, 0xA3, 0x82),
    on_accent: Color32::from_rgb(0x07, 0x1C, 0x16),
    accent_soft: Color32::from_rgb(0x15, 0x33, 0x2C),
    warn: Color32::from_rgb(0xE3, 0xA3, 0x3B),
    danger: Color32::from_rgb(0xE5, 0x5B, 0x5B),
    danger_soft: Color32::from_rgb(0x3A, 0x1F, 0x22),
};

pub const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(0xF4, 0xF6, 0xF7),
    sidebar: Color32::from_rgb(0xEA, 0xEE, 0xF0),
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    surface_hover: Color32::from_rgb(0xEE, 0xF3, 0xF2),
    border: Color32::from_rgb(0xD6, 0xDD, 0xE0),
    text: Color32::from_rgb(0x15, 0x1C, 0x20),
    muted: Color32::from_rgb(0x5E, 0x6B, 0x72),
    accent: Color32::from_rgb(0x12, 0x8F, 0x71),
    accent_strong: Color32::from_rgb(0x0E, 0x7A, 0x60),
    on_accent: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    accent_soft: Color32::from_rgb(0xDD, 0xF2, 0xEC),
    warn: Color32::from_rgb(0xB0, 0x6A, 0x00),
    danger: Color32::from_rgb(0xC2, 0x3B, 0x3B),
    danger_soft: Color32::from_rgb(0xFB, 0xE4, 0xE4),
};

pub fn palette(theme: Theme, accent: AccentColor, custom_accent: [u8; 3]) -> Palette {
    palette_with_background(theme, accent, custom_accent, None)
}

pub fn palette_with_background(
    theme: Theme,
    accent: AccentColor,
    custom_accent: [u8; 3],
    custom_background: Option<[u8; 3]>,
) -> Palette {
    let mut palette = match theme {
        Theme::Dark => DARK,
        Theme::Light => LIGHT,
    };
    let (main, strong, soft, on_accent) = match accent {
        AccentColor::Mint => (
            Color32::from_rgb(0x25, 0xB8, 0x94),
            Color32::from_rgb(0x1F, 0xA3, 0x82),
            Color32::from_rgb(0x15, 0x33, 0x2C),
            Color32::from_rgb(0x07, 0x1C, 0x16),
        ),
        AccentColor::Blue => (
            Color32::from_rgb(0x4C, 0x9D, 0xD9),
            Color32::from_rgb(0x32, 0x82, 0xC0),
            Color32::from_rgb(0x1C, 0x32, 0x45),
            Color32::WHITE,
        ),
        AccentColor::Amber => (
            Color32::from_rgb(0xD6, 0xA0, 0x45),
            Color32::from_rgb(0xB9, 0x83, 0x2E),
            Color32::from_rgb(0x3A, 0x2F, 0x1B),
            Color32::from_rgb(0x1F, 0x19, 0x0B),
        ),
        AccentColor::Coral => (
            Color32::from_rgb(0xD9, 0x7A, 0x6C),
            Color32::from_rgb(0xBF, 0x62, 0x55),
            Color32::from_rgb(0x3B, 0x25, 0x23),
            Color32::from_rgb(0x23, 0x13, 0x12),
        ),
        AccentColor::Custom => {
            let main = Color32::from_rgb(custom_accent[0], custom_accent[1], custom_accent[2]);
            let strong = Color32::from_rgb(
                (u16::from(custom_accent[0]) * 82 / 100) as u8,
                (u16::from(custom_accent[1]) * 82 / 100) as u8,
                (u16::from(custom_accent[2]) * 82 / 100) as u8,
            );
            let soft = Color32::from_rgb(custom_accent[0] / 5, custom_accent[1] / 5, custom_accent[2] / 5);
            (main, strong, soft, accent_text_color(main))
        }
    };
    palette.accent = main;
    palette.accent_strong = strong;
    palette.accent_soft = soft;
    palette.on_accent = on_accent;
    if theme == Theme::Light {
        palette.accent_soft = match accent {
            AccentColor::Mint => Color32::from_rgb(0xDD, 0xF2, 0xEC),
            AccentColor::Blue => Color32::from_rgb(0xE2, 0xEE, 0xF8),
            AccentColor::Amber => Color32::from_rgb(0xF7, 0xED, 0xD8),
            AccentColor::Coral => Color32::from_rgb(0xF8, 0xE8, 0xE5),
            AccentColor::Custom => Color32::from_rgb(
                ((u16::from(custom_accent[0]) * 15 + 255 * 85) / 100) as u8,
                ((u16::from(custom_accent[1]) * 15 + 255 * 85) / 100) as u8,
                ((u16::from(custom_accent[2]) * 15 + 255 * 85) / 100) as u8,
            ),
        };
        palette.on_accent = if accent == AccentColor::Custom { accent_text_color(palette.accent) } else { Color32::WHITE };
    }
    if let Some(rgb) = custom_background {
        let background = Color32::from_rgb(rgb[0], rgb[1], rgb[2]);
        palette.bg = background;
        palette.sidebar = blend(palette.sidebar, background, 0.58);
        palette.surface = blend(palette.surface, background, 0.22);
        palette.surface_hover = blend(palette.surface_hover, background, 0.14);
    }
    palette
}

fn blend(a: Color32, b: Color32, amount: f32) -> Color32 {
    let amount = amount.clamp(0.0, 1.0);
    let inverse = 1.0 - amount;
    Color32::from_rgb(
        (f32::from(a.r()) * inverse + f32::from(b.r()) * amount).round() as u8,
        (f32::from(a.g()) * inverse + f32::from(b.g()) * amount).round() as u8,
        (f32::from(a.b()) * inverse + f32::from(b.b()) * amount).round() as u8,
    )
}

fn accent_text_color(color: Color32) -> Color32 {
    let luminance = (u32::from(color.r()) * 299 + u32::from(color.g()) * 587 + u32::from(color.b()) * 114) / 1000;
    if luminance > 150 { Color32::from_rgb(0x15, 0x1C, 0x20) } else { Color32::WHITE }
}

pub fn apply(ctx: &egui::Context, theme: Theme, accent: AccentColor, custom_accent: [u8; 3]) {
    apply_with_background(ctx, theme, accent, custom_accent, None);
}

pub fn apply_with_background(
    ctx: &egui::Context,
    theme: Theme,
    accent: AccentColor,
    custom_accent: [u8; 3],
    custom_background: Option<[u8; 3]>,
) {
    let p = palette_with_background(theme, accent, custom_accent, custom_background);
    let mut v = if theme == Theme::Dark { Visuals::dark() } else { Visuals::light() };
    let r = CornerRadius::same(6);
    v.override_text_color = Some(p.text);
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(10);
    v.extreme_bg_color = if theme == Theme::Dark { Color32::from_rgb(0x0F, 0x14, 0x17) } else { Color32::WHITE };
    v.faint_bg_color = p.surface;
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.danger;
    v.selection.bg_fill = p.accent.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, p.accent);

    v.widgets.noninteractive.bg_fill = p.surface;
    v.widgets.noninteractive.weak_bg_fill = p.surface;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.corner_radius = r;

    v.widgets.inactive.bg_fill = p.surface_hover;
    v.widgets.inactive.weak_bg_fill = p.surface_hover;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.corner_radius = r;

    v.widgets.hovered.bg_fill = p.border;
    v.widgets.hovered.weak_bg_fill = p.border;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.muted);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.corner_radius = r;
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = p.accent_soft;
    v.widgets.active.weak_bg_fill = p.accent_soft;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.corner_radius = r;
    v.widgets.active.expansion = 0.0;

    v.widgets.open = v.widgets.active;
    v.window_shadow = egui::Shadow { offset: [0, 6], blur: 18, spread: 0, color: Color32::from_black_alpha(if theme == Theme::Dark { 110 } else { 40 }) };
    v.popup_shadow = egui::Shadow { offset: [0, 4], blur: 12, spread: 0, color: Color32::from_black_alpha(if theme == Theme::Dark { 90 } else { 30 }) };
    v.menu_corner_radius = CornerRadius::same(8);
    v.striped = false;
    // Тема задаётся явно: иначе egui следует теме Windows и подменяет стиль виджетов.
    let egui_theme = if theme == Theme::Dark { egui::Theme::Dark } else { egui::Theme::Light };
    ctx.set_theme(egui_theme);
    ctx.set_visuals_of(egui_theme, v);

    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        s.spacing.text_edit_width = 240.0;
        s.text_styles = [
            (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(14.0, FontFamily::Proportional)),
            (TextStyle::Heading, FontId::new(22.0, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace)),
        ]
        .into();
    });
}

/// Подключает Segoe UI / Consolas из Windows, если они есть. Встроенные шрифты egui
/// (с кириллицей) остаются запасным вариантом.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let windir = std::env::var_os("WINDIR").map(std::path::PathBuf::from).unwrap_or_else(|| "C:\\Windows".into());
    let fonts_dir = windir.join("Fonts");
    let mut add = |name: &str, file: &str, family: FontFamily| {
        if let Ok(bytes) = std::fs::read(fonts_dir.join(file)) {
            fonts.font_data.insert(name.to_owned(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
            fonts.families.entry(family).or_default().insert(0, name.to_owned());
        }
    };
    add("segoe", "segoeui.ttf", FontFamily::Proportional);
    add("consolas", "consola.ttf", FontFamily::Monospace);
    // Отдельное семейство для заголовков — полужирный Segoe UI, если доступен.
    if let Ok(bytes) = std::fs::read(fonts_dir.join("seguisb.ttf")) {
        fonts.font_data.insert("segoe-sb".into(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
        let mut list = vec!["segoe-sb".to_string()];
        list.extend(fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default());
        fonts.families.insert(FontFamily::Name("strong".into()), list);
    } else {
        let list = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
        fonts.families.insert(FontFamily::Name("strong".into()), list);
    }
    ctx.set_fonts(fonts);
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}
