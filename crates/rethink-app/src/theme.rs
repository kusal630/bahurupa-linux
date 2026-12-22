//! Design tokens and egui styling for the native app.

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle};

pub const THEMES: &[&str] = &[
    "dark",
    "light",
    "true-black",
    "light-plus",
    "dark-plus",
    "frost",
    "system",
];

#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct Palette {
    pub name: &'static str,
    pub light: bool,
    pub bg: Color32,
    pub bg_soft: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub card2: Color32,
    pub card3: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text: Color32,
    pub dim: Color32,
    pub mute: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_dark: Color32,
    pub accent_fg: Color32,
    pub accent2: Color32,
    pub good: Color32,
    pub good_soft: Color32,
    pub bad: Color32,
    pub bad_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub shadow: Color32,
}

impl Palette {
    pub fn from_name(name: &str) -> Self {
        match name {
            "light" | "light-plus" => {
                let (bg, sidebar, card, card2, accent, accent2) = if name == "light-plus" {
                    (
                        Color32::from_rgb(0xf0, 0xf3, 0xfb),
                        Color32::from_rgb(0xe8, 0xec, 0xf8),
                        Color32::from_rgb(0xff, 0xff, 0xff),
                        Color32::from_rgb(0xf4, 0xf6, 0xfd),
                        Color32::from_rgb(0x4f, 0x46, 0xe5),
                        Color32::from_rgb(0x0d, 0x94, 0x88),
                    )
                } else {
                    (
                        Color32::from_rgb(0xf2, 0xf6, 0xf5),
                        Color32::from_rgb(0xe9, 0xf0, 0xee),
                        Color32::WHITE,
                        Color32::from_rgb(0xf1, 0xf5, 0xf4),
                        Color32::from_rgb(0x0d, 0x94, 0x88),
                        Color32::from_rgb(0x4f, 0x46, 0xe5),
                    )
                };
                Self {
                    name: "light",
                    light: true,
                    bg,
                    bg_soft: Color32::from_rgb(0xe6, 0xee, 0xec),
                    sidebar,
                    card,
                    card2,
                    card3: Color32::from_rgb(0xe4, 0xec, 0xea),
                    border: Color32::from_rgb(0xd6, 0xe0, 0xdd),
                    border_strong: Color32::from_rgb(0xbd, 0xcd, 0xc8),
                    text: Color32::from_rgb(0x10, 0x1e, 0x1b),
                    dim: Color32::from_rgb(0x4b, 0x60, 0x5a),
                    mute: Color32::from_rgb(0x72, 0x86, 0x80),
                    accent,
                    accent_soft: Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 28),
                    accent_dark: accent,
                    accent_fg: Color32::WHITE,
                    accent2,
                    good: Color32::from_rgb(0x0f, 0x9d, 0x6e),
                    good_soft: Color32::from_rgb(0xe1, 0xf6, 0xee),
                    bad: Color32::from_rgb(0xdc, 0x26, 0x26),
                    bad_soft: Color32::from_rgb(0xfd, 0xeb, 0xeb),
                    warn: Color32::from_rgb(0xb4, 0x53, 0x09),
                    warn_soft: Color32::from_rgb(0xfe, 0xf3, 0xdc),
                    shadow: Color32::from_rgba_unmultiplied(16, 30, 26, 26),
                }
            }
            "true-black" => Self {
                name: "true-black",
                light: false,
                bg: Color32::from_rgb(0x00, 0x00, 0x00),
                bg_soft: Color32::from_rgb(0x05, 0x07, 0x08),
                sidebar: Color32::from_rgb(0x05, 0x07, 0x08),
                card: Color32::from_rgb(0x0b, 0x0f, 0x12),
                card2: Color32::from_rgb(0x12, 0x18, 0x1d),
                card3: Color32::from_rgb(0x19, 0x21, 0x27),
                border: Color32::from_rgb(0x1d, 0x26, 0x2c),
                border_strong: Color32::from_rgb(0x2c, 0x3a, 0x43),
                text: Color32::from_rgb(0xf0, 0xf6, 0xf4),
                dim: Color32::from_rgb(0x93, 0xa6, 0x9f),
                mute: Color32::from_rgb(0x63, 0x76, 0x70),
                accent: Color32::from_rgb(0x2d, 0xd4, 0xbf),
                accent_soft: Color32::from_rgb(0x0c, 0x2b, 0x28),
                accent_dark: Color32::from_rgb(0x0c, 0x55, 0x50),
                accent_fg: Color32::from_rgb(0x02, 0x12, 0x10),
                accent2: Color32::from_rgb(0x9b, 0xa8, 0xff),
                good: Color32::from_rgb(0x34, 0xd3, 0x99),
                good_soft: Color32::from_rgb(0x0b, 0x2a, 0x21),
                bad: Color32::from_rgb(0xfb, 0x71, 0x85),
                bad_soft: Color32::from_rgb(0x2c, 0x11, 0x18),
                warn: Color32::from_rgb(0xfb, 0xbf, 0x24),
                warn_soft: Color32::from_rgb(0x2b, 0x21, 0x08),
                shadow: Color32::from_rgba_unmultiplied(0, 0, 0, 120),
            },
            "dark-plus" => Self {
                name: "dark-plus",
                light: false,
                bg: Color32::from_rgb(0x0b, 0x10, 0x20),
                bg_soft: Color32::from_rgb(0x0f, 0x16, 0x2b),
                sidebar: Color32::from_rgb(0x0a, 0x0f, 0x1c),
                card: Color32::from_rgb(0x12, 0x1b, 0x33),
                card2: Color32::from_rgb(0x19, 0x25, 0x44),
                card3: Color32::from_rgb(0x21, 0x2f, 0x54),
                border: Color32::from_rgb(0x24, 0x33, 0x58),
                border_strong: Color32::from_rgb(0x3a, 0x4f, 0x82),
                text: Color32::from_rgb(0xeb, 0xf1, 0xff),
                dim: Color32::from_rgb(0x9a, 0xab, 0xce),
                mute: Color32::from_rgb(0x6d, 0x7f, 0xa6),
                accent: Color32::from_rgb(0x60, 0xa5, 0xfa),
                accent_soft: Color32::from_rgb(0x17, 0x2c, 0x4f),
                accent_dark: Color32::from_rgb(0x1d, 0x4e, 0x89),
                accent_fg: Color32::from_rgb(0x05, 0x10, 0x22),
                accent2: Color32::from_rgb(0x81, 0xe6, 0xc5),
                good: Color32::from_rgb(0x34, 0xd3, 0x99),
                good_soft: Color32::from_rgb(0x0f, 0x2c, 0x2d),
                bad: Color32::from_rgb(0xf8, 0x71, 0x71),
                bad_soft: Color32::from_rgb(0x33, 0x16, 0x20),
                warn: Color32::from_rgb(0xfb, 0xbf, 0x24),
                warn_soft: Color32::from_rgb(0x30, 0x26, 0x0d),
                shadow: Color32::from_rgba_unmultiplied(0, 2, 12, 110),
            },
            "frost" => Self {
                name: "frost",
                light: false,
                bg: Color32::from_rgb(0x0a, 0x14, 0x18),
                bg_soft: Color32::from_rgb(0x0d, 0x1c, 0x22),
                sidebar: Color32::from_rgb(0x08, 0x11, 0x15),
                card: Color32::from_rgb(0x10, 0x1f, 0x25),
                card2: Color32::from_rgb(0x16, 0x2b, 0x33),
                card3: Color32::from_rgb(0x1d, 0x36, 0x40),
                border: Color32::from_rgb(0x20, 0x3a, 0x44),
                border_strong: Color32::from_rgb(0x30, 0x55, 0x62),
                text: Color32::from_rgb(0xe6, 0xf7, 0xf8),
                dim: Color32::from_rgb(0x92, 0xb4, 0xba),
                mute: Color32::from_rgb(0x64, 0x88, 0x90),
                accent: Color32::from_rgb(0x67, 0xe8, 0xf9),
                accent_soft: Color32::from_rgb(0x0c, 0x2e, 0x3a),
                accent_dark: Color32::from_rgb(0x0e, 0x55, 0x66),
                accent_fg: Color32::from_rgb(0x03, 0x13, 0x18),
                accent2: Color32::from_rgb(0xa5, 0xb4, 0xfc),
                good: Color32::from_rgb(0x5e, 0xea, 0xb0),
                good_soft: Color32::from_rgb(0x0d, 0x2e, 0x27),
                bad: Color32::from_rgb(0xf8, 0x7a, 0x8d),
                bad_soft: Color32::from_rgb(0x30, 0x17, 0x1e),
                warn: Color32::from_rgb(0xfc, 0xcf, 0x5e),
                warn_soft: Color32::from_rgb(0x2e, 0x27, 0x10),
                shadow: Color32::from_rgba_unmultiplied(0, 6, 10, 110),
            },
            // "dark" and "system" (resolved to dark)
            _ => Self {
                name: "dark",
                light: false,
                bg: Color32::from_rgb(0x0a, 0x0f, 0x14),
                bg_soft: Color32::from_rgb(0x0d, 0x15, 0x1c),
                sidebar: Color32::from_rgb(0x0b, 0x12, 0x19),
                card: Color32::from_rgb(0x11, 0x1a, 0x23),
                card2: Color32::from_rgb(0x16, 0x22, 0x2d),
                card3: Color32::from_rgb(0x1d, 0x2b, 0x38),
                border: Color32::from_rgb(0x1f, 0x2e, 0x3c),
                border_strong: Color32::from_rgb(0x2d, 0x42, 0x55),
                text: Color32::from_rgb(0xe8, 0xf1, 0xf5),
                dim: Color32::from_rgb(0x8c, 0xa2, 0xb2),
                mute: Color32::from_rgb(0x5e, 0x74, 0x84),
                accent: Color32::from_rgb(0x2d, 0xd4, 0xbf),
                accent_soft: Color32::from_rgb(0x0e, 0x2e, 0x2c),
                accent_dark: Color32::from_rgb(0x0f, 0x5f, 0x59),
                accent_fg: Color32::from_rgb(0x04, 0x1a, 0x17),
                accent2: Color32::from_rgb(0x8b, 0x9c, 0xff),
                good: Color32::from_rgb(0x34, 0xd3, 0x99),
                good_soft: Color32::from_rgb(0x0d, 0x2a, 0x22),
                bad: Color32::from_rgb(0xfb, 0x71, 0x85),
                bad_soft: Color32::from_rgb(0x2d, 0x14, 0x1c),
                warn: Color32::from_rgb(0xfb, 0xbf, 0x24),
                warn_soft: Color32::from_rgb(0x2e, 0x24, 0x0b),
                shadow: Color32::from_rgba_unmultiplied(0, 4, 8, 96),
            },
        }
    }

    pub fn alpha(color: Color32, a: u8) -> Color32 {
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)
    }

    #[allow(dead_code)]
    pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
        let t = t.clamp(0.0, 1.0);
        let lerp = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t) as u8;
        Color32::from_rgb(lerp(a.r(), b.r()), lerp(a.g(), b.g()), lerp(a.b(), b.b()))
    }
}


// ---- active palette (single-threaded UI) -----------------------------------

use std::cell::RefCell;

thread_local! {
    static CURRENT: RefCell<Palette> = RefCell::new(Palette::from_name("dark"));
}

/// Theme requested by the user, resolved to a concrete palette name.
pub fn resolve_name(ctx: &egui::Context, theme: &str) -> &'static str {
    match theme {
        "light" => "light",
        "true-black" => "true-black",
        "light-plus" => "light-plus",
        "dark-plus" => "dark-plus",
        "frost" => "frost",
        "system" => match ctx.system_theme() {
            Some(egui::Theme::Light) => "light",
            _ => "dark",
        },
        _ => "dark",
    }
}

/// The palette currently applied to this UI thread.
pub fn pal() -> Palette {
    CURRENT.with(|c| *c.borrow())
}


/// Apply a concrete palette name and egui style; returns the active palette.
pub fn apply(ctx: &egui::Context, concrete: &str) -> Palette {
    let p = Palette::from_name(concrete);
    CURRENT.with(|c| *c.borrow_mut() = p);
    let mut style = (*ctx.style()).clone();
    style.visuals.dark_mode = !p.light;
    style.visuals.panel_fill = p.bg;
    style.visuals.window_fill = p.card;
    style.visuals.window_stroke = Stroke::new(1.0, p.border);
    style.visuals.window_corner_radius = CornerRadius::same(14);
    style.visuals.menu_corner_radius = CornerRadius::same(10);
    style.visuals.extreme_bg_color = if p.light { Color32::WHITE } else { p.bg_soft };
    style.visuals.faint_bg_color = p.card2;
    style.visuals.code_bg_color = p.card2;
    style.visuals.override_text_color = Some(p.text);
    style.visuals.hyperlink_color = p.accent;
    style.visuals.selection.bg_fill = Palette::alpha(p.accent, 70);
    style.visuals.selection.stroke = Stroke::new(1.0, p.accent);
    style.visuals.text_cursor.stroke = Stroke::new(2.0, p.accent);
    style.visuals.window_shadow = egui::epaint::Shadow {
        offset: [0, 8],
        blur: 28,
        spread: 0,
        color: Palette::alpha(Color32::BLACK, if p.light { 36 } else { 120 }),
    };
    style.visuals.popup_shadow = egui::epaint::Shadow {
        offset: [0, 4],
        blur: 16,
        spread: 0,
        color: Palette::alpha(Color32::BLACK, if p.light { 28 } else { 110 }),
    };
    style.visuals.widgets.noninteractive.bg_fill = p.card;
    style.visuals.widgets.noninteractive.weak_bg_fill = p.card;
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.dim);
    style.visuals.widgets.noninteractive.corner_radius = CornerRadius::same(9);
    style.visuals.widgets.inactive.bg_fill = p.card2;
    style.visuals.widgets.inactive.weak_bg_fill = p.card2;
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    style.visuals.widgets.inactive.corner_radius = CornerRadius::same(9);
    style.visuals.widgets.hovered.bg_fill = p.card3;
    style.visuals.widgets.hovered.weak_bg_fill = p.card3;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_strong);
    style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    style.visuals.widgets.hovered.corner_radius = CornerRadius::same(9);
    style.visuals.widgets.active.bg_fill = p.accent_dark;
    style.visuals.widgets.active.weak_bg_fill = p.accent_dark;
    style.visuals.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    style.visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.accent_fg);
    style.visuals.widgets.active.corner_radius = CornerRadius::same(9);
    style.visuals.widgets.open.bg_fill = p.card3;
    style.visuals.widgets.open.weak_bg_fill = p.card3;
    style.visuals.widgets.open.bg_stroke = Stroke::new(1.0, p.accent);
    style.visuals.widgets.open.corner_radius = CornerRadius::same(9);
    style.spacing.item_spacing = egui::vec2(10.0, 9.0);
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.interact_size = egui::vec2(36.0, 30.0);
    style.spacing.scroll = egui::style::ScrollStyle::floating();
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating = true;
    style.spacing.scroll.bar_inner_margin = 4.0;
    style.text_styles.insert(TextStyle::Heading, FontId::new(22.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Button, FontId::new(13.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Small, FontId::new(11.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
    ctx.set_style(style);
    p
}
