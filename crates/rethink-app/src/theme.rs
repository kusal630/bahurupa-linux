//! Design tokens and egui styling for the native app.
//!
//! The app follows a compact Material-3-inspired desktop language: a small set
//! of semantic colour roles, a 4px spacing scale, 6/8/12/16px corner radii and
//! a two-level elevation model (flat cards + a soft ambient shadow). Every
//! palette defines the same roles so widgets, charts and pages stay coherent
//! across dark, true-black, light and the alternate "plus"/"frost" themes.

use eframe::egui::{self, Color32, CornerRadius, FontData, FontFamily, FontId, Stroke, TextStyle};
use std::sync::Arc;

// Modern, bundled typography: Inter for the interface and JetBrains Mono for
// addresses, logs and configuration values. Fonts are embedded so the app has
// a consistent look regardless of what the desktop environment ships.
const INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.otf");
const INTER_MEDIUM: &[u8] = include_bytes!("../assets/fonts/Inter-Medium.otf");
const INTER_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.otf");
const JETBRAINS_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");

/// Register the bundled fonts with egui. Call once before applying a theme.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("inter_regular".into(), Arc::new(FontData::from_static(INTER_REGULAR)));
    fonts.font_data.insert("inter_medium".into(), Arc::new(FontData::from_static(INTER_MEDIUM)));
    fonts.font_data.insert("inter_semibold".into(), Arc::new(FontData::from_static(INTER_SEMIBOLD)));
    fonts.font_data.insert("jetbrains_mono".into(), Arc::new(FontData::from_static(JETBRAINS_MONO)));

    let proportional = fonts.families.entry(FontFamily::Proportional).or_default();
    let mut new_prop = vec![
        "inter_medium".to_owned(),
        "inter_regular".to_owned(),
        "inter_semibold".to_owned(),
    ];
    new_prop.extend(proportional.iter().cloned());
    *proportional = new_prop;

    let monospace = fonts.families.entry(FontFamily::Monospace).or_default();
    let mut new_mono = vec!["jetbrains_mono".to_owned()];
    new_mono.extend(monospace.iter().cloned());
    *monospace = new_mono;
    ctx.set_fonts(fonts);
}

pub const THEMES: &[&str] = &[
    "dark",
    "light",
    "true-black",
    "light-plus",
    "dark-plus",
    "frost",
    "system",
];

// ---- spacing / shape scale -------------------------------------------------

#[allow(dead_code)]
pub const SPACE_XS: f32 = 4.0;
pub const SPACE_SM: f32 = 8.0;
pub const SPACE_MD: f32 = 12.0;
#[allow(dead_code)]
pub const SPACE_LG: f32 = 16.0;
#[allow(dead_code)]
pub const SPACE_XL: f32 = 24.0;

#[allow(dead_code)]
pub const RADIUS_XS: u8 = 6;
pub const RADIUS_SM: u8 = 8;
pub const RADIUS_MD: u8 = 12;
pub const RADIUS_LG: u8 = 16;
#[allow(dead_code)]
pub const RADIUS_PILL: u8 = 255;

#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct Palette {
    pub name: &'static str,
    pub light: bool,
    // Surfaces
    pub bg: Color32,
    pub bg_soft: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub card2: Color32,
    pub card3: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    // Content
    pub text: Color32,
    pub dim: Color32,
    pub mute: Color32,
    // Primary / secondary
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_dark: Color32,
    pub accent_fg: Color32,
    pub accent2: Color32,
    // Status
    pub good: Color32,
    pub good_soft: Color32,
    pub bad: Color32,
    pub bad_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub shadow: Color32,
}

#[allow(dead_code)]
impl Palette {
    pub fn from_name(name: &str) -> Self {
        match name {
            "light" => Self {
                name: "light",
                light: true,
                bg: Color32::from_rgb(0xf5, 0xf8, 0xfa),
                bg_soft: Color32::from_rgb(0xed, 0xf2, 0xf5),
                sidebar: Color32::from_rgb(0xef, 0xf3, 0xf7),
                card: Color32::from_rgb(0xff, 0xff, 0xff),
                card2: Color32::from_rgb(0xf3, 0xf6, 0xf9),
                card3: Color32::from_rgb(0xe8, 0xee, 0xf3),
                border: Color32::from_rgb(0xdc, 0xe4, 0xeb),
                border_strong: Color32::from_rgb(0xc3, 0xcf, 0xda),
                text: Color32::from_rgb(0x12, 0x1b, 0x24),
                dim: Color32::from_rgb(0x4d, 0x5d, 0x6b),
                mute: Color32::from_rgb(0x76, 0x86, 0x93),
                accent: Color32::from_rgb(0x0d, 0x8f, 0x83),
                accent_soft: Color32::from_rgb(0xdd, 0xf4, 0xf0),
                accent_dark: Color32::from_rgb(0x0a, 0x6f, 0x66),
                accent_fg: Color32::WHITE,
                accent2: Color32::from_rgb(0x4f, 0x46, 0xe5),
                good: Color32::from_rgb(0x0e, 0x8f, 0x63),
                good_soft: Color32::from_rgb(0xe1, 0xf6, 0xed),
                bad: Color32::from_rgb(0xc8, 0x2b, 0x3a),
                bad_soft: Color32::from_rgb(0xfd, 0xeb, 0xed),
                warn: Color32::from_rgb(0x9a, 0x5a, 0x08),
                warn_soft: Color32::from_rgb(0xfe, 0xf3, 0xda),
                shadow: Color32::from_rgba_unmultiplied(15, 30, 45, 22),
            },
            "light-plus" => Self {
                name: "light-plus",
                light: true,
                bg: Color32::from_rgb(0xef, 0xf1, 0xfb),
                bg_soft: Color32::from_rgb(0xe7, 0xea, 0xf8),
                sidebar: Color32::from_rgb(0xe9, 0xec, 0xf9),
                card: Color32::WHITE,
                card2: Color32::from_rgb(0xf2, 0xf4, 0xfd),
                card3: Color32::from_rgb(0xe6, 0xea, 0xfa),
                border: Color32::from_rgb(0xd8, 0xde, 0xf2),
                border_strong: Color32::from_rgb(0xbc, 0xc6, 0xe8),
                text: Color32::from_rgb(0x16, 0x1a, 0x2e),
                dim: Color32::from_rgb(0x50, 0x59, 0x78),
                mute: Color32::from_rgb(0x78, 0x82, 0xa1),
                accent: Color32::from_rgb(0x4f, 0x46, 0xe5),
                accent_soft: Color32::from_rgb(0xe6, 0xe4, 0xfc),
                accent_dark: Color32::from_rgb(0x3d, 0x35, 0xc4),
                accent_fg: Color32::WHITE,
                accent2: Color32::from_rgb(0x0d, 0x94, 0x88),
                good: Color32::from_rgb(0x0e, 0x8f, 0x63),
                good_soft: Color32::from_rgb(0xe1, 0xf6, 0xed),
                bad: Color32::from_rgb(0xc8, 0x2b, 0x3a),
                bad_soft: Color32::from_rgb(0xfd, 0xeb, 0xed),
                warn: Color32::from_rgb(0x9a, 0x5a, 0x08),
                warn_soft: Color32::from_rgb(0xfe, 0xf3, 0xda),
                shadow: Color32::from_rgba_unmultiplied(20, 22, 55, 24),
            },
            "true-black" => Self {
                name: "true-black",
                light: false,
                bg: Color32::BLACK,
                bg_soft: Color32::from_rgb(0x05, 0x07, 0x09),
                sidebar: Color32::from_rgb(0x05, 0x07, 0x09),
                card: Color32::from_rgb(0x0b, 0x0f, 0x13),
                card2: Color32::from_rgb(0x11, 0x17, 0x1c),
                card3: Color32::from_rgb(0x18, 0x21, 0x28),
                border: Color32::from_rgb(0x1c, 0x25, 0x2d),
                border_strong: Color32::from_rgb(0x2c, 0x3a, 0x45),
                text: Color32::from_rgb(0xf0, 0xf6, 0xf4),
                dim: Color32::from_rgb(0x94, 0xa7, 0xa1),
                mute: Color32::from_rgb(0x64, 0x77, 0x71),
                accent: Color32::from_rgb(0x35, 0xdc, 0xc6),
                accent_soft: Color32::from_rgb(0x0b, 0x2b, 0x28),
                accent_dark: Color32::from_rgb(0x0c, 0x55, 0x50),
                accent_fg: Color32::from_rgb(0x02, 0x12, 0x10),
                accent2: Color32::from_rgb(0x9b, 0xa8, 0xff),
                good: Color32::from_rgb(0x3c, 0xdd, 0xa0),
                good_soft: Color32::from_rgb(0x0b, 0x2a, 0x21),
                bad: Color32::from_rgb(0xff, 0x8a, 0x97),
                bad_soft: Color32::from_rgb(0x2c, 0x11, 0x18),
                warn: Color32::from_rgb(0xf7, 0xc4, 0x4f),
                warn_soft: Color32::from_rgb(0x2b, 0x21, 0x08),
                shadow: Color32::from_rgba_unmultiplied(0, 0, 0, 130),
            },
            "dark-plus" => Self {
                name: "dark-plus",
                light: false,
                bg: Color32::from_rgb(0x0a, 0x10, 0x20),
                bg_soft: Color32::from_rgb(0x0e, 0x16, 0x2a),
                sidebar: Color32::from_rgb(0x09, 0x0e, 0x1b),
                card: Color32::from_rgb(0x12, 0x1b, 0x33),
                card2: Color32::from_rgb(0x18, 0x24, 0x42),
                card3: Color32::from_rgb(0x20, 0x2e, 0x53),
                border: Color32::from_rgb(0x24, 0x33, 0x58),
                border_strong: Color32::from_rgb(0x3a, 0x4f, 0x82),
                text: Color32::from_rgb(0xeb, 0xf1, 0xff),
                dim: Color32::from_rgb(0x9c, 0xad, 0xd0),
                mute: Color32::from_rgb(0x6f, 0x81, 0xa8),
                accent: Color32::from_rgb(0x6a, 0xa9, 0xff),
                accent_soft: Color32::from_rgb(0x16, 0x2c, 0x4f),
                accent_dark: Color32::from_rgb(0x1d, 0x4e, 0x89),
                accent_fg: Color32::from_rgb(0x05, 0x10, 0x22),
                accent2: Color32::from_rgb(0x7e, 0xe7, 0xc7),
                good: Color32::from_rgb(0x3c, 0xdd, 0xa0),
                good_soft: Color32::from_rgb(0x0f, 0x2c, 0x2d),
                bad: Color32::from_rgb(0xff, 0x8a, 0x97),
                bad_soft: Color32::from_rgb(0x33, 0x16, 0x20),
                warn: Color32::from_rgb(0xf7, 0xc4, 0x4f),
                warn_soft: Color32::from_rgb(0x30, 0x26, 0x0d),
                shadow: Color32::from_rgba_unmultiplied(0, 2, 12, 110),
            },
            "frost" => Self {
                name: "frost",
                light: false,
                bg: Color32::from_rgb(0x09, 0x14, 0x19),
                bg_soft: Color32::from_rgb(0x0c, 0x1c, 0x23),
                sidebar: Color32::from_rgb(0x07, 0x11, 0x16),
                card: Color32::from_rgb(0x10, 0x1f, 0x26),
                card2: Color32::from_rgb(0x16, 0x2b, 0x34),
                card3: Color32::from_rgb(0x1d, 0x36, 0x41),
                border: Color32::from_rgb(0x20, 0x3a, 0x45),
                border_strong: Color32::from_rgb(0x30, 0x55, 0x63),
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
            // "dark" and "system" (resolved to dark before this point)
            _ => Self {
                name: "dark",
                light: false,
                bg: Color32::from_rgb(0x0c, 0x12, 0x18),
                bg_soft: Color32::from_rgb(0x10, 0x17, 0x1f),
                sidebar: Color32::from_rgb(0x0a, 0x10, 0x15),
                card: Color32::from_rgb(0x13, 0x1b, 0x24),
                card2: Color32::from_rgb(0x19, 0x23, 0x2e),
                card3: Color32::from_rgb(0x21, 0x2d, 0x3a),
                border: Color32::from_rgb(0x24, 0x31, 0x40),
                border_strong: Color32::from_rgb(0x35, 0x47, 0x5b),
                text: Color32::from_rgb(0xec, 0xf3, 0xf7),
                dim: Color32::from_rgb(0xa0, 0xb1, 0xc0),
                mute: Color32::from_rgb(0x6f, 0x82, 0x94),
                accent: Color32::from_rgb(0x45, 0xdf, 0xc8),
                accent_soft: Color32::from_rgb(0x10, 0x33, 0x30),
                accent_dark: Color32::from_rgb(0x10, 0x64, 0x5d),
                accent_fg: Color32::from_rgb(0x03, 0x20, 0x1c),
                accent2: Color32::from_rgb(0x9d, 0xb0, 0xff),
                good: Color32::from_rgb(0x52, 0xe0, 0xa4),
                good_soft: Color32::from_rgb(0x0e, 0x2c, 0x23),
                bad: Color32::from_rgb(0xff, 0x93, 0xa0),
                bad_soft: Color32::from_rgb(0x32, 0x16, 0x1d),
                warn: Color32::from_rgb(0xf6, 0xcd, 0x70),
                warn_soft: Color32::from_rgb(0x2e, 0x25, 0x0e),
                shadow: Color32::from_rgba_unmultiplied(0, 0, 0, 120),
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

    /// Readable foreground for an arbitrary container colour.
    pub fn on_color(&self, color: Color32) -> Color32 {
        let luma = 0.2126 * color.r() as f32 + 0.7152 * color.g() as f32 + 0.0722 * color.b() as f32;
        if luma > 150.0 {
            Color32::from_rgb(0x0b, 0x10, 0x14)
        } else {
            Color32::WHITE
        }
    }

    // ---- semantic role aliases --------------------------------------------
    pub fn surface(&self) -> Color32 {
        self.bg
    }
    pub fn surface_container_low(&self) -> Color32 {
        self.card
    }
    pub fn surface_container(&self) -> Color32 {
        self.card2
    }
    pub fn surface_container_high(&self) -> Color32 {
        self.card3
    }
    pub fn outline_variant(&self) -> Color32 {
        self.border
    }
    pub fn outline(&self) -> Color32 {
        self.border_strong
    }
    pub fn on_surface(&self) -> Color32 {
        self.text
    }
    pub fn on_surface_variant(&self) -> Color32 {
        self.dim
    }
    pub fn on_surface_muted(&self) -> Color32 {
        self.mute
    }
    pub fn primary(&self) -> Color32 {
        self.accent
    }
    pub fn on_primary(&self) -> Color32 {
        self.accent_fg
    }
    pub fn primary_container(&self) -> Color32 {
        self.accent_soft
    }
    pub fn secondary(&self) -> Color32 {
        self.accent2
    }
    pub fn error(&self) -> Color32 {
        self.bad
    }
    pub fn error_container(&self) -> Color32 {
        self.bad_soft
    }
    pub fn success(&self) -> Color32 {
        self.good
    }
    pub fn success_container(&self) -> Color32 {
        self.good_soft
    }
    pub fn warning(&self) -> Color32 {
        self.warn
    }
    pub fn warning_container(&self) -> Color32 {
        self.warn_soft
    }

    /// Hairline used for dividers inside cards.
    pub fn divider(&self) -> Color32 {
        Self::alpha(self.border, if self.light { 210 } else { 170 })
    }

    /// Soft ambient elevation used by cards. Level 0 is flat.
    pub fn elevation(&self, level: u8) -> egui::epaint::Shadow {
        match level {
            0 => egui::epaint::Shadow::NONE,
            1 => egui::epaint::Shadow {
                offset: [0, 1],
                blur: 3,
                spread: 0,
                color: Self::alpha(self.shadow, 70),
            },
            2 => egui::epaint::Shadow {
                offset: [0, 3],
                blur: 10,
                spread: 0,
                color: self.shadow,
            },
            _ => egui::epaint::Shadow {
                offset: [0, 8],
                blur: 28,
                spread: 0,
                color: self.shadow,
            },
        }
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
    style.animation_time = 0.12;
    style.visuals.dark_mode = !p.light;
    style.visuals.panel_fill = p.bg;
    style.visuals.window_fill = p.card;
    style.visuals.window_stroke = Stroke::new(1.0, p.border);
    style.visuals.window_corner_radius = CornerRadius::same(RADIUS_LG + 2);
    style.visuals.menu_corner_radius = CornerRadius::same(RADIUS_MD);
    style.visuals.extreme_bg_color = if p.light { Color32::WHITE } else { p.card2 };
    style.visuals.faint_bg_color = p.card2;
    style.visuals.code_bg_color = p.card2;
    style.visuals.override_text_color = Some(p.text);
    style.visuals.hyperlink_color = p.accent;
    style.visuals.selection.bg_fill = Palette::alpha(p.accent, if p.light { 56 } else { 72 });
    style.visuals.selection.stroke = Stroke::new(1.0, p.accent);
    style.visuals.text_cursor.stroke = Stroke::new(2.0, p.accent);
    style.visuals.window_shadow = p.elevation(3);
    style.visuals.popup_shadow = p.elevation(2);

    // Scroll lists faster than egui's default 40 px per wheel line so long
    // firewall query/app lists stay responsive.
    ctx.options_mut(|o| o.line_scroll_speed = 80.0);

    let widgets = &mut style.visuals.widgets;
    widgets.noninteractive.bg_fill = p.card;
    widgets.noninteractive.weak_bg_fill = p.card;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.dim);
    widgets.noninteractive.corner_radius = CornerRadius::same(RADIUS_MD);
    widgets.noninteractive.expansion = 0.0;

    widgets.inactive.bg_fill = p.card2;
    widgets.inactive.weak_bg_fill = p.card2;
    widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    widgets.inactive.corner_radius = CornerRadius::same(RADIUS_MD);
    widgets.inactive.expansion = 0.0;

    widgets.hovered.bg_fill = p.card3;
    widgets.hovered.weak_bg_fill = p.card3;
    widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_strong);
    widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    widgets.hovered.corner_radius = CornerRadius::same(RADIUS_MD);
    widgets.hovered.expansion = 1.0;

    widgets.active.bg_fill = p.accent_dark;
    widgets.active.weak_bg_fill = p.accent_dark;
    widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    widgets.active.fg_stroke = Stroke::new(1.0, p.accent_fg);
    widgets.active.corner_radius = CornerRadius::same(RADIUS_MD);
    widgets.active.expansion = 0.0;

    widgets.open.bg_fill = p.card3;
    widgets.open.weak_bg_fill = p.card3;
    widgets.open.bg_stroke = Stroke::new(1.0, p.accent);
    widgets.open.corner_radius = CornerRadius::same(RADIUS_MD);
    widgets.open.expansion = 0.0;

    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.window_margin = egui::Margin::same(14);
    style.spacing.button_padding = egui::vec2(15.0, 8.0);
    style.spacing.interact_size = egui::vec2(40.0, 34.0);
    style.spacing.combo_width = 120.0;
    style.spacing.scroll = egui::style::ScrollStyle::floating();
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating = true;
    style.spacing.scroll.bar_inner_margin = 2.0;

    // A compact, consistent type ramp. Explicit sizes in pages follow the same
    // steps (10.5 / 11.5 / 12.5 / 13.5 / 15 / 20 / 26).
    style.text_styles.insert(TextStyle::Heading, FontId::new(22.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Button, FontId::new(13.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Small, FontId::new(11.5, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace));
    ctx.set_style(style);
    p
}
