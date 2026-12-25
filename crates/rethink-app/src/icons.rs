//! Hand-drawn vector icons for the native UI.
//!
//! Every icon is painted from primitives on a 24x24 grid so the interface
//! never depends on symbol glyphs being present in the bundled fonts.

use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, Painter, Rect, Shape, Stroke, StrokeKind, TextureHandle,
};
use std::f32::consts::TAU;

const BRAND_RGBA: &[u8] = include_bytes!("../assets/logo-256.rgba");
const BRAND_SIZE: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Home,
    Firewall,
    Dns,
    Bypass,
    Proxy,
    Logs,
    Stats,
    Configure,
    About,
    ShieldCheck,
    ShieldAlert,
    Refresh,
    Close,
    Check,
    Rotate,
    Globe,
}

fn arc(cx: f32, cy: f32, rx: f32, ry: f32, a0: f32, a1: f32, n: usize) -> Vec<(f32, f32)> {
    (0..=n)
        .map(|i| {
            let t = i as f32 / n as f32;
            let a = a0 + (a1 - a0) * t;
            (cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

/// Draw an icon inside `rect`, centred.
pub fn draw_icon(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let side = rect.width().min(rect.height());
    let s = side / 24.0;
    let ox = rect.center().x - 12.0 * s;
    let oy = rect.center().y - 12.0 * s;
    let p = |x: f32, y: f32| egui::pos2(ox + x * s, oy + y * s);
    let sw = (1.7 * s).clamp(1.15, 2.6);
    let stroke = Stroke::new(sw, color);
    let thin = Stroke::new((1.25 * s).clamp(1.0, 2.0), color);
    let line = |pts: Vec<(f32, f32)>| {
        painter.add(Shape::line(pts.into_iter().map(|(x, y)| p(x, y)).collect(), stroke));
    };
    let closed = |pts: Vec<(f32, f32)>| {
        painter.add(Shape::closed_line(pts.into_iter().map(|(x, y)| p(x, y)).collect(), stroke));
    };
    let dot = |x: f32, y: f32, r: f32| {
        painter.circle_filled(p(x, y), r * s, color);
    };
    let rrect = |x0: f32, y0: f32, x1: f32, y1: f32, radius: u8, fill: bool| {
        let r = Rect::from_min_max(p(x0, y0), p(x1, y1));
        let cr = CornerRadius::same(radius);
        if fill {
            painter.rect_filled(r, cr, color);
        } else {
            painter.rect_stroke(r, cr, stroke, StrokeKind::Inside);
        }
    };

    match icon {
        Icon::Home => {
            line(vec![(3.0, 11.4), (12.0, 3.6), (21.0, 11.4)]);
            line(vec![(5.4, 10.2), (5.4, 20.4), (18.6, 20.4), (18.6, 10.2)]);
            rrect(9.9, 14.0, 14.1, 20.4, 1, false);
        }
        Icon::Firewall => {
            rrect(3.2, 5.2, 20.8, 18.8, 2, false);
            line(vec![(3.2, 9.8), (20.8, 9.8)]);
            line(vec![(3.2, 14.3), (20.8, 14.3)]);
            line(vec![(9.2, 5.2), (9.2, 9.8)]);
            line(vec![(15.0, 5.2), (15.0, 9.8)]);
            line(vec![(6.2, 9.8), (6.2, 14.3)]);
            line(vec![(12.0, 9.8), (12.0, 14.3)]);
            line(vec![(17.8, 9.8), (17.8, 14.3)]);
            line(vec![(9.2, 14.3), (9.2, 18.8)]);
            line(vec![(15.0, 14.3), (15.0, 18.8)]);
        }
        Icon::Dns => {
            painter.circle_stroke(p(12.0, 12.0), 8.4 * s, stroke);
            line(vec![(3.6, 12.0), (20.4, 12.0)]);
            let meridian: Vec<(f32, f32)> = (0..=36)
                .map(|i| {
                    let a = TAU * i as f32 / 36.0;
                    (12.0 + 4.0 * a.sin(), 12.0 - 8.4 * a.cos())
                })
                .collect();
            closed(meridian);
            let upper = arc(12.0, 12.0, 7.6, 2.7, std::f32::consts::PI, TAU, 20);
            line(upper);
        }
        Icon::Bypass => {
            closed(vec![(2.6, 11.4), (21.2, 3.2), (14.6, 20.8), (10.8, 13.8)]);
            line(vec![(10.8, 13.8), (21.2, 3.2)]);
        }
        Icon::Proxy => {
            line(vec![(4.6, 8.0), (19.2, 8.0)]);
            line(vec![(15.4, 4.2), (19.2, 8.0), (15.4, 11.8)]);
            line(vec![(19.4, 16.0), (4.8, 16.0)]);
            line(vec![(8.6, 12.2), (4.8, 16.0), (8.6, 19.8)]);
        }
        Icon::Logs => {
            for y in [6.6f32, 12.0, 17.4] {
                dot(5.2, y, 1.25);
                line(vec![(9.0, y), (20.4, y)]);
            }
        }
        Icon::Stats => {
            line(vec![(3.4, 20.4), (20.6, 20.4)]);
            let cr = CornerRadius::same((1.1 * s).round().clamp(1.0, 4.0) as u8);
            for (x0, x1, top) in [(5.2f32, 8.4f32, 13.4f32), (10.4, 13.6, 7.4), (15.6, 18.8, 3.8)] {
                painter.rect_filled(Rect::from_min_max(p(x0, top), p(x1, 20.4)), cr, color);
            }
        }
        Icon::Configure => {
            for (y, knob) in [(6.4f32, 9.4f32), (12.0, 15.2), (17.6, 7.0)] {
                line(vec![(3.6, y), (20.4, y)]);
                painter.circle_filled(p(knob, y), 2.2 * s, color);
                painter.circle_filled(p(knob, y), 0.95 * s, Color32::TRANSPARENT);
            }
        }
        Icon::About => {
            painter.circle_stroke(p(12.0, 12.0), 8.5 * s, stroke);
            dot(12.0, 7.6, 1.3);
            line(vec![(12.0, 11.2), (12.0, 17.2)]);
        }
        Icon::ShieldCheck => {
            closed(vec![
                (12.0, 2.8),
                (19.4, 5.5),
                (19.4, 11.2),
                (17.8, 15.4),
                (14.9, 18.5),
                (12.0, 21.0),
                (9.1, 18.5),
                (6.2, 15.4),
                (4.6, 11.2),
                (4.6, 5.5),
            ]);
            line(vec![(8.3, 11.7), (11.0, 14.3), (15.8, 9.1)]);
        }
        Icon::ShieldAlert => {
            closed(vec![
                (12.0, 2.8),
                (19.4, 5.5),
                (19.4, 11.2),
                (17.8, 15.4),
                (14.9, 18.5),
                (12.0, 21.0),
                (9.1, 18.5),
                (6.2, 15.4),
                (4.6, 11.2),
                (4.6, 5.5),
            ]);
            line(vec![(12.0, 8.0), (12.0, 12.8)]);
            dot(12.0, 15.9, 1.15);
        }
        Icon::Refresh => {
            // Two clean circular arrows (classic sync/refresh symbol).
            circular_arrow(painter, &p, 12.0, 12.0, 7.4, 3.55, 6.06, color, sw);
            circular_arrow(painter, &p, 12.0, 12.0, 7.4, 0.44, 2.95, color, sw);
        }
        Icon::Close => {
            line(vec![(6.6, 6.6), (17.4, 17.4)]);
            line(vec![(17.4, 6.6), (6.6, 17.4)]);
        }
        Icon::Check => {
            line(vec![(5.2, 12.4), (10.0, 17.2), (18.8, 7.0)]);
        }
        Icon::Rotate => {
            // Three chasing arrows for public-IP / exit rotation.
            let step = TAU / 3.0;
            for k in 0..3 {
                let a0 = k as f32 * step - 0.22;
                let a1 = a0 + step - 0.62;
                circular_arrow(painter, &p, 12.0, 12.0, 7.1, a0, a1, color, sw);
            }
        }
        Icon::Globe => {
            painter.circle_stroke(p(12.0, 12.0), 8.2 * s, stroke);
            line(vec![(3.8, 12.0), (20.2, 12.0)]);
            let meridian: Vec<(f32, f32)> = (0..=32)
                .map(|i| {
                    let a = TAU * i as f32 / 32.0;
                    (12.0 + 3.7 * a.sin(), 12.0 - 8.2 * a.cos())
                })
                .collect();
            closed(meridian);
            let upper = arc(12.0, 12.0, 7.2, 2.5, std::f32::consts::PI, TAU, 20);
            line(upper);
        }
    }
    let _ = thin;
}

/// Draw a clockwise circular arrow arc with a crisp triangular arrowhead.
fn circular_arrow<F: Fn(f32, f32) -> egui::Pos2>(
    painter: &Painter,
    to: &F,
    cx: f32,
    cy: f32,
    radius: f32,
    a0: f32,
    a1: f32,
    color: Color32,
    width: f32,
) {
    let n = 28;
    let pts: Vec<egui::Pos2> = (0..=n)
        .map(|i| {
            let a = a0 + (a1 - a0) * (i as f32 / n as f32);
            to(cx + radius * a.cos(), cy + radius * a.sin())
        })
        .collect();
    painter.add(Shape::line(pts, Stroke::new(width, color)));

    let a = a1;
    let ex = cx + radius * a.cos();
    let ey = cy + radius * a.sin();
    // Clockwise tangent and outward radial normal.
    let tx = -a.sin();
    let ty = a.cos();
    let nx = a.cos();
    let ny = a.sin();
    let tip = to(ex + tx * 3.35, ey + ty * 3.35);
    let bx = ex - tx * 0.55;
    let by = ey - ty * 0.55;
    let half = 3.35;
    let left = to(bx + nx * half, by + ny * half);
    let right = to(bx - nx * half, by - ny * half);
    painter.add(Shape::convex_polygon(
        vec![tip, left, right],
        color,
        Stroke::NONE,
    ));
}

/// Decoded 256x256 RGBA brand mark for the native UI.
pub fn brand_image() -> ColorImage {
    ColorImage::from_rgba_unmultiplied([BRAND_SIZE, BRAND_SIZE], BRAND_RGBA)
}

/// Paint the colorful NetFence brand mark: a glossy blue-cyan shield with a
/// luminous fence-and-network glyph inside a deep navy rounded tile.
pub fn draw_brand_logo(painter: &Painter, rect: Rect, texture: &TextureHandle) {
    let side = rect.width().min(rect.height());
    let tile = Rect::from_center_size(rect.center(), egui::vec2(side, side));
    let uv = Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
    painter.image(texture.id(), tile, uv, Color32::WHITE);
}

/// The same brand mark as the native window/task-switcher icon.
pub fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: BRAND_RGBA.to_vec(),
        width: BRAND_SIZE as u32,
        height: BRAND_SIZE as u32,
    }
}
