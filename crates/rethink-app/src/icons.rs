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
    let soft = Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        ((color.a() as u16) * 46 / 255) as u8,
    );
    let tint = Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        ((color.a() as u16) * 112 / 255) as u8,
    );
    let poly_fill = |pts: Vec<(f32, f32)>, fill: Color32| {
        painter.add(Shape::convex_polygon(
            pts.into_iter().map(|(x, y)| p(x, y)).collect(),
            fill,
            Stroke::NONE,
        ));
    };
    let fill_rect = |x0: f32, y0: f32, x1: f32, y1: f32, radius: u8, fill: Color32| {
        painter.rect_filled(
            Rect::from_min_max(p(x0, y0), p(x1, y1)),
            CornerRadius::same(radius),
            fill,
        );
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
            // Home dashboard: friendly rounded roof, warm body, window and door.
            poly_fill(vec![(2.2, 11.6), (12.0, 2.8), (21.8, 11.6)], soft);
            closed(vec![(2.2, 11.6), (12.0, 2.8), (21.8, 11.6)]);
            fill_rect(4.8, 10.6, 19.2, 21.0, 3, soft);
            rrect(4.8, 10.6, 19.2, 21.0, 3, false);
            // window pane
            fill_rect(7.4, 13.4, 10.6, 16.4, 1, tint);
            rrect(7.4, 13.4, 10.6, 16.4, 1, false);
            // door
            rrect(12.8, 13.8, 16.4, 21.0, 1, true);
            line(vec![(2.0, 21.2), (22.0, 21.2)]);
        }
        Icon::Firewall => {
            // Rounded brick wall with staggered joints and tinted bricks.
            fill_rect(2.8, 4.8, 21.2, 19.2, 3, soft);
            fill_rect(3.2, 5.2, 9.2, 9.2, 1, tint);
            fill_rect(12.4, 14.8, 17.8, 18.6, 1, tint);
            rrect(2.8, 4.8, 21.2, 19.2, 3, false);
            line(vec![(2.8, 9.6), (21.2, 9.6)]);
            line(vec![(2.8, 14.4), (21.2, 14.4)]);
            line(vec![(9.2, 4.8), (9.2, 9.6)]);
            line(vec![(15.2, 4.8), (15.2, 9.6)]);
            line(vec![(6.2, 9.6), (6.2, 14.4)]);
            line(vec![(12.0, 9.6), (12.0, 14.4)]);
            line(vec![(17.8, 9.6), (17.8, 14.4)]);
            line(vec![(9.2, 14.4), (9.2, 19.2)]);
            line(vec![(15.2, 14.4), (15.2, 19.2)]);
        }
        Icon::Dns => {
            // DNS globe: soft-filled sphere, latitude chords and meridian.
            painter.circle_filled(p(12.0, 12.0), 8.6 * s, soft);
            painter.circle_stroke(p(12.0, 12.0), 8.6 * s, stroke);
            line(vec![(3.4, 12.0), (20.6, 12.0)]);
            line(vec![(5.6, 8.1), (18.4, 8.1)]);
            line(vec![(5.6, 15.9), (18.4, 15.9)]);
            let meridian: Vec<(f32, f32)> = (0..=40)
                .map(|i| {
                    let a = TAU * i as f32 / 40.0;
                    (12.0 + 4.0 * a.sin(), 12.0 - 8.6 * a.cos())
                })
                .collect();
            closed(meridian);
            dot(17.0, 7.0, 1.45);
        }
        Icon::Bypass => {
            // Duotone lightning bolt for bypass / circumvention.
            poly_fill(vec![(13.8, 2.6), (4.8, 13.4), (11.0, 12.9)], soft);
            poly_fill(vec![(10.2, 21.4), (19.2, 10.6), (13.0, 11.1)], soft);
            closed(vec![
                (13.8, 2.6),
                (4.8, 13.4),
                (11.0, 13.0),
                (10.2, 21.4),
                (19.2, 10.6),
                (13.0, 11.0),
            ]);
            dot(12.1, 12.1, 1.25);
        }
        Icon::Proxy => {
            // Rounded relay tile with two opposing transit arrows.
            fill_rect(2.6, 4.2, 21.4, 19.8, 4, soft);
            rrect(2.6, 4.2, 21.4, 19.8, 4, false);
            line(vec![(7.0, 8.8), (16.8, 8.8)]);
            line(vec![(13.5, 6.0), (16.9, 8.8), (13.5, 11.6)]);
            line(vec![(17.0, 15.2), (7.2, 15.2)]);
            line(vec![(10.5, 12.4), (7.1, 15.2), (10.5, 18.0)]);
        }
        Icon::Logs => {
            // Document with folded corner and list rows.
            poly_fill(
                vec![
                    (5.0, 2.8),
                    (13.8, 2.8),
                    (19.0, 8.0),
                    (19.0, 21.2),
                    (5.0, 21.2),
                ],
                soft,
            );
            closed(vec![
                (5.0, 2.8),
                (13.8, 2.8),
                (19.0, 8.0),
                (19.0, 21.2),
                (5.0, 21.2),
            ]);
            line(vec![(13.8, 2.8), (13.8, 8.0), (19.0, 8.0)]);
            for y in [11.8f32, 15.0, 18.2] {
                dot(8.2, y, 1.15);
                line(vec![(10.8, y), (16.2, y)]);
            }
        }
        Icon::Stats => {
            // Rising rounded bars with a soft plinth and baseline.
            fill_rect(3.2, 3.4, 20.8, 20.8, 3, soft);
            rrect(3.2, 3.4, 20.8, 20.8, 3, false);
            line(vec![(6.0, 17.8), (18.0, 17.8)]);
            let cr = CornerRadius::same((1.3 * s).round().clamp(1.0, 3.0) as u8);
            for (x0, x1, top) in [
                (8.0f32, 10.0f32, 12.8f32),
                (11.0, 13.0, 9.8),
                (14.0, 16.0, 6.8),
            ] {
                painter.rect_filled(
                    Rect::from_min_max(p(x0, top), p(x1, 17.8)),
                    cr,
                    color,
                );
            }
        }
        Icon::Configure => {
            // Modern toggle sliders: soft tracks with solid knobs and filled fill.
            for (y, knob) in [(6.2f32, 15.2f32), (12.0, 8.8), (17.8, 13.4)] {
                let track = Rect::from_min_max(p(3.4, y - 1.05), p(20.6, y + 1.05));
                painter.rect_filled(track, CornerRadius::same(3), soft);
                let filled = if knob >= 12.0 {
                    Rect::from_min_max(p(3.4, y - 1.05), p(knob, y + 1.05))
                } else {
                    Rect::from_min_max(p(knob, y - 1.05), p(20.6, y + 1.05))
                };
                painter.rect_filled(filled, CornerRadius::same(3), tint);
                painter.circle_filled(p(knob, y), 2.45 * s, color);
                painter.circle_stroke(p(knob, y), 2.45 * s, Stroke::new(sw * 0.55, soft));
                dot(knob, y, 0.85);
            }
        }
        Icon::About => {
            // Soft-filled information badge.
            painter.circle_filled(p(12.0, 12.0), 8.7 * s, soft);
            painter.circle_stroke(p(12.0, 12.0), 8.7 * s, stroke);
            dot(12.0, 7.4, 1.35);
            line(vec![(12.0, 10.9), (12.0, 17.2)]);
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
