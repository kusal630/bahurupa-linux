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
    Apps,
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
    let line = |pts: Vec<(f32, f32)>| {
        painter.add(Shape::line(pts.into_iter().map(|(x, y)| p(x, y)).collect(), stroke));
    };
    let closed = |pts: Vec<(f32, f32)>| {
        painter.add(Shape::closed_line(pts.into_iter().map(|(x, y)| p(x, y)).collect(), stroke));
    };
    let dot = |x: f32, y: f32, r: f32| {
        painter.circle_filled(p(x, y), r * s, color);
    };
    let circle = |cx: f32, cy: f32, r: f32| {
        painter.circle_stroke(p(cx, cy), r * s, stroke);
    };
    let cubic = |p0: (f32, f32), c1: (f32, f32), c2: (f32, f32), p3: (f32, f32)| -> Vec<(f32, f32)> {
        let n = 20;
        (0..=n)
            .map(|i| {
                let t = i as f32 / n as f32;
                let u = 1.0 - t;
                let x = u * u * u * p0.0 + 3.0 * u * u * t * c1.0 + 3.0 * u * t * t * c2.0 + t * t * t * p3.0;
                let y = u * u * u * p0.1 + 3.0 * u * u * t * c1.1 + 3.0 * u * t * t * c2.1 + t * t * t * p3.1;
                (x, y)
            })
            .collect()
    };

    match icon {
        Icon::Apps => {
            // 2x2 application grid.
            for (x, y) in [(5.5, 5.5), (13.0, 5.5), (5.5, 13.0), (13.0, 13.0)] {
                let r = Rect::from_min_max(p(x, y), p(x + 5.5, y + 5.5));
                painter.rect_stroke(r, CornerRadius::same((2.4 * s).clamp(1.0, 4.0) as u8), stroke, StrokeKind::Inside);
            }
        }
        Icon::Home => {
            // Supplied Bahurupa home/overview line icon.
            line(vec![(3.0, 11.0), (12.0, 4.0), (21.0, 11.0)]);
            line(vec![(5.0, 10.0), (5.0, 20.0), (19.0, 20.0), (19.0, 10.0)]);
            line(vec![(10.0, 20.0), (10.0, 14.0), (14.0, 14.0), (14.0, 20.0)]);
        }
        Icon::Firewall => {
            // Supplied brick firewall tile.
            painter.rect_stroke(
                Rect::from_min_max(p(3.0, 5.0), p(21.0, 19.0)),
                CornerRadius::same((2.0 * s).round() as u8),
                stroke,
                StrokeKind::Inside,
            );
            line(vec![(3.0, 9.7), (21.0, 9.7)]);
            line(vec![(3.0, 14.3), (21.0, 14.3)]);
            line(vec![(9.0, 5.0), (9.0, 9.7)]);
            line(vec![(15.0, 9.7), (15.0, 14.3)]);
            line(vec![(9.0, 14.3), (9.0, 19.0)]);
        }
        Icon::Dns => {
            // Supplied DNS globe + blocked badge.
            circle(10.0, 10.0, 7.0);
            line(vec![(3.0, 10.0), (12.0, 10.0)]);
            line(cubic((10.0, 3.0), (6.0, 7.0), (6.0, 13.0), (10.0, 17.0)));
            line(cubic((10.0, 3.0), (12.0, 5.0), (13.3, 7.0), (13.5, 9.0)));
            circle(17.0, 17.0, 4.0);
            line(vec![(14.2, 19.8), (19.8, 14.2)]);
        }
        Icon::Bypass => {
            // Supplied shield + lightning bolt.
            let mut shield = vec![(12.0, 3.0), (20.0, 6.0), (20.0, 12.0)];
            shield.extend(cubic((20.0, 12.0), (20.0, 17.0), (16.5, 19.8), (12.0, 21.0)).into_iter().skip(1));
            shield.extend(cubic((12.0, 21.0), (7.5, 19.8), (4.0, 17.0), (4.0, 12.0)).into_iter().skip(1));
            shield.push((4.0, 6.0));
            shield.push((12.0, 3.0));
            line(shield);
            closed(vec![
                (13.0, 7.0),
                (9.0, 13.0),
                (12.0, 13.0),
                (11.0, 17.0),
                (15.0, 11.0),
                (12.0, 11.0),
            ]);
        }
        Icon::Proxy => {
            // Supplied opposing relay arrows.
            line(vec![(4.0, 8.0), (19.0, 8.0)]);
            line(vec![(16.0, 5.0), (19.0, 8.0), (16.0, 11.0)]);
            line(vec![(20.0, 16.0), (5.0, 16.0)]);
            line(vec![(8.0, 13.0), (5.0, 16.0), (8.0, 19.0)]);
        }
        Icon::Logs => {
            // Supplied folded document + list rows.
            line(vec![
                (6.0, 3.0),
                (14.0, 3.0),
                (18.0, 7.0),
                (18.0, 21.0),
                (6.0, 21.0),
                (6.0, 3.0),
            ]);
            line(vec![(14.0, 3.0), (14.0, 7.0), (18.0, 7.0)]);
            line(vec![(9.0, 12.0), (15.0, 12.0)]);
            line(vec![(9.0, 16.0), (15.0, 16.0)]);
        }
        Icon::Stats => {
            // Supplied bar chart icon.
            line(vec![(4.0, 20.0), (20.0, 20.0)]);
            line(vec![(7.0, 17.0), (7.0, 12.0)]);
            line(vec![(12.0, 17.0), (12.0, 6.0)]);
            line(vec![(17.0, 17.0), (17.0, 9.0)]);
        }
        Icon::Configure => {
            // Supplied dual sliders.
            line(vec![(4.0, 7.0), (13.0, 7.0)]);
            line(vec![(19.0, 7.0), (20.0, 7.0)]);
            line(vec![(4.0, 17.0), (7.0, 17.0)]);
            line(vec![(13.0, 17.0), (20.0, 17.0)]);
            circle(16.0, 7.0, 2.5);
            circle(10.0, 17.0, 2.5);
        }
        Icon::About => {
            // Supplied information badge.
            circle(12.0, 12.0, 9.0);
            line(vec![(12.0, 11.0), (12.0, 17.0)]);
            dot(12.0, 7.6, 0.9);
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

/// Paint the colorful Bahurupa brand mark: a glossy blue-cyan shield with a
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
