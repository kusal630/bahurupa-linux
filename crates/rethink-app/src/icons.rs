//! Hand-drawn vector icons for the native UI.
//!
//! Every icon is painted from primitives on a 24x24 grid so the interface
//! never depends on symbol glyphs being present in the bundled fonts.

use eframe::egui::{self, Color32, CornerRadius, Painter, Rect, Shape, Stroke, StrokeKind};
use std::f32::consts::TAU;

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
    Logo,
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
        Icon::Logo => {
            closed(vec![(12.0, 2.6), (21.4, 12.0), (12.0, 21.4), (2.6, 12.0)]);
            let inner = vec![p(12.0, 7.1), p(16.9, 12.0), p(12.0, 16.9), p(7.1, 12.0)];
            painter.add(Shape::convex_polygon(inner, color, Stroke::NONE));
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
            let pts = arc(12.0, 12.0, 7.6, 7.6, -0.35 * std::f32::consts::PI, 1.30 * std::f32::consts::PI, 30);
            line(pts);
            line(vec![(17.6, 4.4), (18.4, 9.1), (13.7, 9.8)]);
        }
        Icon::Close => {
            line(vec![(6.6, 6.6), (17.4, 17.4)]);
            line(vec![(17.4, 6.6), (6.6, 17.4)]);
        }
        Icon::Check => {
            line(vec![(5.2, 12.4), (10.0, 17.2), (18.8, 7.0)]);
        }
        Icon::Rotate => {
            let pts = arc(12.0, 12.0, 7.4, 7.4, -0.42 * std::f32::consts::PI, 1.28 * std::f32::consts::PI, 34);
            line(pts);
            let a = 1.28 * std::f32::consts::PI;
            let ex = 12.0 + 7.4 * a.cos();
            let ey = 12.0 + 7.4 * a.sin();
            line(vec![(ex, ey), (ex, ey + 4.6)]);
            line(vec![(ex, ey), (ex + 4.6, ey)]);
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


/// A 64x64 procedural application icon (diamond brand mark) for the window and
/// task switcher. Avoiding a PNG dependency keeps the binary small.
pub fn window_icon() -> egui::IconData {
    const N: usize = 64;
    let mut rgba = vec![0u8; N * N * 4];
    let bg = (14, 32, 34);
    let accent = (45.0, 212.0, 191.0);
    for y in 0..N {
        for x in 0..N {
            let u = (x as f32 + 0.5) / N as f32 * 2.0 - 1.0;
            let v = (y as f32 + 0.5) / N as f32 * 2.0 - 1.0;
            // rounded-square mask
            let r = 0.34f32;
            let qx = (u.abs() - (1.0 - 0.08 - r)).max(0.0);
            let qy = (v.abs() - (1.0 - 0.08 - r)).max(0.0);
            let d_round = (qx * qx + qy * qy).sqrt() - r;
            let box_edge = (u.abs().max(v.abs())) - 0.92;
            let edge = if d_round > 0.0 { d_round } else { box_edge };
            let inside = (1.0 - edge / 0.035).clamp(0.0, 1.0);
            if inside <= 0.0 {
                continue;
            }
            // background with subtle vertical gradient
            let g = 1.0 - (v * 0.5 + 0.5) * 0.35;
            let mut col = [bg.0 as f32 * g, bg.1 as f32 * g, bg.2 as f32 * g];
            // diamond ring and inner diamond
            let man = u.abs() + v.abs();
            let ring = (1.0 - ((man - 0.62).abs() / 0.07)).clamp(0.0, 1.0);
            let inner = (1.0 - ((man - 0.30) / 0.06)).clamp(0.0, 1.0);
            let a = ring.max(inner) * 0.95;
            for c in 0..3 {
                let target = [accent.0, accent.1, accent.2][c];
                col[c] = col[c] + (target - col[c]) * a;
            }
            let i = (y * N + x) * 4;
            rgba[i] = (col[0] * inside + 0.0).clamp(0.0, 255.0) as u8;
            rgba[i + 1] = (col[1] * inside).clamp(0.0, 255.0) as u8;
            rgba[i + 2] = (col[2] * inside).clamp(0.0, 255.0) as u8;
            rgba[i + 3] = (255.0 * inside) as u8;
        }
    }
    egui::IconData {
        rgba,
        width: N as u32,
        height: N as u32,
    }
}
