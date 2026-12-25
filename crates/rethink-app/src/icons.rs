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

/// Paint the colorful Spectra brand mark: a glossy glass prism splitting a
/// white beam into a spectrum, inside a deep indigo rounded tile.
pub fn draw_brand_logo(painter: &Painter, rect: Rect) {
    let side = rect.width().min(rect.height());
    let tile = Rect::from_center_size(rect.center(), egui::vec2(side, side));
    let radius = CornerRadius::same((side * 0.22).round().clamp(5.0, 18.0) as u8);
    painter.rect_filled(tile, radius, Color32::from_rgb(0x17, 0x0b, 0x3a));
    let p = painter.with_clip_rect(tile);
    let c = |x: f32, y: f32| egui::pos2(tile.left() + x * side, tile.top() + y * side);
    // Ambient magenta / cyan glows.
    p.circle_filled(c(0.22, 0.22), side * 0.5, Color32::from_rgba_unmultiplied(255, 79, 216, 42));
    p.circle_filled(c(0.86, 0.8), side * 0.48, Color32::from_rgba_unmultiplied(34, 211, 238, 40));
    // Spectrum fan from the prism's right face.
    let rays: [(Color32, f32, f32); 7] = [
        (Color32::from_rgb(255, 77, 109), 0.48, 0.27),
        (Color32::from_rgb(255, 159, 67), 0.50, 0.38),
        (Color32::from_rgb(250, 204, 21), 0.51, 0.48),
        (Color32::from_rgb(74, 222, 128), 0.52, 0.58),
        (Color32::from_rgb(34, 211, 238), 0.53, 0.68),
        (Color32::from_rgb(129, 140, 248), 0.54, 0.78),
        (Color32::from_rgb(192, 132, 252), 0.55, 0.88),
    ];
    for (color, x1, y1) in rays {
        p.line_segment(
            [c(0.58, 0.58), c(x1 + 0.44, y1)],
            Stroke::new((side * 0.05).max(1.4), color),
        );
    }
    // Glass prism faces.
    let apex = c(0.51, 0.24);
    let left = c(0.25, 0.66);
    let right = c(0.78, 0.66);
    let mid = c(0.51, 0.60);
    p.add(Shape::convex_polygon(
        vec![apex, mid, left],
        Color32::from_rgba_unmultiplied(125, 211, 252, 150),
        Stroke::new((side * 0.035).max(1.0), Color32::from_rgb(224, 251, 255)),
    ));
    p.add(Shape::convex_polygon(
        vec![apex, right, mid],
        Color32::from_rgba_unmultiplied(244, 114, 182, 150),
        Stroke::new((side * 0.035).max(1.0), Color32::from_rgb(255, 226, 244)),
    ));
    // White refractive highlight.
    p.line_segment(
        [c(0.50, 0.30), c(0.37, 0.55)],
        Stroke::new((side * 0.035).max(1.0), Color32::from_rgba_unmultiplied(255, 255, 255, 190)),
    );
    p.circle_filled(c(0.43, 0.44), side * 0.025, Color32::from_white_alpha(220));
}

/// A 96x96 procedural application icon (prism + spectrum) for the window and
/// task switcher. Avoiding a PNG crate dependency keeps the binary small while
/// matching the SVG brand mark in packaging/icons.
pub fn window_icon() -> egui::IconData {
    const N: usize = 96;
    let mut rgba = vec![0u8; N * N * 4];
    let seg_dist = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let vx = bx - ax;
        let vy = by - ay;
        let wx = px - ax;
        let wy = py - ay;
        let t = ((wx * vx + wy * vy) / (vx * vx + vy * vy).max(1e-6)).clamp(0.0, 1.0);
        ((px - (ax + t * vx)).powi(2) + (py - (ay + t * vy)).powi(2)).sqrt()
    };
    let inside_tri = |x: f32, y: f32, tri: &[(f32, f32); 3]| -> bool {
        let s = |a: (f32, f32), b: (f32, f32), c: (f32, f32)| {
            (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
        };
        let d1 = s(tri[0], tri[1], (x, y));
        let d2 = s(tri[1], tri[2], (x, y));
        let d3 = s(tri[2], tri[0], (x, y));
        let neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
        let pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
        !(neg && pos)
    };
    // Prism triangle and its two glass faces in normalized [-1,1] coords.
    let tri: [(f32, f32); 3] = [(0.02, -0.58), (0.48, 0.36), (-0.42, 0.36)];
    let face_left: [(f32, f32); 3] = [(0.02, -0.58), (0.02, 0.20), (-0.42, 0.36)];
    let face_right: [(f32, f32); 3] = [(0.02, -0.58), (0.48, 0.36), (0.02, 0.20)];
    // Spectrum rays sorted by target y (red at top, violet at bottom).
    let ray_colors: [[f32; 3]; 7] = [
        [255.0, 77.0, 109.0],
        [255.0, 159.0, 67.0],
        [250.0, 204.0, 21.0],
        [74.0, 222.0, 128.0],
        [34.0, 211.0, 238.0],
        [129.0, 140.0, 248.0],
        [192.0, 132.0, 252.0],
    ];
    let ray_ends: [(f32, f32); 7] = [
        (0.92, -0.46),
        (0.96, -0.27),
        (0.98, -0.08),
        (0.98, 0.11),
        (0.96, 0.30),
        (0.92, 0.49),
        (0.86, 0.68),
    ];
    let mix = |col: &mut [f32; 3], target: [f32; 3], a: f32| {
        let a = a.clamp(0.0, 1.0);
        for c in 0..3 {
            col[c] += (target[c] - col[c]) * a;
        }
    };
    for y in 0..N {
        for x in 0..N {
            let u = (x as f32 + 0.5) / N as f32 * 2.0 - 1.0;
            let v = (y as f32 + 0.5) / N as f32 * 2.0 - 1.0;
            let r = 0.34f32;
            let edge_box = 0.90f32;
            let qx = (u.abs() - (edge_box - r)).max(0.0);
            let qy = (v.abs() - (edge_box - r)).max(0.0);
            let d_round = (qx * qx + qy * qy).sqrt() - r;
            let box_edge = u.abs().max(v.abs()) - edge_box;
            let edge = if d_round > 0.0 { d_round } else { box_edge };
            let inside = (1.0 - edge / 0.035).clamp(0.0, 1.0);
            if inside <= 0.0 {
                continue;
            }
            // Deep indigo gradient with magenta/cyan ambient glow.
            let g = 1.0 - (v * 0.5 + 0.5) * 0.32;
            let mut col = [23.0 * g, 11.0 * g, 58.0 * g];
            let ga = (1.0 - ((u + 0.55).powi(2) + (v + 0.55).powi(2)).sqrt() / 1.15).clamp(0.0, 1.0);
            let gb = (1.0 - ((u - 0.65).powi(2) + (v - 0.55).powi(2)).sqrt() / 1.15).clamp(0.0, 1.0);
            mix(&mut col, [120.0, 30.0, 120.0], ga * 0.55);
            mix(&mut col, [15.0, 95.0, 120.0], gb * 0.55);

            // Spectrum rays behind the prism.
            for (idx, (ex, ey)) in ray_ends.iter().enumerate() {
                let d = seg_dist(u, v, 0.18, 0.12, *ex, *ey);
                let a = (1.0 - (d - 0.035).abs() / 0.04).clamp(0.0, 1.0);
                if a > 0.0 {
                    mix(&mut col, ray_colors[idx], a * 0.95);
                }
            }
            // White input beam entering the left side.
            let beam = seg_dist(u, v, -0.62, 0.12, 0.02, 0.12);
            let beam_a = (1.0 - (beam - 0.03).abs() / 0.035).clamp(0.0, 1.0);
            mix(&mut col, [255.0, 255.0, 255.0], beam_a * 0.65);

            // Glass prism faces.
            if inside_tri(u, v, &tri) {
                let mut glass = [120.0, 220.0, 255.0];
                if inside_tri(u, v, &face_right) {
                    glass = [244.0, 132.0, 200.0];
                } else if inside_tri(u, v, &face_left) {
                    glass = [125.0, 211.0, 252.0];
                }
                mix(&mut col, glass, 0.68);
                let mut edge_d = f32::MAX;
                for i in 0..3 {
                    let (ax, ay) = tri[i];
                    let (bx, by) = tri[(i + 1) % 3];
                    edge_d = edge_d.min(seg_dist(u, v, ax, ay, bx, by));
                }
                let outline = (1.0 - (edge_d - 0.035).abs() / 0.035).clamp(0.0, 1.0);
                mix(&mut col, [235.0, 252.0, 255.0], outline);
                // Central facet line + highlight.
                let facet = seg_dist(u, v, 0.02, -0.58, 0.02, 0.20);
                mix(&mut col, [255.0, 255.0, 255.0], (1.0 - facet / 0.03).clamp(0.0, 1.0) * 0.55);
                let hl = seg_dist(u, v, -0.02, -0.42, -0.20, -0.10);
                mix(&mut col, [255.0, 255.0, 255.0], (1.0 - hl / 0.035).clamp(0.0, 1.0) * 0.6);
            }
            let i = (y * N + x) * 4;
            rgba[i] = col[0].clamp(0.0, 255.0) as u8;
            rgba[i + 1] = col[1].clamp(0.0, 255.0) as u8;
            rgba[i + 2] = col[2].clamp(0.0, 255.0) as u8;
            rgba[i + 3] = (255.0 * inside) as u8;
        }
    }
    egui::IconData {
        rgba,
        width: N as u32,
        height: N as u32,
    }
}
