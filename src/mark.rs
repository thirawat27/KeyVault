//! The KeyVault mark: a white diagonal key on a blue-to-violet rounded square.
//! The in-app logo and the window icon both come from this geometry, so they match.

use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};

/// Gradient from the top-left corner to the bottom-right corner.
const FROM: [f32; 3] = [76.0, 141.0, 255.0]; // #4C8DFF, the accent
const TO: [f32; 3] = [139.0, 92.0, 246.0]; // #8B5CF6
/// All sizes below are fractions of the mark's width.
const CORNER: f32 = 0.27;
const LINE: f32 = 0.085;
const HEAD: (f32, f32) = (0.38, 0.38);
const HEAD_R: f32 = 0.14;
/// Shaft, then two teeth.
const SEGMENTS: [((f32, f32), (f32, f32)); 3] = [
    ((0.479, 0.479), (0.72, 0.72)),
    ((0.62, 0.62), (0.69, 0.55)),
    ((0.69, 0.69), (0.76, 0.62)),
];

fn gradient(t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [0, 1, 2].map(|i| FROM[i] + (TO[i] - FROM[i]) * t)
}

fn color(c: [f32; 3]) -> Color32 {
    Color32::from_rgb(c[0] as u8, c[1] as u8, c[2] as u8)
}

/// Draw the mark into `rect` (expected square).
pub fn paint(painter: &egui::Painter, rect: Rect) {
    let s = rect.width();
    let at = |(x, y): (f32, f32)| rect.min + Vec2::new(x, y) * s;

    // An anti-aliased base in the end colour, then the gradient mesh inset by half a pixel
    // so its hard edge stays inside the smooth one.
    painter.rect_filled(rect, s * CORNER, color(TO));
    let inner = rect.shrink(0.5);
    let r = inner.width() * CORNER;
    let mut mesh = egui::Mesh::default();
    let tint = |p: Pos2| {
        let t = ((p.x - rect.min.x) + (p.y - rect.min.y)) / (2.0 * s);
        color(gradient(t))
    };
    mesh.colored_vertex(inner.center(), tint(inner.center()));
    let corners = [
        (inner.right_bottom() - Vec2::splat(r), 0.0),
        (inner.left_bottom() + Vec2::new(r, -r), 90.0),
        (inner.left_top() + Vec2::splat(r), 180.0),
        (inner.right_top() + Vec2::new(-r, r), 270.0),
    ];
    const STEPS: u32 = 8;
    for (c, start) in corners {
        for i in 0..=STEPS {
            let a = (start + 90.0 * i as f32 / STEPS as f32).to_radians();
            let p = c + Vec2::new(a.cos(), a.sin()) * r;
            mesh.colored_vertex(p, tint(p));
        }
    }
    let n = mesh.vertices.len() as u32;
    for i in 1..n {
        mesh.add_triangle(0, i, if i + 1 < n { i + 1 } else { 1 });
    }
    painter.add(egui::Shape::mesh(mesh));

    // The key, with round line caps.
    let w = s * LINE;
    painter.circle_stroke(at(HEAD), s * HEAD_R, Stroke::new(w, Color32::WHITE));
    for (a, b) in SEGMENTS {
        painter.line_segment([at(a), at(b)], Stroke::new(w, Color32::WHITE));
        painter.circle_filled(at(a), w / 2.0, Color32::WHITE);
        painter.circle_filled(at(b), w / 2.0, Color32::WHITE);
    }
}

/// The mark as `n`×`n` RGBA pixels (4×4 supersampled), for the window icon.
pub fn rgba(n: u32) -> Vec<u8> {
    const SS: u32 = 4;
    let mut out = Vec::with_capacity((n * n * 4) as usize);
    for y in 0..n {
        for x in 0..n {
            let (mut acc, mut cover) = ([0.0f32; 3], 0.0f32);
            for sy in 0..SS {
                for sx in 0..SS {
                    let px = (x as f32 + (sx as f32 + 0.5) / SS as f32) / n as f32;
                    let py = (y as f32 + (sy as f32 + 0.5) / SS as f32) / n as f32;
                    if !in_rounded_square(px, py) {
                        continue;
                    }
                    let c = if on_key(px, py) {
                        [255.0; 3]
                    } else {
                        gradient((px + py) / 2.0)
                    };
                    for i in 0..3 {
                        acc[i] += c[i];
                    }
                    cover += 1.0;
                }
            }
            if cover == 0.0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let a = cover / (SS * SS) as f32;
                out.extend_from_slice(&[
                    (acc[0] / cover) as u8,
                    (acc[1] / cover) as u8,
                    (acc[2] / cover) as u8,
                    (a * 255.0).round() as u8,
                ]);
            }
        }
    }
    out
}

fn in_rounded_square(x: f32, y: f32) -> bool {
    let dx = (x - x.clamp(CORNER, 1.0 - CORNER)).abs();
    let dy = (y - y.clamp(CORNER, 1.0 - CORNER)).abs();
    dx * dx + dy * dy <= CORNER * CORNER
}

fn on_key(x: f32, y: f32) -> bool {
    let half = LINE / 2.0;
    let ring = ((x - HEAD.0).hypot(y - HEAD.1) - HEAD_R).abs() <= half;
    ring || SEGMENTS
        .iter()
        .any(|&(a, b)| dist_to_segment((x, y), a, b) <= half)
}

fn dist_to_segment(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    let (abx, aby) = (b.0 - a.0, b.1 - a.1);
    let t = (((p.0 - a.0) * abx + (p.1 - a.1) * aby) / (abx * abx + aby * aby)).clamp(0.0, 1.0);
    (p.0 - a.0 - abx * t).hypot(p.1 - a.1 - aby * t)
}
