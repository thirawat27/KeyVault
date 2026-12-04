//! Draws the KeyVault mark with egui shapes, from the geometry in `keyvault::icon`.

use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};
use keyvault::icon::{CORNER, HEAD, HEAD_R, LINE, SEGMENTS, TO, gradient};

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
