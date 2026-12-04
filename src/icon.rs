//! Geometry of the KeyVault mark (a white diagonal key on a blue-to-violet rounded square)
//! and a plain RGBA rasteriser, used for the window icon and the packaged app icons.
//! The GUI draws the same geometry with egui shapes.
#![forbid(unsafe_code)]

/// Gradient from the top-left corner to the bottom-right corner.
pub const FROM: [f32; 3] = [76.0, 141.0, 255.0]; // #4C8DFF, the accent
pub const TO: [f32; 3] = [139.0, 92.0, 246.0]; // #8B5CF6
/// All sizes below are fractions of the mark's width.
pub const CORNER: f32 = 0.27;
pub const LINE: f32 = 0.085;
pub const HEAD: (f32, f32) = (0.38, 0.38);
pub const HEAD_R: f32 = 0.14;
/// Shaft, then two teeth.
pub const SEGMENTS: [((f32, f32), (f32, f32)); 3] = [
    ((0.479, 0.479), (0.72, 0.72)),
    ((0.62, 0.62), (0.69, 0.55)),
    ((0.69, 0.69), (0.76, 0.62)),
];

/// Colour at `t` (0 = top-left, 1 = bottom-right).
pub fn gradient(t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [0, 1, 2].map(|i| FROM[i] + (TO[i] - FROM[i]) * t)
}

/// The mark as `n`×`n` straight-alpha RGBA pixels (4×4 supersampled).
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
