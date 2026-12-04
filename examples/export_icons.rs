//! Writes the app icon for packaging:
//! `<out>/KeyVault.iconset/` (for macOS `iconutil`), `<out>/keyvault.png` (256 px, Linux)
//! and `<out>/keyvault.ico` (Windows; the committed copy is `assets/keyvault.ico`).
//!
//!     cargo run --example export_icons -- <out-dir>

use std::path::Path;

fn png_bytes(n: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut buf, n, n);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().expect("png header");
        w.write_image_data(&keyvault::icon::rgba(n))
            .expect("png data");
    }
    buf
}

fn write_png(path: &Path, n: u32) {
    std::fs::write(path, png_bytes(n)).expect("write png");
}

/// An .ico made of PNG images (supported since Windows Vista).
fn ico_bytes(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&n| png_bytes(n)).collect();
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (&n, img) in sizes.iter().zip(&images) {
        let side = if n >= 256 { 0 } else { n as u8 };
        out.extend_from_slice(&[side, side, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes()); // colour planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&(img.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend_from_slice(&img);
    }
    out
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .expect("usage: export_icons <out-dir>");
    let out = Path::new(&out);
    let set = out.join("KeyVault.iconset");
    std::fs::create_dir_all(&set).expect("create dirs");
    for base in [16u32, 32, 128, 256, 512] {
        write_png(&set.join(format!("icon_{base}x{base}.png")), base);
        write_png(&set.join(format!("icon_{base}x{base}@2x.png")), base * 2);
    }
    write_png(&out.join("keyvault.png"), 256);
    std::fs::write(
        out.join("keyvault.ico"),
        ico_bytes(&[16, 20, 24, 32, 40, 48, 64, 96, 128, 256]),
    )
    .expect("write ico");
    println!("icons written to {}", out.display());
}
