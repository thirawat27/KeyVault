//! Writes the app icon as PNG files for packaging:
//! `<out>/KeyVault.iconset/` (for macOS `iconutil`) and `<out>/keyvault.png` (256 px, Linux).
//!
//!     cargo run --example export_icons -- <out-dir>

use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

fn write_png(path: &Path, n: u32) {
    let file = BufWriter::new(File::create(path).expect("create png"));
    let mut enc = png::Encoder::new(file, n, n);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header().expect("png header");
    w.write_image_data(&keyvault::icon::rgba(n))
        .expect("png data");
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
    println!("icons written to {}", out.display());
}
