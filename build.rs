//! Embeds the app icon and version info in the Windows executable, so File Explorer,
//! the desktop, the taskbar and shortcuts show the KeyVault icon.
//! `assets/keyvault.ico` is made by `cargo run --example export_icons -- <dir>`.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=assets/keyvault.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir");
    let ico = Path::new(&dir).join("assets").join("keyvault.ico");
    if !ico.exists() {
        println!("cargo:warning=assets/keyvault.ico is missing; the exe will have no icon");
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon(ico.to_str().expect("utf-8 path"))
        .set("FileDescription", "KeyVault")
        .set("ProductName", "KeyVault");
    if let Err(e) = res.compile() {
        panic!("could not embed the Windows icon: {e}");
    }
}
