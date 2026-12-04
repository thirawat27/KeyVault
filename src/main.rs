// No console window in release builds on Windows.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![deny(unsafe_code)]

mod app;
mod clip;
mod datepick;
mod mark;
mod os;
mod sound;
mod theme;
mod update;

use eframe::egui;

fn main() -> eframe::Result {
    let db_path = match std::env::var_os("KEYVAULT_DB") {
        // Lets you keep a vault on a USB stick or test with a throwaway file.
        Some(p) => std::path::PathBuf::from(p),
        None => directories::ProjectDirs::from("", "", "KeyVault")
            .map(|d| d.data_local_dir().join("keyvault.db"))
            .unwrap_or_else(|| std::path::PathBuf::from("keyvault.db")),
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("KeyVault")
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([960.0, 640.0])
            .with_icon(std::sync::Arc::new(app_icon(128))),
        ..Default::default()
    };
    eframe::run_native(
        "KeyVault",
        options,
        Box::new(move |cc| Ok(Box::new(app::KeyVaultApp::new(cc, &db_path)))),
    )
}

/// The window icon, drawn from the same geometry as the in-app logo.
fn app_icon(n: u32) -> egui::IconData {
    egui::IconData {
        rgba: keyvault::icon::rgba(n),
        width: n,
        height: n,
    }
}
