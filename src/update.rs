//! Built-in updater.
//!
//! The network is used only when the user presses "Check for updates" (or turned on the
//! startup check): one HTTPS request to the GitHub releases API of the official repository,
//! then the release file and its `.sig`. Nothing about the vault is ever sent.
//!
//! A download is installed only if its Ed25519 signature verifies against the public key
//! built into this app (see `keyvault::release`) and its version is strictly newer.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use eframe::egui;
use keyvault::release::{self, Package};
use serde::Deserialize;

pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// The version compared against releases. Debug builds can pretend to be older (to test
/// the updater against a real release); release builds always use their own version.
fn current() -> String {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("KEYVAULT_PRETEND_VERSION") {
        return v;
    }
    CURRENT.to_owned()
}
const MAX_DOWNLOAD: u64 = 200 * 1024 * 1024;
const MAX_SIG: u64 = 4 * 1024;

#[derive(Clone, Debug)]
pub struct Release {
    pub version: String,
    pub notes: String,
    pub page: String,
    assets: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub enum State {
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Downloading(String),
    /// New binary is in place; restart to use it.
    Replaced(String),
    /// The Windows installer was started; the app should close so it can replace files.
    InstallerStarted,
    Failed(String),
}

pub struct Updater {
    pub state: State,
    job: Option<Receiver<State>>,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent(concat!("KeyVault-updater/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn get(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    agent()
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|e| e.to_string())
}

/// Which release file fits this copy of the app.
fn package() -> Option<Package> {
    if cfg!(windows) {
        let installed = std::env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(|s| s.to_lowercase()))
            .is_some_and(|s| s.contains("\\program files"));
        Some(if installed {
            Package::WindowsMsi
        } else {
            Package::WindowsExe
        })
    } else if cfg!(target_os = "macos") {
        Some(Package::MacBinary)
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some(Package::LinuxBinary)
    } else {
        None
    }
}

fn check() -> Result<State, String> {
    let url = format!(
        "https://api.github.com/repos/{}/releases/latest",
        release::REPO
    );
    let body = get(&url, 2 * 1024 * 1024)?;
    let r: GhRelease = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    if r.draft || r.prerelease || !release::is_newer(&r.tag_name, &current()) {
        return Ok(State::UpToDate);
    }
    let mut notes = r.body.unwrap_or_default();
    if notes.chars().count() > 1500 {
        notes = notes.chars().take(1500).collect::<String>() + " …";
    }
    Ok(State::Available(Release {
        version: r.tag_name.trim_start_matches('v').to_owned(),
        notes,
        page: r.html_url,
        assets: r
            .assets
            .into_iter()
            .map(|a| (a.name, a.browser_download_url))
            .collect(),
    }))
}

fn install(rel: &Release) -> Result<State, String> {
    let pkg = package().ok_or("No update file for this system")?;
    let name = pkg.file_name(&rel.version);
    let url_of = |n: &str| {
        rel.assets
            .iter()
            .find(|(a, _)| a == n)
            .map(|(_, u)| u.clone())
            .ok_or(format!("The release has no {n}"))
    };
    let data = get(&url_of(&name)?, MAX_DOWNLOAD)?;
    let sig = get(&url_of(&format!("{name}.sig"))?, MAX_SIG)?;
    let sig = String::from_utf8(sig).map_err(|_| "Bad signature file".to_string())?;
    release::verify(&name, &data, &sig).map_err(|e| e.to_string())?;

    // A fresh private folder (random name, owner-only on Unix) that nobody else can
    // pre-create or swap files in; the verified bytes are written with create_new.
    let dir = tempfile::Builder::new()
        .prefix("keyvault-update-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let file = dir.path().join(&name);
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .map_err(|e| e.to_string())?;
        f.write_all(&data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }

    if pkg == Package::WindowsMsi {
        // Full path, so nothing named msiexec next to the app can be run instead.
        let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let msiexec = PathBuf::from(system_root)
            .join("System32")
            .join("msiexec.exe");
        std::process::Command::new(msiexec)
            .arg("/i")
            .arg(&file)
            .spawn()
            .map_err(|e| e.to_string())?;
        // Keep the folder: the installer is still reading the file.
        let _ = dir.keep();
        return Ok(State::InstallerStarted);
    }
    make_executable(&file)?;
    self_replace::self_replace(&file).map_err(|e| e.to_string())?;
    Ok(State::Replaced(rel.version.clone()))
}

#[cfg(unix)]
fn make_executable(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn make_executable(_p: &Path) -> Result<(), String> {
    Ok(())
}

/// Start the (new) binary again with the same arguments and environment.
pub fn restart() -> std::io::Result<()> {
    let exe: PathBuf = std::env::current_exe()?;
    std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .spawn()
        .map(|_| ())
}

impl Updater {
    pub fn new() -> Updater {
        Updater {
            state: State::Idle,
            job: None,
        }
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    fn spawn(&mut self, ctx: &egui::Context, work: impl FnOnce() -> State + Send + 'static) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work());
            ctx.request_repaint();
        });
        self.job = Some(rx);
    }

    pub fn check(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        self.state = State::Checking;
        self.spawn(ctx, || check().unwrap_or_else(State::Failed));
    }

    pub fn install(&mut self, ctx: &egui::Context) {
        let State::Available(rel) = self.state.clone() else {
            return;
        };
        if self.busy() {
            return;
        }
        self.state = State::Downloading(rel.version.clone());
        self.spawn(ctx, move || install(&rel).unwrap_or_else(State::Failed));
    }

    /// Picks up a finished job. Returns true when the state changed.
    pub fn poll(&mut self) -> bool {
        let Some(rx) = &self.job else { return false };
        match rx.try_recv() {
            Ok(s) => {
                self.state = s;
                self.job = None;
                true
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => false,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.state = State::Failed("Update job stopped".into());
                self.job = None;
                true
            }
        }
    }
}
