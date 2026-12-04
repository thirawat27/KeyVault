//! The egui user interface. Plaintext secrets appear only after Reveal (while held) or Copy.
#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Margin, RichText, Stroke, Vec2};
use keyvault::crypto::{self, KdfParams, SecretKey};
use keyvault::dates::{self, Expiry};
use keyvault::{AttachmentInfo, Entry, EntryMeta, Error, Kind, Settings, Vault};
use keyvault::{presets, seed};
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, Zeroizing};

use crate::clip::Clip;
use crate::datepick;
use crate::os::{self, LockSignal};
use crate::sound::{self, Sound};
use crate::theme::{
    self, ACCENT, BORDER, CARD, CONTENT_MAX, DANGER, GAP, GAP_L, GAP_S, GAP_XL, MUTED, OK, VIOLET,
    WARN, WEAK,
};
use crate::update::{self, Updater};
use egui_phosphor::regular as I;

const THAI_FONT: &[u8] = include_bytes!("../assets/fonts/NotoSansThai-Regular.ttf");
const MAX_ATTACHMENT: u64 = 10 * 1024 * 1024;
const MIN_PASSWORD_CHARS: usize = 12;
/// Target time for one master-password derivation.
const KDF_TARGET_MS: u128 = 700;
const SIDEBAR_WIDTH: f32 = 236.0;
const SIDEBAR_NARROW: f32 = 204.0;
/// How long a Copy button reads "Copied".
const COPIED_FOR: Duration = Duration::from_millis(1600);
/// Screen fade-in and toast slide, in seconds.
const FADE_S: f32 = 0.18;
const TOAST_S: f32 = 0.22;
/// Choices offered in Settings (a value saved by an older build is shown as well).
const AUTO_LOCK_CHOICES: [u32; 9] = [1, 2, 5, 10, 15, 30, 60, 120, 240];
const CLIPBOARD_CHOICES: [u32; 8] = [10, 15, 20, 30, 45, 60, 120, 300];

#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Create,
    Unlock,
    List,
    Edit,
    Settings,
}

/// Quick filters from the summary tiles.
#[derive(Clone, Copy, PartialEq, Default)]
enum Quick {
    #[default]
    All,
    Expired,
    Soon,
    NoValue,
}

#[derive(Default)]
struct EditState {
    id: Option<i64>,
    meta: EntryMeta,
    has_secret: bool,
    new_secret: Zeroizing<String>,
    show_typing: bool,
    clear_secret: bool,
    attachments: Vec<AttachmentInfo>,
    /// Files picked for a not-yet-saved entry.
    pending_files: Vec<(String, Zeroizing<Vec<u8>>)>,
}

#[derive(Default)]
struct SettingsForm {
    old_pw: Zeroizing<String>,
    new_pw: Zeroizing<String>,
    new_pw2: Zeroizing<String>,
    backup_pw: Zeroizing<String>,
    /// The password of the backup file being restored (may differ from ours).
    restore_pw: Zeroizing<String>,
}

enum Status {
    Ok(String),
    Err(String),
}

/// Something a row asked for; applied after the list is drawn.
enum RowAction {
    Copy(i64),
    Open(String),
    Edit(Box<Entry>),
    Delete(i64),
}

pub struct KeyVaultApp {
    vault: Option<Vault>,
    open_error: Option<String>,
    /// Set when the file is from an earlier build; offers to move it aside.
    old_format: bool,
    db_path: std::path::PathBuf,
    /// The optional startup update check runs once, after a clean unlock.
    startup_check_done: bool,
    settings: Settings,
    screen: Screen,
    pw: Zeroizing<String>,
    pw2: Zeroizing<String>,
    show_pw: bool,
    unlock_job: Option<Receiver<keyvault::Result<SecretKey>>>,
    status: Option<(Status, Instant)>,
    entries: Vec<Entry>,
    search: String,
    filter_service: String,
    filter_tag: String,
    quick: Quick,
    revealed: Option<(i64, SecretString)>,
    /// The entry copied last and when, for the brief "Copied" state on its button.
    copied: Option<(i64, Instant)>,
    /// The screen shown last frame and when it changed, for the fade-in.
    shown: (Screen, Instant),
    clip: Clip,
    last_activity: Instant,
    lock_signal: LockSignal,
    confirm_delete: Option<i64>,
    confirm_import_backup: Option<Zeroizing<Vec<u8>>>,
    edit: EditState,
    form: SettingsForm,
    updater: Updater,
}

impl KeyVaultApp {
    pub fn new(cc: &eframe::CreationContext<'_>, db_path: &Path) -> Self {
        install_fonts(&cc.egui_ctx);
        theme::apply(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let lock_signal = os::start_lock_watcher(Box::new(move || ctx.request_repaint()));

        let (vault, open_error, old_format) = match Vault::open(db_path) {
            Ok(v) => (Some(v), None, false),
            Err(e) => (
                None,
                Some(format!("{e}\n{}", db_path.display())),
                matches!(e, Error::OldFormat(_)),
            ),
        };
        let mut settings = vault
            .as_ref()
            .and_then(|v| v.settings().ok())
            .unwrap_or_default();
        if !vault
            .as_ref()
            .and_then(|v| v.language_chosen().ok())
            .unwrap_or(false)
        {
            settings.thai = os::system_is_thai();
        }
        let initialized = vault
            .as_ref()
            .and_then(|v| v.is_initialized().ok())
            .unwrap_or(false);
        KeyVaultApp {
            vault,
            open_error,
            old_format,
            db_path: db_path.to_path_buf(),
            startup_check_done: false,
            settings,
            screen: if initialized {
                Screen::Unlock
            } else {
                Screen::Create
            },
            pw: Zeroizing::default(),
            pw2: Zeroizing::default(),
            show_pw: false,
            unlock_job: None,
            status: None,
            entries: Vec::new(),
            search: String::new(),
            filter_service: String::new(),
            filter_tag: String::new(),
            quick: Quick::All,
            revealed: None,
            copied: None,
            shown: (Screen::Create, Instant::now()),
            clip: Clip::new(),
            last_activity: Instant::now(),
            lock_signal,
            confirm_delete: None,
            confirm_import_backup: None,
            edit: EditState::default(),
            form: SettingsForm::default(),
            updater: Updater::new(),
        }
    }

    /// Pick the Thai or English text.
    fn t(&self, th: &'static str, en: &'static str) -> &'static str {
        if self.settings.thai { th } else { en }
    }

    fn ok(&mut self, msg: impl Into<String>) {
        self.status = Some((Status::Ok(msg.into()), Instant::now()));
    }

    /// Play a sound cue, if sounds are on.
    fn cue(&self, s: Sound) {
        if self.settings.sounds {
            sound::play(s);
        }
    }

    fn err(&mut self, e: impl std::fmt::Display) {
        self.cue(Sound::Error);
        let msg = match e.to_string().as_str() {
            "Wrong password" => self.t("รหัสผ่านไม่ถูกต้อง", "Wrong password").to_string(),
            s => s.to_string(),
        };
        self.status = Some((Status::Err(msg), Instant::now()));
    }

    fn unlocked(&self) -> bool {
        self.vault.as_ref().is_some_and(Vault::is_unlocked)
    }

    fn refresh(&mut self) {
        let r = self.vault.as_ref().map(Vault::list_entries);
        match r {
            Some(Ok(list)) => self.entries = list,
            Some(Err(e)) => self.err(e),
            None => {}
        }
    }

    /// Drop the vault key and every decrypted thing, and wipe egui's text-edit memory.
    fn lock(&mut self, ctx: &egui::Context) {
        if self.unlocked() {
            self.cue(Sound::Lock);
        }
        if let Some(v) = self.vault.as_mut() {
            v.lock();
        }
        // Wipe decrypted details from memory, not just drop them.
        for e in &mut self.entries {
            e.meta.zeroize();
        }
        self.entries.clear();
        self.search.zeroize();
        self.filter_service.zeroize();
        self.filter_tag.zeroize();
        self.revealed = None;
        self.edit = EditState::default();
        self.form = SettingsForm::default();
        self.confirm_delete = None;
        self.confirm_import_backup = None;
        self.pw.zeroize();
        self.pw2.zeroize();
        self.show_pw = false;
        self.clip.clear_now();
        ctx.memory_mut(|m| *m = Default::default());
        let initialized = self
            .vault
            .as_ref()
            .and_then(|v| v.is_initialized().ok())
            .unwrap_or(false);
        self.screen = if initialized {
            Screen::Unlock
        } else {
            Screen::Create
        };
    }

    fn save_settings(&mut self) {
        let s = self.settings;
        if let Some(v) = self.vault.as_mut()
            && let Err(e) = v.save_settings(&s)
        {
            self.err(e);
        }
    }

    fn poll_update(&mut self, ctx: &egui::Context) {
        if !self.updater.poll() {
            return;
        }
        match &self.updater.state {
            update::State::Available(r) => {
                let msg = if self.settings.thai {
                    format!("มีเวอร์ชันใหม่ {} ดูได้ที่ ตั้งค่า", r.version)
                } else {
                    format!("Version {} is available (see Settings)", r.version)
                };
                self.ok(msg);
            }
            update::State::InstallerStarted => {
                // Let the installer replace the files: lock and close.
                self.lock(ctx);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            update::State::Failed(e) => {
                let msg = format!("{}: {e}", self.t("อัปเดตไม่สำเร็จ", "Update failed"));
                self.err(msg);
            }
            _ => {}
        }
    }

    fn toggle_language(&mut self) {
        self.settings.thai = !self.settings.thai;
        let thai = self.settings.thai;
        if let Some(v) = self.vault.as_mut()
            && let Err(e) = v.set_language(thai)
        {
            self.err(e);
        }
    }

    // ------------------------------------------------------------------ create / unlock

    /// A centered card used by the create and unlock screens.
    fn gate_card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
        let width = 420.0_f32.min(ui.available_width() - 32.0);
        let top = ((ui.available_height() - 460.0) * 0.4).max(24.0);
        ui.vertical_centered(|ui| {
            ui.add_space(top);
            logo(ui, 56.0);
            ui.add_space(6.0);
            ui.label(RichText::new("KeyVault").size(30.0).strong());
            ui.add_space(14.0);
            theme::card().inner_margin(Margin::same(24)).show(ui, |ui| {
                ui.set_width(width - 48.0);
                ui.with_layout(egui::Layout::top_down(egui::Align::Min), add);
            });
        });
    }

    fn lang_link(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(10.0);
            let label = ic(
                I::GLOBE,
                if self.settings.thai {
                    "English"
                } else {
                    "ภาษาไทย"
                },
            );
            if theme::link(ui, &label).clicked() {
                self.toggle_language();
            }
        });
    }

    fn ui_create(&mut self, ui: &mut egui::Ui) {
        let mut submit = false;
        let thai = self.settings.thai;
        let t = |th: &'static str, en: &'static str| if thai { th } else { en };
        Self::gate_card(ui, |ui| {
            ui.label(
                RichText::new(t("สร้างห้องนิรภัยใหม่", "Create your vault"))
                    .size(20.0)
                    .strong(),
            );
            ui.label(
                RichText::new(t(
                    "ตั้งรหัสผ่านหลักหนึ่งตัว ใช้ปลดล็อกทุกครั้ง",
                    "Choose one master password. You will use it to unlock.",
                ))
                .color(WEAK),
            );
            ui.add_space(10.0);
            theme::field(
                ui,
                t("รหัสผ่านหลัก", "Master password"),
                egui::TextEdit::singleline(&mut *self.pw).password(!self.show_pw),
            );
            ui.add_space(4.0);
            let r = theme::field(
                ui,
                t("พิมพ์อีกครั้ง", "Repeat it"),
                egui::TextEdit::singleline(&mut *self.pw2).password(!self.show_pw),
            );
            submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.checkbox(&mut self.show_pw, t("แสดงรหัสผ่าน", "Show password"));

            let n = self.pw.chars().count();
            let (strength, color) = match n {
                0 => ("", MUTED),
                1..=11 => (t("สั้นเกินไป ต้อง 12 ตัวขึ้นไป", "Too short: 12 or more"), DANGER),
                12..=15 => (t("พอใช้ ยิ่งยาวยิ่งดี", "OK; longer is better"), WARN),
                _ => (t("ดี", "Good"), OK),
            };
            if n > 0 {
                let frac = (n as f32 / 20.0).min(1.0);
                ui.add(egui::ProgressBar::new(frac).fill(color).desired_height(4.0));
                ui.label(RichText::new(strength).color(color).size(12.5));
            }
            if !self.pw2.is_empty() && *self.pw != *self.pw2 {
                theme::note(
                    ui,
                    t("รหัสผ่านสองช่องไม่ตรงกัน", "The two passwords differ"),
                    DANGER,
                );
            }
            ui.add_space(GAP);
            theme::callout(ui, WARN, |ui| {
                ui.horizontal_top(|ui| {
                    ui.label(RichText::new(I::WARNING).color(WARN).size(16.0));
                    ui.label(RichText::new(t(
                        "รหัสนี้ไม่ถูกเก็บไว้ที่ไหนเลย ถ้าลืม จะกู้ข้อมูลคืนไม่ได้ทุกกรณี จดไว้ในที่ปลอดภัย",
                        "This password is stored nowhere. If you forget it, the data cannot be recovered. Write it down somewhere safe.",
                    )).color(Color32::from_rgb(0xF6, 0xD8, 0xA8)).size(13.0));
                });
            });
            ui.add_space(GAP_L);
            let ready = self.pw.chars().count() >= MIN_PASSWORD_CHARS && !self.pw2.is_empty();
            ui.vertical_centered_justified(|ui| {
                submit |= theme::primary(
                    ui,
                    ready,
                    &ic(I::SHIELD_CHECK, t("สร้างห้องนิรภัย", "Create vault")),
                )
                .clicked();
            });
        });
        self.lang_link(ui);

        if submit {
            if self.pw.chars().count() < MIN_PASSWORD_CHARS {
                self.err(self.t(
                    "รหัสผ่านต้องยาวอย่างน้อย 12 ตัวอักษร (แนะนำเป็นคำหลายคำต่อกัน)",
                    "Use at least 12 characters (a few random words work well)",
                ));
            } else if *self.pw != *self.pw2 {
                self.err(self.t("รหัสผ่านสองช่องไม่ตรงกัน", "The two passwords differ"));
            } else if let Some(v) = self.vault.as_mut() {
                let params = KdfParams::calibrate(KDF_TARGET_MS);
                match v.create(self.pw.as_bytes(), params) {
                    Ok(()) => {
                        self.pw.zeroize();
                        self.pw2.zeroize();
                        self.show_pw = false;
                        ui.ctx().memory_mut(|m| *m = Default::default());
                        self.save_settings();
                        self.screen = Screen::List;
                        self.last_activity = Instant::now();
                        self.refresh();
                        self.ok(self.t("สร้างห้องนิรภัยแล้ว", "Vault created"));
                    }
                    Err(e) => self.err(e),
                }
            }
        }
    }

    fn ui_unlock(&mut self, ui: &mut egui::Ui) {
        let busy = self.unlock_job.is_some();
        let wait = self
            .vault
            .as_ref()
            .and_then(|v| v.unlock_wait_secs().ok())
            .unwrap_or(0);
        let thai = self.settings.thai;
        let t = |th: &'static str, en: &'static str| if thai { th } else { en };
        let mut submit = false;
        Self::gate_card(ui, |ui| {
            ui.label(RichText::new(t("ปลดล็อก", "Unlock")).size(20.0).strong());
            ui.label(
                RichText::new(t("ใส่รหัสผ่านหลักเพื่อเปิดห้องนิรภัย", "Enter your master password"))
                    .color(WEAK),
            );
            ui.add_space(10.0);
            let r = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut *self.pw)
                    .password(true)
                    .hint_text(t("รหัสผ่านหลัก", "Master password"))
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );
            if !busy && !r.has_focus() && self.pw.is_empty() {
                r.request_focus();
            }
            let can = !busy && wait == 0 && !self.pw.is_empty();
            submit |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && can;
            ui.add_space(6.0);
            if wait > 0 {
                ui.label(
                    RichText::new(format!(
                        "{} {wait} {}",
                        t("ใส่ผิดหลายครั้ง รออีก", "Too many wrong tries. Wait"),
                        t("วินาที", "s")
                    ))
                    .color(WARN),
                );
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
            ui.vertical_centered_justified(|ui| {
                if busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new(t("กำลังถอดรหัส...", "Deriving key...")).color(WEAK));
                    });
                } else {
                    submit |= theme::primary(ui, can, &ic(I::LOCK_KEY_OPEN, t("ปลดล็อก", "Unlock")))
                        .clicked();
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(t(
                    "ลืมรหัสผ่านหลัก = กู้ข้อมูลคืนไม่ได้ (ไม่มีประตูหลัง)",
                    "Forgot the master password? The data cannot be recovered (no back door).",
                ))
                .size(12.5)
                .color(WEAK),
            );
        });
        self.lang_link(ui);
        if submit {
            self.start_unlock();
        }
    }

    /// Run the slow Argon2id on a worker thread so the window keeps drawing.
    fn start_unlock(&mut self) {
        let Some(v) = self.vault.as_ref() else { return };
        let (salt, params) = match v.kdf_info() {
            Ok(x) => x,
            Err(e) => return self.err(e),
        };
        let pw = Zeroizing::new(self.pw.as_bytes().to_vec());
        self.pw.zeroize();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(crypto::derive_kek(&pw, &salt, &params));
        });
        self.unlock_job = Some(rx);
    }

    fn poll_unlock(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.unlock_job else { return };
        let Ok(result) = rx.try_recv() else {
            ctx.request_repaint_after(Duration::from_millis(50));
            return;
        };
        self.unlock_job = None;
        let r = match (result, self.vault.as_mut()) {
            (Ok(kek), Some(v)) => v.unlock_with_kek(&kek),
            (Err(e), _) => Err(e),
            (_, None) => return,
        };
        match r {
            Ok(()) => {
                ctx.memory_mut(|m| *m = Default::default());
                self.status = None;
                self.screen = Screen::List;
                self.last_activity = Instant::now();
                // Settings are covered by the integrity index: trust them only if it holds.
                let fresh = self
                    .vault
                    .as_ref()
                    .and_then(|v| (!v.is_tampered()).then(|| v.settings().ok()).flatten());
                let thai = self.settings.thai;
                self.settings = fresh.unwrap_or_default();
                self.settings.thai = thai;
                // The startup update check reads a setting, so it waits for a clean unlock.
                if fresh.is_some() && self.settings.check_updates && !self.startup_check_done {
                    self.startup_check_done = true;
                    self.updater.check(ctx);
                }
                self.cue(Sound::Unlock);
                self.refresh();
            }
            Err(Error::TooManyAttempts { wait_secs }) => {
                self.err(format!("{} {wait_secs} s", self.t("รอก่อน", "Wait")));
            }
            Err(e) => self.err(e),
        }
    }

    // ------------------------------------------------------------------ sidebar

    fn ui_sidebar(&mut self, ui: &mut egui::Ui) {
        let mut services: Vec<(String, usize)> = Vec::new();
        let mut tags: Vec<(String, usize)> = Vec::new();
        for e in &self.entries {
            if !e.meta.service.is_empty() {
                bump(&mut services, &e.meta.service);
            }
            for t in e.meta.tag_list() {
                bump(&mut tags, t);
            }
        }
        services.sort_by_key(|(s, _)| s.to_lowercase());
        tags.sort_by_key(|(s, _)| s.to_lowercase());

        ui.add_space(GAP_S);
        ui.horizontal(|ui| {
            logo(ui, 30.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("KeyVault").size(18.0).strong());
                ui.add(
                    egui::Label::new(
                        RichText::new(self.t("เก็บไว้ในเครื่องนี้เท่านั้น", "On this computer only"))
                            .size(11.5)
                            .color(WEAK),
                    )
                    .truncate(),
                );
            });
        });
        ui.add_space(GAP_XL);

        let on_list = self.screen == Screen::List || self.screen == Screen::Edit;
        let all_active = on_list
            && self.filter_service.is_empty()
            && self.filter_tag.is_empty()
            && self.quick == Quick::All;
        if theme::nav_item(
            ui,
            I::KEY,
            self.t("คีย์ทั้งหมด", "All keys"),
            Some(self.entries.len()),
            all_active,
        ) {
            self.edit = EditState::default();
            self.screen = Screen::List;
            self.filter_service.clear();
            self.filter_tag.clear();
            self.quick = Quick::All;
        }
        if theme::nav_item(
            ui,
            I::GEAR,
            self.t("ตั้งค่าและสำรองข้อมูล", "Settings & backup"),
            None,
            self.screen == Screen::Settings,
        ) {
            self.open_settings();
        }

        // The footer has a fixed height, so the list above never slides under it.
        let footer_h = if self.clip.remaining().is_some() {
            124.0
        } else {
            100.0
        };
        egui::ScrollArea::vertical()
            .id_salt("sidebar_scroll")
            .auto_shrink([false, false])
            .max_height((ui.available_height() - footer_h).max(40.0))
            .show(ui, |ui| {
                if !services.is_empty() {
                    theme::nav_heading(ui, self.t("บริการ", "SERVICES"));
                    for (s, n) in &services {
                        let active = on_list && self.filter_service == *s;
                        if theme::nav_item(ui, I::STACK, s, Some(*n), active) {
                            self.filter_service = if active { String::new() } else { s.clone() };
                            self.screen = Screen::List;
                        }
                    }
                }
                if !tags.is_empty() {
                    theme::nav_heading(ui, self.t("แท็ก", "TAGS"));
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        for (tag, _) in &tags {
                            let active = on_list && self.filter_tag == *tag;
                            let text = RichText::new(format!("#{tag}"))
                                .size(12.5)
                                .color(if active { egui::Color32::WHITE } else { WEAK });
                            let b = egui::Button::new(text)
                                .fill(if active { ACCENT } else { CARD })
                                .stroke(Stroke::new(1.0, if active { ACCENT } else { BORDER }))
                                .corner_radius(12)
                                .min_size(Vec2::new(0.0, 26.0));
                            if ui
                                .add(b)
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                self.filter_tag = if active { String::new() } else { tag.clone() };
                                self.screen = Screen::List;
                            }
                        }
                    });
                }
            });

        // Footer: clipboard timer, auto-lock note, language, lock.
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            let lock = egui::Button::new(
                RichText::new(ic(I::LOCK, self.t("ล็อกตอนนี้", "Lock now"))).strong(),
            )
            .min_size(Vec2::new(ui.available_width(), theme::CONTROL_H));
            if ui
                .add(lock)
                .on_hover_text("Ctrl+L")
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked()
            {
                let ctx = ui.ctx().clone();
                self.lock(&ctx);
            }
            let lang = ic(
                I::GLOBE,
                if self.settings.thai {
                    "English"
                } else {
                    "ภาษาไทย"
                },
            );
            if theme::link(ui, &lang).clicked() {
                self.toggle_language();
            }
            if let Some(s) = self.clip.remaining() {
                ui.label(
                    RichText::new(format!(
                        "{} {} {s} {}",
                        I::TIMER,
                        self.t("ล้างคลิปบอร์ดใน", "Clipboard clears in"),
                        self.t("วิ", "s")
                    ))
                    .color(WARN)
                    .size(12.5),
                );
            }
            ui.label(
                RichText::new(format!(
                    "{} {} {}",
                    self.t("ล็อกเองเมื่อว่าง", "Auto-lock after"),
                    self.settings.auto_lock_minutes,
                    self.t("นาที", "min")
                ))
                .size(12.0)
                .color(WEAK),
            );
        });
    }

    // ------------------------------------------------------------------ list

    fn ui_list(&mut self, ui: &mut egui::Ui) {
        if self.vault.as_ref().is_some_and(|v| v.is_tampered()) {
            let t = |th: &'static str, en: &'static str| if self.settings.thai { th } else { en };
            let mut accept = false;
            theme::callout(ui, DANGER, |ui| {
                ui.label(
                    RichText::new(ic(
                        I::WARNING,
                        t(
                            "ไฟล์ห้องนิรภัยถูกแก้ไขจากภายนอก",
                            "The vault file was changed outside KeyVault",
                        ),
                    ))
                    .strong()
                    .color(DANGER),
                );
                ui.label(RichText::new(t(
                    "มีคีย์ถูกลบ เพิ่ม หรือย้อนกลับเป็นค่าเก่า หรือมีการแก้การตั้งค่า โดยไม่ได้ทำผ่านแอปนี้ ตรวจรายการด้านล่างให้ดี ถ้าคุณไม่ได้ทำเอง ให้นำกลับจากไฟล์สำรองและเปลี่ยนรหัสผ่านหลัก ระหว่างนี้จะแก้ไขอะไรไม่ได้",
                    "Keys were deleted, added or rolled back to older values, or settings were edited, without going through this app. Check the list below. If you did not do this, restore a backup and change the master password. Editing is blocked until you decide.",
                )).size(13.0));
                ui.add_space(GAP_S);
                accept = theme::secondary(
                    ui,
                    true,
                    &ic(
                        I::CHECK,
                        t(
                            "ตรวจแล้ว ยอมรับข้อมูลตอนนี้",
                            "I've checked it; accept the vault as it is",
                        ),
                    ),
                )
                .clicked();
            });
            ui.add_space(GAP_L);
            if accept {
                if let Some(v) = self.vault.as_mut()
                    && let Err(e) = v.accept_current_contents()
                {
                    self.err(e);
                }
                self.settings = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.settings().ok())
                    .unwrap_or(self.settings);
            }
        }
        let today = dates::today_days();
        let count = |f: &dyn Fn(&Entry) -> bool| self.entries.iter().filter(|e| f(e)).count();
        let n_expired = count(&|e| {
            matches!(
                dates::expiry_status(&e.meta.expires_at, today),
                Expiry::Expired { .. }
            )
        });
        let n_soon = count(&|e| {
            matches!(
                dates::expiry_status(&e.meta.expires_at, today),
                Expiry::Soon { .. }
            )
        });
        let n_novalue = count(&|e| !e.has_secret);

        // Keyboard: Ctrl+F search, Ctrl+N new key, Esc clears the search.
        let search_id = egui::Id::unique("search");
        let (find, new_key, esc) = ui.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::F),
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::N),
                i.key_pressed(egui::Key::Escape),
            )
        });
        if find {
            ui.memory_mut(|m| m.request_focus(search_id));
        }
        if esc && ui.memory(|m| m.has_focus(search_id)) {
            self.search.clear();
        }
        let mut add = new_key;

        // Header: title on the left, Add and search on the right.
        let title = self.t("คีย์ของฉัน", "My keys");
        let add_text = ic(I::PLUS, self.t("เพิ่มคีย์", "Add key"));
        let hint = ic(
            I::MAGNIFYING_GLASS,
            self.t(
                "ค้นหา ชื่อ บริการ ที่ใช้ แท็ก",
                "Search name, service, where used, tags",
            ),
        );
        theme::page_header(ui, title, |ui| {
            add |= theme::primary(ui, true, &add_text)
                .on_hover_text("Ctrl+N")
                .clicked();
            let w = (ui.available_width() - GAP_XL).clamp(160.0, 380.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .id(search_id)
                    .hint_text(hint)
                    .desired_width(w)
                    .margin(Margin::symmetric(10, 8)),
            )
            .on_hover_text("Ctrl+F");
        });
        if add {
            self.edit = EditState::default();
            self.screen = Screen::Edit;
            return;
        }

        // Summary tiles double as quick filters.
        ui.horizontal(|ui| {
            let tiles = [
                (
                    Quick::All,
                    ic(I::KEY, self.t("ทั้งหมด", "All")),
                    self.entries.len(),
                    ACCENT,
                ),
                (
                    Quick::Expired,
                    ic(I::WARNING, self.t("หมดอายุแล้ว", "Expired")),
                    n_expired,
                    DANGER,
                ),
                (
                    Quick::Soon,
                    ic(
                        I::HOURGLASS_MEDIUM,
                        self.t("ใกล้หมดอายุ (30 วัน)", "Expiring in 30 days"),
                    ),
                    n_soon,
                    WARN,
                ),
                (
                    Quick::NoValue,
                    ic(I::KEYHOLE, self.t("ยังไม่ใส่ค่า", "No value yet")),
                    n_novalue,
                    VIOLET,
                ),
            ];
            let gap = ui.spacing().item_spacing.x;
            let w = ((ui.available_width() - 3.0 * gap) / 4.0).max(90.0);
            for (q, label, n, color) in tiles {
                if stat_tile(ui, w, &label, n, color, self.quick == q) {
                    self.quick = if self.quick == q { Quick::All } else { q };
                }
            }
        });
        ui.add_space(GAP_L);

        // Active filter chips.
        if !self.filter_service.is_empty() || !self.filter_tag.is_empty() {
            ui.horizontal(|ui| {
                theme::hint(ui, self.t("กรองอยู่:", "Filtered by:"));
                if !self.filter_service.is_empty()
                    && theme::secondary(ui, true, &format!("{}  {}", self.filter_service, I::X))
                        .on_hover_text(self.t("เอาตัวกรองออก", "Remove filter"))
                        .clicked()
                {
                    self.filter_service.clear();
                }
                if !self.filter_tag.is_empty()
                    && theme::secondary(ui, true, &format!("#{}  {}", self.filter_tag, I::X))
                        .on_hover_text(self.t("เอาตัวกรองออก", "Remove filter"))
                        .clicked()
                {
                    self.filter_tag.clear();
                }
            });
            ui.add_space(GAP);
        }

        if self.entries.is_empty() {
            self.empty_state(ui);
            return;
        }

        let visible: Vec<Entry> = self
            .entries
            .iter()
            .filter(|e| e.meta.matches(&self.search))
            .filter(|e| self.filter_service.is_empty() || e.meta.service == self.filter_service)
            .filter(|e| {
                self.filter_tag.is_empty() || e.meta.tag_list().any(|t| t == self.filter_tag)
            })
            .filter(|e| match self.quick {
                Quick::All => true,
                Quick::Expired => matches!(
                    dates::expiry_status(&e.meta.expires_at, today),
                    Expiry::Expired { .. }
                ),
                Quick::Soon => matches!(
                    dates::expiry_status(&e.meta.expires_at, today),
                    Expiry::Soon { .. }
                ),
                Quick::NoValue => !e.has_secret,
            })
            .cloned()
            .collect();

        if visible.is_empty() {
            ui.add_space(48.0);
            let mut clear = false;
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(I::MAGNIFYING_GLASS).size(32.0).color(MUTED));
                ui.add_space(GAP);
                ui.label(
                    RichText::new(self.t("ไม่พบคีย์ที่ตรงกับการค้นหา", "No keys match"))
                        .size(theme::SIZE_SECTION)
                        .strong(),
                );
                theme::hint(
                    ui,
                    self.t(
                        "ลองคำค้นอื่น หรือล้างตัวกรองทั้งหมด",
                        "Try other words, or clear the search and filters.",
                    ),
                );
                ui.add_space(GAP_L);
                clear = theme::secondary(
                    ui,
                    true,
                    &ic(
                        I::X,
                        self.t("ล้างการค้นหาและตัวกรอง", "Clear search and filters"),
                    ),
                )
                .clicked();
            });
            if clear {
                self.search.clear();
                self.filter_service.clear();
                self.filter_tag.clear();
                self.quick = Quick::All;
            }
            return;
        }

        let mut any_held = false;
        let mut action = None;
        egui::ScrollArea::vertical()
            .id_salt("list_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Keep cards clear of the scroll bar.
                ui.set_max_width(ui.available_width() - 14.0);
                for e in &visible {
                    let (held, a) = self.ui_row(ui, e, today);
                    any_held |= held;
                    if a.is_some() {
                        action = a;
                    }
                    ui.add_space(10.0);
                }
            });
        if !any_held {
            // Released the Reveal button: forget the value right away.
            self.revealed = None;
        }
        match action {
            Some(RowAction::Copy(id)) => self.copy_secret(id),
            Some(RowAction::Open(url)) => self.open_url(&url),
            Some(RowAction::Edit(e)) => self.start_edit(&e),
            Some(RowAction::Delete(id)) => self.confirm_delete = Some(id),
            None => {}
        }
    }

    fn empty_state(&mut self, ui: &mut egui::Ui) {
        // A centered card; both actions the same size, centered as a pair.
        let card_w = 520.0_f32.min(ui.available_width() - 32.0);
        ui.add_space(((ui.available_height() - 330.0) * 0.4).max(24.0));
        let (mut add, mut import) = (false, false);
        let title = self.t("ยังไม่มีคีย์", "No keys yet");
        let body = self.t(
            "เพิ่มคีย์ทีละตัว หรือนำเข้ารายละเอียดจากไฟล์ JSON (ไม่มีค่าลับ) แล้วค่อยวางค่าทีหลัง",
            "Add keys one by one, or import their details from a JSON file (no values) and paste each value later.",
        );
        let add_text = ic(I::PLUS, self.t("เพิ่มคีย์", "Add key"));
        let import_text = ic(I::DOWNLOAD_SIMPLE, self.t("นำเข้า JSON", "Import JSON"));
        ui.vertical_centered(|ui| {
            egui::Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(18)
                .inner_margin(Margin::same(32))
                .show(ui, |ui| {
                    let inner = card_w - 64.0;
                    ui.set_width(inner);
                    ui.vertical_centered(|ui| {
                        logo(ui, 76.0);
                        ui.add_space(16.0);
                        ui.label(RichText::new(title).size(22.0).strong());
                        ui.add_space(6.0);
                        ui.label(RichText::new(body).color(WEAK));
                        ui.add_space(24.0);
                        let gap = 12.0;
                        let bw = ((inner - gap) / 2.0).min(190.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(bw * 2.0 + gap, theme::CONTROL_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = gap;
                                add = ui
                                    .add_sized(
                                        [bw, theme::CONTROL_H],
                                        egui::Button::new(
                                            RichText::new(&add_text).color(Color32::WHITE).strong(),
                                        )
                                        .fill(ACCENT)
                                        .corner_radius(8),
                                    )
                                    .clicked();
                                import = ui
                                    .add_sized(
                                        [bw, theme::CONTROL_H],
                                        egui::Button::new(&import_text)
                                            .fill(theme::RAISED)
                                            .stroke(Stroke::new(1.0, BORDER))
                                            .corner_radius(8),
                                    )
                                    .clicked();
                            },
                        );
                    });
                });
        });
        if add {
            self.edit = EditState::default();
            self.screen = Screen::Edit;
        }
        if import {
            self.import_details();
        }
    }

    /// One key card. Returns (reveal held, requested action).
    fn ui_row(&mut self, ui: &mut egui::Ui, e: &Entry, today: i64) -> (bool, Option<RowAction>) {
        let mut held = false;
        let mut action = None;
        let expiry = dates::expiry_status(&e.meta.expires_at, today);
        let stripe = match expiry {
            Expiry::Expired { .. } => DANGER,
            Expiry::Soon { .. } => WARN,
            _ if !e.has_secret => VIOLET,
            _ => OK,
        };
        let thai = self.settings.thai;
        let t = |th: &'static str, en: &'static str| if thai { th } else { en };

        let resp = theme::card()
            .inner_margin(Margin {
                left: 22,
                right: 16,
                top: 16,
                bottom: 16,
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                // Line 1: name, kind, service, badges.
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&e.meta.name).size(17.0).strong());
                    let (th, en) = e.meta.kind.label();
                    theme::pill(ui, if thai { th } else { en }, WEAK, theme::soft(MUTED));
                    if !e.meta.service.is_empty() {
                        ui.label(RichText::new(&e.meta.service).color(WEAK));
                    }
                    match expiry {
                        Expiry::Expired { days_ago } => theme::pill(
                            ui,
                            &format!(
                                "{} {} {days_ago} {}",
                                I::WARNING,
                                t("หมดอายุแล้ว", "Expired"),
                                t("วัน", "days ago")
                            ),
                            DANGER,
                            theme::soft(DANGER),
                        ),
                        Expiry::Soon { days_left } => theme::pill(
                            ui,
                            &format!(
                                "{} {} {days_left} {}",
                                I::HOURGLASS_MEDIUM,
                                t("หมดอายุใน", "Expires in"),
                                t("วัน", "days")
                            ),
                            WARN,
                            theme::soft(WARN),
                        ),
                        Expiry::Ok { .. } => theme::pill(
                            ui,
                            &format!(
                                "{} {} {}",
                                I::CLOCK,
                                t("หมดอายุ", "Expires"),
                                e.meta.expires_at
                            ),
                            WEAK,
                            theme::soft(MUTED),
                        ),
                        Expiry::Invalid => theme::pill(
                            ui,
                            t("วันหมดอายุผิดรูปแบบ", "Bad expiry date"),
                            DANGER,
                            theme::soft(DANGER),
                        ),
                        Expiry::None => {}
                    }
                    if !e.has_secret {
                        theme::pill(
                            ui,
                            &ic(I::KEYHOLE, t("ยังไม่ใส่ค่า", "No value yet")),
                            VIOLET,
                            theme::soft(VIOLET),
                        );
                    }
                    if e.attachment_count > 0 {
                        theme::pill(
                            ui,
                            &format!("{} {}", I::PAPERCLIP, e.attachment_count),
                            WEAK,
                            theme::soft(MUTED),
                        );
                    }
                });
                // Line 2: where used, scopes.
                if !e.meta.used_in.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(t("ใช้ที่", "Used in")).color(WEAK).size(13.0));
                        ui.label(RichText::new(&e.meta.used_in).monospace().size(13.0));
                    });
                }
                if !e.meta.scopes.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(t("สิทธิ์", "Scopes")).color(WEAK).size(13.0));
                        ui.label(RichText::new(&e.meta.scopes).size(13.0));
                    });
                }
                ui.add_space(GAP);
                // Line 3: value actions and links on the left, edit and delete on the right.
                // On a narrow card the link buttons shrink to icons (with tooltips) so the
                // row never runs past the card edge.
                let compact = ui.available_width() < 640.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let just_copied = self
                        .copied
                        .is_some_and(|(id, at)| id == e.id && at.elapsed() < COPIED_FOR);
                    let copy_label = if just_copied {
                        ic(I::CHECK, t("คัดลอกแล้ว", "Copied"))
                    } else {
                        ic(I::COPY, t("คัดลอก", "Copy"))
                    };
                    if just_copied {
                        ui.ctx().request_repaint_after(Duration::from_millis(100));
                    }
                    if theme::primary(ui, e.has_secret, &copy_label)
                        .on_disabled_hover_text(t(
                            "ยังไม่ได้ใส่ค่า กดแก้ไขเพื่อวางค่า",
                            "No value yet. Edit the key to paste one.",
                        ))
                        .clicked()
                    {
                        action = Some(RowAction::Copy(e.id));
                    }
                    let reveal = theme::button(
                        ui,
                        theme::Style::Secondary,
                        e.has_secret,
                        &ic(I::EYE, t("กดค้างเพื่อดู", "Hold to reveal")),
                        egui::Sense::click_and_drag(),
                    );
                    if reveal.is_pointer_button_down_on() {
                        held = true;
                        if self.revealed.as_ref().map(|(id, _)| *id) != Some(e.id) {
                            match self.vault.as_ref().map(|v| v.reveal_secret(e.id)) {
                                Some(Ok(Some(s))) => self.revealed = Some((e.id, s)),
                                Some(Ok(None)) | None => {}
                                Some(Err(err)) => {
                                    self.status =
                                        Some((Status::Err(err.to_string()), Instant::now()))
                                }
                            }
                        }
                    }
                    // Links appear only when the key has them, instead of greyed-out buttons.
                    let mut link = |ui: &mut egui::Ui, icon: &str, label: &str, url: &str| {
                        if url.is_empty() {
                            return;
                        }
                        let tip = format!("{label}\n{url}");
                        let r = if compact {
                            theme::icon_button(ui, icon, &tip, ACCENT)
                        } else {
                            theme::secondary(ui, true, &ic(icon, label)).on_hover_text(url)
                        };
                        if r.clicked() {
                            action = Some(RowAction::Open(url.to_owned()));
                        }
                    };
                    link(
                        ui,
                        I::ARROW_SQUARE_OUT,
                        t("ขอคีย์ใหม่", "Get new key"),
                        &e.meta.request_url,
                    );
                    link(ui, I::WRENCH, t("หน้าจัดการ", "Manage"), &e.meta.manage_url);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::icon_button(ui, I::TRASH, t("ลบคีย์", "Delete key"), DANGER)
                            .clicked()
                        {
                            action = Some(RowAction::Delete(e.id));
                        }
                        if theme::icon_button(ui, I::PENCIL_SIMPLE, t("แก้ไข", "Edit"), ACCENT)
                            .clicked()
                        {
                            action = Some(RowAction::Edit(Box::new(e.clone())));
                        }
                    });
                });
                if held
                    && let Some((id, s)) = &self.revealed
                    && *id == e.id
                {
                    ui.add_space(4.0);
                    egui::Frame::new()
                        .fill(theme::INPUT)
                        .stroke(Stroke::new(1.0, ACCENT))
                        .corner_radius(8)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.add(
                                egui::Label::new(RichText::new(s.expose_secret()).monospace())
                                    .wrap()
                                    .selectable(false),
                            );
                        });
                }
            });
        // Status stripe on the left edge of the card.
        let r = resp.response.rect;
        ui.painter().rect_filled(
            egui::Rect::from_min_size(
                r.min + Vec2::new(1.0, 10.0),
                Vec2::new(4.0, r.height() - 20.0),
            ),
            2.0,
            stripe,
        );
        (held, action)
    }

    fn ui_screen(&mut self, ui: &mut egui::Ui) {
        match self.screen {
            Screen::Create => self.ui_create(ui),
            Screen::Unlock => self.ui_unlock(ui),
            Screen::List => theme::column(ui, CONTENT_MAX, |ui| self.ui_list(ui)),
            Screen::Edit => theme::column(ui, CONTENT_MAX, |ui| self.ui_edit(ui)),
            Screen::Settings => theme::column(ui, CONTENT_MAX, |ui| self.ui_settings(ui)),
        }
    }

    fn copy_secret(&mut self, id: i64) {
        if self.vault.as_ref().is_some_and(|v| v.is_tampered()) {
            return self.err(self.t(
                "ยังคัดลอกไม่ได้: ตรวจคำเตือนด้านบนก่อน",
                "Copy is blocked until you review the warning above",
            ));
        }
        let r = self.vault.as_ref().map(|v| v.reveal_secret(id));
        match r {
            Some(Ok(Some(s))) => {
                let secs = self.settings.clipboard_seconds;
                if self
                    .clip
                    .copy_secret(s, Duration::from_secs(u64::from(secs)))
                {
                    self.cue(Sound::Copy);
                    self.copied = Some((id, Instant::now()));
                    self.ok(format!(
                        "{} {secs} {}",
                        self.t("คัดลอกแล้ว จะล้างคลิปบอร์ดใน", "Copied. Clipboard clears in"),
                        self.t("วินาที", "s")
                    ));
                } else {
                    self.err(self.t("ใช้คลิปบอร์ดไม่ได้", "Clipboard unavailable"));
                }
            }
            Some(Ok(None)) => self.err(self.t("ยังไม่ได้ใส่ค่า", "No value yet")),
            Some(Err(e)) => self.err(e),
            None => {}
        }
    }

    /// The only outgoing action: hand an http(s) link to the default browser.
    fn open_url(&mut self, url: &str) {
        let u = url.trim();
        let lower = u.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return self.err(self.t(
                "เปิดได้เฉพาะลิงก์ http/https",
                "Only http/https links can be opened",
            ));
        }
        if let Err(e) = webbrowser::open(u) {
            self.err(e);
        }
    }

    fn start_edit(&mut self, e: &Entry) {
        let attachments = self
            .vault
            .as_ref()
            .and_then(|v| v.list_attachments(e.id).ok())
            .unwrap_or_default();
        self.edit = EditState {
            id: Some(e.id),
            meta: e.meta.clone(),
            has_secret: e.has_secret,
            attachments,
            ..Default::default()
        };
        self.screen = Screen::Edit;
    }

    // ------------------------------------------------------------------ edit

    fn ui_edit(&mut self, ui: &mut egui::Ui) {
        let thai = self.settings.thai;
        let t = |th: &'static str, en: &'static str| if thai { th } else { en };
        // Field checks shown next to the fields, and Save stays off until they pass.
        let name_missing = self.edit.meta.name.trim().is_empty();
        let ed = self.edit.meta.expires_at.trim();
        let bad_date = !ed.is_empty() && dates::parse_ymd(ed).is_none();
        let bad_url = |u: &str| {
            let l = u.trim().to_ascii_lowercase();
            !l.is_empty() && !(l.starts_with("https://") || l.starts_with("http://"))
        };
        let bad_request = bad_url(&self.edit.meta.request_url);
        let bad_manage = bad_url(&self.edit.meta.manage_url);
        let valid = !name_missing && !bad_date && !bad_request && !bad_manage;

        let modal_open = self.confirm_delete.is_some() || self.confirm_import_backup.is_some();
        let (mut save, mut cancel) = ui.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::S),
                !modal_open && i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
            )
        });
        save &= valid;

        let title = if self.edit.id.is_some() {
            t("แก้ไขคีย์", "Edit key")
        } else {
            t("เพิ่มคีย์ใหม่", "Add a key")
        };
        theme::page_header(ui, title, |ui| {
            save |= theme::primary(ui, valid, &ic(I::FLOPPY_DISK, t("บันทึก", "Save")))
                .on_hover_text("Ctrl+S")
                .on_disabled_hover_text(t(
                    "แก้ช่องที่มีข้อความสีแดงก่อน",
                    "Fix the fields marked in red first",
                ))
                .clicked();
            cancel |= theme::secondary(ui, true, t("ยกเลิก", "Cancel"))
                .on_hover_text("Esc")
                .clicked();
        });

        let mut known_tags: Vec<String> = Vec::new();
        for e in &self.entries {
            for tag in e.meta.tag_list() {
                if !known_tags.iter().any(|k| k == tag) {
                    known_tags.push(tag.to_owned());
                }
            }
        }
        known_tags.sort_by_key(|s| s.to_lowercase());
        known_tags.truncate(16);

        egui::ScrollArea::vertical().id_salt("edit_scroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(ui.available_width() - 14.0);
            theme::section(ui, &ic(I::NOTE_PENCIL, t("รายละเอียด", "Details")), t(
                "ทุกช่องถูกเข้ารหัสก่อนบันทึก",
                "Every field is encrypted before it is saved.",
            ), |ui| {
                let m = &mut self.edit.meta;
                // Row 1: service (type it or pick a known one) and kind.
                ui.columns(2, |c| {
                    theme::label(&mut c[0], t("บริการ", "Service"));
                    c[0].horizontal(|ui| {
                        let w = ui.available_width() - theme::CONTROL_H - ui.spacing().item_spacing.x;
                        ui.add(egui::TextEdit::singleline(&mut m.service).hint_text("GitHub").desired_width(w).margin(Margin::symmetric(10, 8)));
                        let btn = theme::icon_button(ui, I::LIST_MAGNIFYING_GLASS, t("เลือกบริการที่รู้จัก (กรอกลิงก์ให้อัตโนมัติ)", "Pick a known service (fills in the links)"), ACCENT);
                        egui::Popup::from_toggle_button_response(&btn)
                            .close_behavior(egui::PopupCloseBehavior::CloseOnClick)
                            .show(|ui| {
                                ui.set_min_width(220.0);
                                egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                                    for p in presets::PRESETS {
                                        if ui.selectable_label(m.service == p.service, p.service).clicked() {
                                            apply_preset(m, p);
                                        }
                                    }
                                });
                            });
                    });
                    // A typed service we know, with details still empty: offer to fill them.
                    if let Some(p) = presets::find(&m.service)
                        && preset_would_fill(m, p)
                        && datepick::chip(&mut c[0], &format!("{}  {} {}", I::MAGIC_WAND, t("กรอกลิงก์และชื่อของ", "Fill in links and name for"), p.service), false).clicked()
                    {
                        apply_preset(m, p);
                    }
                    theme::label(&mut c[1], t("ชนิด", "Kind"));
                    let w = c[1].available_width();
                    let names: Vec<String> = Kind::ALL
                        .iter()
                        .map(|k| (if thai { k.label().0 } else { k.label().1 }).to_string())
                        .collect();
                    let cur = Kind::ALL.iter().position(|k| *k == m.kind).unwrap_or(0);
                    if let Some(i) = theme::dropdown(&mut c[1], "kind", w, cur, &names) {
                        m.kind = Kind::ALL[i];
                    }
                });
                ui.add_space(GAP_S);
                // Row 2: name and expiry date.
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("ชื่อ *", "Name *"), egui::TextEdit::singleline(&mut m.name).hint_text("GITHUB_TOKEN"));
                    if name_missing {
                        theme::note(&mut c[0], t("ต้องใส่ชื่อ (เลือกบริการด้านบนเพื่อเติมให้อัตโนมัติ)", "Required (pick a service above to fill it in)"), WARN);
                    }
                    theme::label(&mut c[1], t("วันหมดอายุ", "Expires"));
                    datepick::date_field(&mut c[1], "expires", &mut m.expires_at, thai);
                    if bad_date {
                        theme::note(&mut c[1], t("ใช้รูปแบบ ปี-เดือน-วัน เช่น 2027-12-31", "Use year-month-day, e.g. 2027-12-31"), DANGER);
                    }
                });
                ui.add_space(GAP_S);
                theme::field(ui, t("ใช้ที่ไหน", "Where it is used"), egui::TextEdit::singleline(&mut m.used_in).hint_text("owner/repo → secret NAME"));
                ui.add_space(GAP_S);
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("ลิงก์ขอคีย์ใหม่", "Link to get a new key"), egui::TextEdit::singleline(&mut m.request_url).hint_text("https://"));
                    if bad_request {
                        theme::note(&mut c[0], t("ต้องขึ้นต้นด้วย https://", "Must start with https://"), DANGER);
                    }
                    theme::field(&mut c[1], t("ลิงก์หน้าจัดการ", "Link to manage it"), egui::TextEdit::singleline(&mut m.manage_url).hint_text("https://"));
                    if bad_manage {
                        theme::note(&mut c[1], t("ต้องขึ้นต้นด้วย https://", "Must start with https://"), DANGER);
                    }
                });
                ui.add_space(GAP_S);
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("สิทธิ์ (scopes)", "Scopes"), egui::TextEdit::singleline(&mut m.scopes).hint_text("repo, read:packages"));
                    theme::field(&mut c[1], t("แท็ก (คั่นด้วยจุลภาค)", "Tags (comma separated)"), egui::TextEdit::singleline(&mut m.tags).hint_text("release, github"));
                    // Tags already used on other keys: click to add or remove.
                    if !known_tags.is_empty() {
                        c[1].horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                            for tag in &known_tags {
                                let on = m.tag_list().any(|x| x == tag);
                                if datepick::chip(ui, &format!("#{tag}"), on).clicked() {
                                    toggle_tag(&mut m.tags, tag);
                                }
                            }
                        });
                    }
                });
                ui.add_space(GAP_S);
                theme::field(ui, t("บันทึกช่วยจำ", "Notes"), egui::TextEdit::multiline(&mut m.notes).desired_rows(4));
            });

            let secret_note = if self.edit.has_secret {
                t(
                    "มีค่าเก็บไว้แล้ว วางค่าใหม่เพื่อแทนที่ หรือเว้นว่างไว้เพื่อใช้ค่าเดิม",
                    "A value is stored. Paste a new one to replace it, or leave this empty to keep it.",
                )
            } else {
                t(
                    "วางค่าของคีย์ ระบบจะเข้ารหัสก่อนบันทึก",
                    "Paste the key's value. It is encrypted before it is saved.",
                )
            };
            theme::section(ui, &ic(I::LOCK, t("ค่าลับ", "Secret value")), secret_note, |ui| {
                if self.edit.has_secret {
                    ui.checkbox(&mut self.edit.clear_secret, t("ลบค่าที่เก็บไว้", "Remove the stored value"));
                }
                ui.add(
                    egui::TextEdit::multiline(&mut *self.edit.new_secret)
                        .password(!self.edit.show_typing)
                        .hint_text(t("วางค่าที่นี่", "Paste the value here"))
                        .desired_width(f32::INFINITY)
                        .desired_rows(3)
                        .margin(Margin::symmetric(10, 8))
                        .font(egui::TextStyle::Monospace),
                );
                // Recognise the pasted value (in memory only) and offer to fill the details.
                match presets::guess(&self.edit.new_secret) {
                    Some(presets::Guess::Service(p)) if self.edit.meta.service != p.service || preset_would_fill(&self.edit.meta, p) => {
                        ui.add_space(GAP_S);
                        theme::callout(ui, ACCENT, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(I::MAGIC_WAND).color(ACCENT));
                                ui.label(format!("{} {}", t("ดูเหมือนเป็นคีย์ของ", "This looks like a key for"), p.service));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if theme::secondary(ui, true, &format!("{} {}", t("ใช้รายละเอียดของ", "Use details for"), p.service)).clicked() {
                                        apply_preset(&mut self.edit.meta, p);
                                    }
                                });
                            });
                        });
                    }
                    Some(presets::Guess::PrivateKey) if self.edit.meta.kind != Kind::PrivateKey => {
                        ui.add_space(GAP_S);
                        theme::callout(ui, ACCENT, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(I::MAGIC_WAND).color(ACCENT));
                                ui.label(t("ดูเหมือนเป็น private key", "This looks like a private key"));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if theme::secondary(ui, true, t("ตั้งชนิดเป็นคีย์ส่วนตัว", "Set kind to private key")).clicked() {
                                        self.edit.meta.kind = Kind::PrivateKey;
                                    }
                                });
                            });
                        });
                    }
                    _ => {}
                }
                ui.add_space(GAP_S);
                ui.horizontal(|ui| {
                    if theme::secondary(ui, true, &ic(I::CLIPBOARD_TEXT, t("วางจากคลิปบอร์ด", "Paste from clipboard"))).clicked()
                        && let Some(text) = self.clip.read_text()
                    {
                        self.edit.new_secret = text;
                    }
                    ui.add_space(GAP);
                    ui.checkbox(&mut self.edit.show_typing, t("แสดงค่าที่พิมพ์", "Show what I type"));
                });
            });

            let mut remove_att = None;
            let mut save_att = None;
            let mut drop_pending = None;
            let mut pick = false;
            theme::section(ui, &ic(I::PAPERCLIP, t("ไฟล์แนบ", "Attachments")), t(
                "เข้ารหัสเก็บไว้ เช่น ไฟล์ .key หรือ private key ที่ export ออกมา (ไม่เกิน 10 MB)",
                "Stored encrypted. For example a .key file or an exported private key (up to 10 MB).",
            ), |ui| {
                let row = |ui: &mut egui::Ui, name: &str, detail: &str, detail_color: Color32, add: &mut dyn FnMut(&mut egui::Ui)| {
                    egui::Frame::new()
                        .fill(theme::INPUT)
                        .stroke(Stroke::new(1.0, BORDER))
                        .corner_radius(8)
                        .inner_margin(Margin::symmetric(12, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(I::FILE).color(WEAK));
                                ui.label(name);
                                ui.label(RichText::new(detail).color(detail_color).size(theme::SIZE_SMALL));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| add(ui));
                            });
                        });
                };
                for a in &self.edit.attachments {
                    row(ui, &a.name, &human_size(a.size), WEAK, &mut |ui| {
                        if theme::icon_button(ui, I::TRASH, t("ลบไฟล์แนบ", "Remove attachment"), DANGER).clicked() {
                            remove_att = Some(a.id);
                        }
                        if theme::icon_button(ui, I::DOWNLOAD_SIMPLE, t("บันทึกออกเป็นไฟล์ (ไม่เข้ารหัส)", "Save a copy (not encrypted)"), ACCENT).clicked() {
                            save_att = Some(a.clone());
                        }
                    });
                }
                for (i, (name, data)) in self.edit.pending_files.iter().enumerate() {
                    let detail = format!("{} · {}", human_size(data.len() as i64), t("ยังไม่บันทึก", "not saved yet"));
                    row(ui, name, &detail, WARN, &mut |ui| {
                        if theme::icon_button(ui, I::TRASH, t("เอาออก", "Remove"), DANGER).clicked() {
                            drop_pending = Some(i);
                        }
                    });
                }
                if self.edit.attachments.is_empty() && self.edit.pending_files.is_empty() {
                    theme::hint(ui, t("ยังไม่มีไฟล์แนบ", "No attachments yet."));
                }
                ui.add_space(GAP_S);
                pick = theme::secondary(ui, true, &ic(I::PLUS, t("แนบไฟล์…", "Attach a file…"))).clicked();
            });
            if let Some(i) = drop_pending {
                self.edit.pending_files.remove(i);
            }
            if pick {
                self.pick_attachment();
            }
            if let Some(id) = remove_att
                && let Some(v) = self.vault.as_mut()
            {
                match v.delete_attachment(id) {
                    Ok(()) => self.edit.attachments.retain(|a| a.id != id),
                    Err(e) => self.status = Some((Status::Err(e.to_string()), Instant::now())),
                }
            }
            if let Some(a) = save_att {
                self.save_attachment(&a);
            }

            ui.horizontal(|ui| {
                save |= theme::primary(ui, valid, &ic(I::FLOPPY_DISK, t("บันทึก", "Save"))).clicked();
                cancel |= theme::secondary(ui, true, t("ยกเลิก", "Cancel")).clicked();
            });
            ui.add_space(GAP_XL);
        });
        if save {
            self.save_edit();
        } else if cancel {
            self.edit = EditState::default();
            self.screen = Screen::List;
        }
    }

    fn pick_attachment(&mut self) {
        let Some(path) = rfd::FileDialog::new().pick_file() else {
            return;
        };
        match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX_ATTACHMENT => {
                return self.err(self.t("ไฟล์ใหญ่เกิน 10 MB", "File is larger than 10 MB"));
            }
            Err(e) => return self.err(e),
            _ => {}
        }
        let data = match std::fs::read(&path) {
            Ok(d) => Zeroizing::new(d),
            Err(e) => return self.err(e),
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match (self.edit.id, self.vault.as_mut()) {
            (Some(id), Some(v)) => match v.add_attachment(id, &name, &data) {
                Ok(_) => {
                    self.edit.attachments = v.list_attachments(id).unwrap_or_default();
                    self.ok(self.t(
                        "แนบไฟล์แล้ว (ไฟล์ต้นฉบับยังอยู่ที่เดิม ลบเองถ้าไม่ต้องการ)",
                        "Attached (the original file is still on disk; delete it yourself if you want)",
                    ));
                }
                Err(e) => self.err(e),
            },
            _ => self.edit.pending_files.push((name, data)),
        }
    }

    fn save_attachment(&mut self, a: &AttachmentInfo) {
        let Some(path) = rfd::FileDialog::new().set_file_name(&a.name).save_file() else {
            return;
        };
        let r = self.vault.as_ref().map(|v| v.read_attachment(a.id));
        match r {
            Some(Ok(data)) => match std::fs::write(&path, &data[..]) {
                Ok(()) => self.ok(format!(
                    "{} {}",
                    self.t("บันทึกแล้ว (ไม่เข้ารหัส):", "Saved (not encrypted):"),
                    path.display()
                )),
                Err(e) => self.err(e),
            },
            Some(Err(e)) => self.err(e),
            None => {}
        }
    }

    fn save_edit(&mut self) {
        if self.edit.meta.name.trim().is_empty() {
            return self.err(self.t("ต้องใส่ชื่อ", "Name is required"));
        }
        let ed = &self.edit.meta.expires_at;
        if !ed.trim().is_empty() && dates::parse_ymd(ed).is_none() {
            return self.err(self.t("วันหมดอายุต้องเป็น YYYY-MM-DD", "Expiry must be YYYY-MM-DD"));
        }
        self.edit.meta.name = self.edit.meta.name.trim().to_string();
        let Some(v) = self.vault.as_mut() else { return };
        let new_secret = (!self.edit.new_secret.is_empty())
            .then(|| SecretString::from(self.edit.new_secret.as_str().to_owned()));
        let result = (|| -> keyvault::Result<()> {
            match self.edit.id {
                Some(id) => {
                    v.update_entry(id, &self.edit.meta)?;
                    if new_secret.is_some() {
                        v.set_secret(id, new_secret.as_ref())?;
                    } else if self.edit.clear_secret {
                        v.set_secret(id, None)?;
                    }
                }
                None => {
                    let id = v.add_entry(&self.edit.meta, new_secret.as_ref())?;
                    for (name, data) in &self.edit.pending_files {
                        v.add_attachment(id, name, data)?;
                    }
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.edit = EditState::default();
                self.screen = Screen::List;
                self.refresh();
                self.cue(Sound::Save);
                self.ok(self.t("บันทึกแล้ว", "Saved"));
            }
            Err(e) => self.err(e),
        }
    }

    // ------------------------------------------------------------------ settings

    fn open_settings(&mut self) {
        self.form = SettingsForm::default();
        self.screen = Screen::Settings;
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        let thai = self.settings.thai;
        let t = |th: &'static str, en: &'static str| if thai { th } else { en };
        theme::page_header(ui, t("ตั้งค่าและสำรองข้อมูล", "Settings & backup"), |_| {});
        let mut new_auto_lock: Option<u32> = None;
        let mut new_clip: Option<u32> = None;
        let mut do_change = false;
        let mut do_export = false;
        let mut do_restore = false;
        let mut do_import_details = false;
        let mut do_export_details = false;
        let (mut do_check, mut do_install, mut do_restart) = (false, false, false);
        let mut do_toggle_auto: Option<bool> = None;
        let mut do_toggle_sounds: Option<bool> = None;
        let mut open_page: Option<String> = None;
        egui::ScrollArea::vertical().id_salt("settings_scroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(ui.available_width() - 14.0);
            let security_note = if cfg!(windows) {
                t(
                    "บันทึกทันทีที่เปลี่ยน และล็อกทันทีเมื่อกด Win+L หรือเครื่องเข้าโหมด sleep",
                    "Saved as soon as you change them. The vault also locks on Win+L and when the computer sleeps.",
                )
            } else {
                t("บันทึกทันทีที่เปลี่ยน", "Saved as soon as you change them.")
            };
            theme::section(ui, &ic(I::SHIELD_CHECK, t("ความปลอดภัย", "Security")), security_note, |ui| {
                let label_w = 240.0_f32.min(ui.available_width() * 0.5);
                let choice_row = |ui: &mut egui::Ui, id: &str, label: &str, current: u32, choices: &[u32], unit: &str| -> Option<u32> {
                    let mut picked = None;
                    ui.horizontal(|ui| {
                        row_label(ui, label_w, label);
                        let mut list: Vec<u32> = choices.to_vec();
                        if !list.contains(&current) {
                            list.push(current);
                            list.sort_unstable();
                        }
                        let names: Vec<String> = list.iter().map(|v| format!("{v} {unit}")).collect();
                        let cur = list.iter().position(|v| *v == current).unwrap_or(0);
                        if let Some(i) = theme::dropdown(ui, id, 160.0, cur, &names)
                            && list[i] != current
                        {
                            picked = Some(list[i]);
                        }
                    });
                    picked
                };
                new_auto_lock = choice_row(ui, "auto_lock", t("ล็อกอัตโนมัติเมื่อไม่ได้ใช้", "Auto-lock when idle"), self.settings.auto_lock_minutes, &AUTO_LOCK_CHOICES, t("นาที", "min"));
                new_clip = choice_row(ui, "clip_secs", t("ล้างคลิปบอร์ดหลังคัดลอก", "Clear clipboard after copy"), self.settings.clipboard_seconds, &CLIPBOARD_CHOICES, t("วินาที", "s"));
                ui.horizontal(|ui| {
                    row_label(ui, label_w, t("เสียงตอบสนอง", "Sound cues"));
                    let mut on = self.settings.sounds;
                    if ui.checkbox(&mut on, t("เสียงสั้น ๆ ตอนคัดลอก ปลดล็อก ล็อก บันทึก และลบ", "Short sounds on copy, unlock, lock, save and delete")).changed() {
                        do_toggle_sounds = Some(on);
                    }
                });
                ui.add_space(GAP);
                theme::hint(ui, t(
                    "ทุกช่องเข้ารหัสเสมอ ทั้งค่าลับ ชื่อ ลิงก์ บันทึก วันหมดอายุ และไฟล์แนบ ถ้ามีคนได้ไฟล์ฐานข้อมูลไปจะรู้แค่ว่ามีคีย์กี่ตัว",
                    "Every field is always encrypted: values, names, links, notes, dates and attachments. Someone with the database file learns only how many keys there are.",
                ));
            });

            theme::section(ui, &ic(I::KEY, t("เปลี่ยนรหัสผ่านหลัก", "Change master password")), t(
                "ข้อมูลทั้งหมดจะถูกเข้ารหัสใหม่ด้วยกุญแจใหม่ รหัสผ่านเก่าใช้ไม่ได้อีก",
                "Everything is re-encrypted under a new key; the old password stops working.",
            ), |ui| {
                let half = ((ui.available_width() - GAP_L) / 2.0).max(160.0);
                ui.allocate_ui(Vec2::new(half, 0.0), |ui| {
                    theme::field(ui, t("รหัสผ่านปัจจุบัน", "Current password"), egui::TextEdit::singleline(&mut *self.form.old_pw).password(true));
                });
                ui.add_space(GAP_S);
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("รหัสผ่านใหม่ (12 ตัวขึ้นไป)", "New password (12+ characters)"), egui::TextEdit::singleline(&mut *self.form.new_pw).password(true));
                    let n = self.form.new_pw.chars().count();
                    if n > 0 && n < MIN_PASSWORD_CHARS {
                        theme::note(&mut c[0], t("สั้นเกินไป ต้อง 12 ตัวขึ้นไป", "Too short: 12 or more"), DANGER);
                    }
                    theme::field(&mut c[1], t("พิมพ์รหัสผ่านใหม่อีกครั้ง", "Repeat the new password"), egui::TextEdit::singleline(&mut *self.form.new_pw2).password(true));
                    if !self.form.new_pw2.is_empty() && *self.form.new_pw != *self.form.new_pw2 {
                        theme::note(&mut c[1], t("ไม่ตรงกับช่องแรก", "Does not match"), DANGER);
                    }
                });
                ui.add_space(GAP);
                let ready = !self.form.old_pw.is_empty()
                    && self.form.new_pw.chars().count() >= MIN_PASSWORD_CHARS
                    && *self.form.new_pw == *self.form.new_pw2;
                do_change = theme::primary(ui, ready, &ic(I::KEY, t("เปลี่ยนรหัสผ่าน", "Change password"))).clicked();
            });

            theme::section(ui, &ic(I::ARCHIVE, t("สำรองข้อมูล", "Backup")), t(
                "ไฟล์สำรองเป็นไฟล์เข้ารหัสไฟล์เดียว ล็อกด้วยรหัสผ่านหลักตอนส่งออก ตอนนำกลับต้องใช้รหัสของไฟล์นั้น และห้องนิรภัยจะยังใช้รหัสผ่านหลักปัจจุบันของคุณ",
                "One encrypted file, locked with the master password at export time. To restore you need that file's password; afterwards the vault keeps your current master password.",
            ), |ui| {
                let half = ((ui.available_width() - GAP_L) / 2.0).max(160.0);
                ui.allocate_ui(Vec2::new(half, 0.0), |ui| {
                    theme::field(ui, t("รหัสผ่านหลักปัจจุบันของคุณ", "Your current master password"), egui::TextEdit::singleline(&mut *self.form.backup_pw).password(true));
                });
                ui.add_space(GAP);
                let has_pw = !self.form.backup_pw.is_empty();
                ui.horizontal(|ui| {
                    do_export = theme::primary(ui, has_pw, &ic(I::UPLOAD_SIMPLE, t("ส่งออกไฟล์สำรอง", "Export backup")))
                        .on_disabled_hover_text(t("ใส่รหัสผ่านหลักก่อน", "Enter the master password first"))
                        .clicked();
                    do_restore = theme::secondary(ui, has_pw, &ic(I::DOWNLOAD_SIMPLE, t("นำกลับจากไฟล์สำรอง…", "Restore from backup…")))
                        .on_disabled_hover_text(t("ใส่รหัสผ่านหลักก่อน", "Enter the master password first"))
                        .clicked();
                });
            });

            theme::section(ui, &ic(I::FILE_TEXT, t("รายละเอียดคีย์ (JSON)", "Key details (JSON)")), t(
                "นำเข้ารายชื่อคีย์ที่คุณมีอยู่ (ไม่มีค่าลับ) แล้วค่อยวางค่าทีละตัว ไฟล์ที่ส่งออกไม่ได้เข้ารหัส",
                "Import a list of keys you already track (no values), then paste each value. Exported files are not encrypted.",
            ), |ui| {
                ui.horizontal(|ui| {
                    do_import_details = theme::secondary(ui, true, &ic(I::DOWNLOAD_SIMPLE, t("นำเข้ารายละเอียด…", "Import details…"))).clicked();
                    do_export_details = theme::secondary(ui, !self.entries.is_empty(), &ic(I::UPLOAD_SIMPLE, t("ส่งออกรายละเอียด…", "Export details…"))).clicked();
                });
            });

            theme::section(ui, &ic(I::CLOUD_ARROW_DOWN, t("อัปเดต", "Updates")), t(
                "ต่อเน็ตเฉพาะตอนตรวจสอบ (ถาม GitHub ว่ามีเวอร์ชันใหม่ไหม ไม่ส่งข้อมูลใด ๆ ออกไป) และติดตั้งเฉพาะไฟล์ที่มีลายเซ็นตรงกับกุญแจในแอป",
                "Goes online only when checking (asks GitHub for the latest release; nothing about your vault is sent), and installs only files signed with the key built into the app.",
            ), |ui| {
                ui.horizontal(|ui| {
                    theme::label(ui, t("เวอร์ชันนี้", "This version"));
                    ui.label(RichText::new(update::CURRENT).strong());
                });
                let mut auto = self.settings.check_updates;
                if ui.checkbox(&mut auto, t("ตรวจสอบตอนเปิดแอป", "Check when the app starts")).changed() {
                    do_toggle_auto = Some(auto);
                }
                ui.add_space(4.0);
                match &self.updater.state {
                    update::State::Idle => {}
                    update::State::Checking => {
                        ui.horizontal(|ui| { ui.spinner(); ui.label(t("กำลังตรวจสอบ…", "Checking…")); });
                    }
                    update::State::UpToDate => {
                        ui.colored_label(OK, ic(I::CHECK_CIRCLE, t("เป็นเวอร์ชันล่าสุดแล้ว", "You have the latest version")));
                    }
                    update::State::Available(r) => {
                        ui.label(RichText::new(format!("{} {}", t("มีเวอร์ชันใหม่:", "New version:"), r.version)).strong().color(ACCENT));
                        if !r.notes.trim().is_empty() {
                            egui::ScrollArea::vertical().id_salt("notes").max_height(140.0).show(ui, |ui| {
                                ui.label(RichText::new(r.notes.as_str()).size(12.5).color(WEAK));
                            });
                        }
                        ui.horizontal(|ui| {
                            do_install = theme::primary(ui, true, &ic(I::DOWNLOAD_SIMPLE, t("ดาวน์โหลดและติดตั้ง", "Download and install"))).clicked();
                            if theme::secondary(ui, true, &ic(I::ARROW_SQUARE_OUT, t("ดูหน้ารีลีส", "Release page"))).clicked() {
                                open_page = Some(r.page.clone());
                            }
                        });
                    }
                    update::State::Downloading(v) => {
                        ui.horizontal(|ui| { ui.spinner(); ui.label(format!("{} {v}…", t("กำลังดาวน์โหลดและตรวจลายเซ็น", "Downloading and checking the signature of"))); });
                    }
                    update::State::Replaced(v) => {
                        ui.colored_label(OK, ic(I::CHECK_CIRCLE, &format!("{} {v}", t("ติดตั้งแล้ว:", "Installed:"))));
                        do_restart = theme::primary(ui, true, &ic(I::ARROWS_CLOCKWISE, t("เปิดแอปใหม่", "Restart now"))).clicked();
                    }
                    update::State::InstallerStarted => {
                        ui.label(t("เปิดตัวติดตั้งแล้ว", "The installer has started."));
                    }
                    update::State::Failed(e) => {
                        ui.colored_label(DANGER, format!("{} {e}", t("อัปเดตไม่สำเร็จ:", "Update failed:")));
                    }
                }
                if !matches!(self.updater.state, update::State::Available(_) | update::State::Replaced(_)) {
                    ui.add_space(GAP_S);
                    do_check = theme::secondary(ui, !self.updater.busy(), &ic(I::ARROWS_CLOCKWISE, t("ตรวจสอบอัปเดต", "Check for updates"))).clicked();
                }
            });
            ui.add_space(GAP);
        });
        if new_auto_lock.is_some() || new_clip.is_some() {
            if let Some(m) = new_auto_lock {
                self.settings.auto_lock_minutes = m;
            }
            if let Some(s) = new_clip {
                self.settings.clipboard_seconds = s;
            }
            self.save_settings();
            self.ok(self.t("บันทึกการตั้งค่าแล้ว", "Settings saved"));
        }
        if do_change {
            self.change_password();
        }
        if do_export {
            self.export_backup();
        }
        if do_restore {
            self.pick_backup();
        }
        if do_import_details {
            self.import_details();
        }
        if do_export_details {
            self.export_details();
        }
        if let Some(on) = do_toggle_sounds {
            self.settings.sounds = on;
            self.save_settings();
            self.cue(Sound::Save);
        }
        if let Some(on) = do_toggle_auto {
            self.settings.check_updates = on;
            self.save_settings();
        }
        if do_check {
            self.updater.check(ui.ctx());
        }
        if do_install {
            self.updater.install(ui.ctx());
        }
        if let Some(url) = open_page {
            let _ = webbrowser::open(&url);
        }
        if do_restart {
            match update::restart() {
                Ok(()) => {
                    let ctx = ui.ctx().clone();
                    self.lock(&ctx);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(e) => self.err(e),
            }
        }
    }

    fn change_password(&mut self) {
        if self.form.new_pw.chars().count() < MIN_PASSWORD_CHARS {
            return self.err(self.t(
                "รหัสใหม่ต้องยาวอย่างน้อย 12 ตัวอักษร (แนะนำเป็นคำหลายคำต่อกัน)",
                "Use at least 12 characters (a few random words work well)",
            ));
        }
        if *self.form.new_pw != *self.form.new_pw2 {
            return self.err(self.t("รหัสใหม่สองช่องไม่ตรงกัน", "The new passwords differ"));
        }
        let Some(v) = self.vault.as_mut() else { return };
        let params = KdfParams::calibrate(KDF_TARGET_MS);
        match v.change_password(
            self.form.old_pw.as_bytes(),
            self.form.new_pw.as_bytes(),
            params,
        ) {
            Ok(()) => {
                self.form.old_pw.zeroize();
                self.form.new_pw.zeroize();
                self.form.new_pw2.zeroize();
                self.ok(self.t("เปลี่ยนรหัสผ่านแล้ว", "Password changed"));
            }
            Err(e) => self.err(e),
        }
    }

    fn export_backup(&mut self) {
        if self.form.backup_pw.is_empty() {
            return self.err(self.t("ใส่รหัสผ่านหลักก่อน", "Enter the master password first"));
        }
        let name = format!(
            "keyvault-{}.kvbackup",
            dates::format_ymd(dates::today_days())
        );
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(&name)
            .add_filter("KeyVault backup", &["kvbackup"])
            .save_file()
        else {
            return;
        };
        let Some(v) = self.vault.as_mut() else { return };
        match v
            .export_backup(self.form.backup_pw.as_bytes())
            .and_then(|b| Ok(std::fs::write(&path, b)?))
        {
            Ok(()) => {
                self.form.backup_pw.zeroize();
                self.ok(format!(
                    "{} {}",
                    self.t("ส่งออกแล้ว:", "Exported:"),
                    path.display()
                ));
            }
            Err(e) => self.err(e),
        }
    }

    fn pick_backup(&mut self) {
        if self.form.backup_pw.is_empty() {
            return self.err(self.t(
                "ใส่รหัสผ่านหลักปัจจุบันของคุณก่อน",
                "Enter your current master password first",
            ));
        }
        let Some(path) = rfd::FileDialog::new()
            .add_filter("KeyVault backup", &["kvbackup"])
            .pick_file()
        else {
            return;
        };
        match std::fs::read(&path) {
            Ok(b) => self.confirm_import_backup = Some(Zeroizing::new(b)),
            Err(e) => self.err(e),
        }
    }

    fn import_backup(&mut self, ctx: &egui::Context, file: &[u8]) {
        let master = Zeroizing::new(self.form.backup_pw.as_bytes().to_vec());
        let backup_pw = Zeroizing::new(self.form.restore_pw.as_bytes().to_vec());
        self.form.restore_pw.zeroize();
        let Some(v) = self.vault.as_mut() else { return };
        match v.import_backup(file, &backup_pw, &master) {
            Ok(()) => {
                self.lock(ctx);
                self.ok(self.t(
                    "นำกลับแล้ว ปลดล็อกด้วยรหัสผ่านหลักปัจจุบันของคุณ",
                    "Restored. Unlock with your current master password.",
                ));
            }
            Err(e) => self.err(e),
        }
    }

    fn import_details(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("JSON", &["json"])
            .pick_file()
        else {
            return;
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return self.err(e),
        };
        let items = match seed::parse_details_json(&text) {
            Ok(i) => i,
            Err(e) => return self.err(e),
        };
        let Some(v) = self.vault.as_mut() else { return };
        match v.import_details(&items) {
            Ok(n) => {
                self.refresh();
                self.screen = Screen::List;
                self.ok(format!(
                    "{} {n} / {} {}",
                    self.t("เพิ่มแล้ว", "Added"),
                    items.len(),
                    self.t(
                        "รายการ (ชื่อซ้ำข้าม) ต่อไปวางค่าลับทีละตัว",
                        "(duplicates skipped). Now paste each value."
                    )
                ));
            }
            Err(e) => self.err(e),
        }
    }

    fn export_details(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("keyvault-details.json")
            .add_filter("JSON", &["json"])
            .save_file()
        else {
            return;
        };
        let items: Vec<EntryMeta> = self.entries.iter().map(|e| e.meta.clone()).collect();
        match std::fs::write(&path, seed::details_to_json(&items)) {
            Ok(()) => self.ok(format!(
                "{} {}",
                self.t(
                    "ส่งออกแล้ว (ไฟล์นี้ไม่ได้เข้ารหัส เก็บให้ดี):",
                    "Exported (this file is NOT encrypted; keep it safe):"
                ),
                path.display()
            )),
            Err(e) => self.err(e),
        }
    }

    // ------------------------------------------------------------------ overlays

    fn toast(&mut self, ctx: &egui::Context) {
        const SHOW_S: f32 = 6.0;
        let Some((s, at)) = &self.status else { return };
        let age = at.elapsed().as_secs_f32();
        if age > SHOW_S {
            self.status = None;
            return;
        }
        // Slide up and fade in; fade out at the end.
        let vis = ease_out((age / TOAST_S).min(1.0)) * ((SHOW_S - age) / TOAST_S).min(1.0);
        if vis < 1.0 {
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(
                Duration::from_secs_f32(SHOW_S - TOAST_S - age).max(Duration::from_millis(16)),
            );
        }
        let (msg, color, icon) = match s {
            Status::Ok(m) => (m.clone(), OK, I::CHECK_CIRCLE),
            Status::Err(m) => (m.clone(), DANGER, I::WARNING_CIRCLE),
        };
        egui::Area::new(egui::Id::unique("toast"))
            .anchor(
                egui::Align2::CENTER_BOTTOM,
                Vec2::new(0.0, -24.0 + (1.0 - vis) * 16.0),
            )
            .order(egui::Order::Foreground)
            .interactable(false)
            .show(ctx, |ui| {
                ui.multiply_opacity(vis);
                egui::Frame::new()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0, color))
                    .corner_radius(10)
                    .inner_margin(Margin::symmetric(16, 10))
                    .shadow(egui::epaint::Shadow {
                        offset: [0, 4],
                        blur: 16,
                        spread: 0,
                        color: Color32::from_black_alpha(120),
                    })
                    .show(ui, |ui| {
                        ui.set_max_width(560.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(icon).color(color).strong());
                            ui.label(msg);
                        });
                    });
            });
    }

    fn modals(&mut self, ctx: &egui::Context) {
        if let Some(id) = self.confirm_delete {
            let name = self
                .entries
                .iter()
                .find(|e| e.id == id)
                .map(|e| e.meta.name.clone())
                .unwrap_or_default();
            let mut choice = None;
            let r = egui::Modal::new(egui::Id::unique("confirm_delete")).show(ctx, |ui| {
                ui.set_width(400.0);
                ui.label(
                    RichText::new(format!("{} \"{name}\"?", self.t("ลบคีย์", "Delete key")))
                        .size(18.0)
                        .strong(),
                );
                ui.add_space(GAP_S);
                theme::hint(
                    ui,
                    self.t(
                        "ค่าลับ รายละเอียด และไฟล์แนบของคีย์นี้จะถูกลบ กู้คืนไม่ได้ ยกเว้นจากไฟล์สำรอง",
                        "Its value, details and attachments are deleted. This cannot be undone, except from a backup.",
                    ),
                );
                ui.add_space(GAP_L);
                dialog_buttons(ui, |ui| {
                    if theme::danger(ui, true, &ic(I::TRASH, self.t("ลบ", "Delete"))).clicked() {
                        choice = Some(true);
                    }
                    if theme::secondary(ui, true, self.t("ยกเลิก", "Cancel")).clicked() {
                        choice = Some(false);
                    }
                });
            });
            if choice.is_none() && r.should_close() {
                choice = Some(false);
            }
            match choice {
                Some(true) => {
                    let r = self.vault.as_mut().map(|v| v.delete_entry(id));
                    match r {
                        Some(Err(e)) => self.err(e),
                        Some(Ok(_)) => self.cue(Sound::Delete),
                        None => {}
                    }
                    self.refresh();
                    self.confirm_delete = None;
                }
                Some(false) => self.confirm_delete = None,
                None => {}
            }
        }
        if self.confirm_import_backup.is_some() {
            let mut action = None;
            let r = egui::Modal::new(egui::Id::unique("confirm_import")).show(ctx, |ui| {
                ui.set_width(440.0);
                ui.label(
                    RichText::new(self.t("นำกลับจากไฟล์สำรอง?", "Restore from backup?"))
                        .size(18.0)
                        .strong(),
                );
                ui.add_space(GAP_S);
                theme::hint(
                    ui,
                    self.t(
                        "ข้อมูลทั้งหมดในห้องนิรภัยนี้จะถูกแทนที่ด้วยข้อมูลในไฟล์สำรอง และยังใช้รหัสผ่านหลักปัจจุบันของคุณ",
                        "Everything in this vault is replaced by the backup's contents. Your current master password stays the same.",
                    ),
                );
                ui.add_space(GAP);
                let label = self.t("รหัสผ่านของไฟล์สำรอง", "The backup file's password");
                theme::field(
                    ui,
                    label,
                    egui::TextEdit::singleline(&mut *self.form.restore_pw).password(true),
                );
                ui.add_space(GAP_L);
                let ready = !self.form.restore_pw.is_empty();
                dialog_buttons(ui, |ui| {
                    if theme::danger(ui, ready, &ic(I::DOWNLOAD_SIMPLE, self.t("แทนที่ด้วยไฟล์สำรอง", "Replace with backup")))
                        .clicked()
                    {
                        action = Some(true);
                    }
                    if theme::secondary(ui, true, self.t("ยกเลิก", "Cancel")).clicked() {
                        action = Some(false);
                    }
                });
            });
            if action.is_none() && r.should_close() {
                action = Some(false);
            }
            match action {
                Some(true) => {
                    if let Some(file) = self.confirm_import_backup.take() {
                        self.import_backup(ctx, &file);
                    }
                }
                Some(false) => self.confirm_import_backup = None,
                None => {}
            }
        }
    }
}

impl eframe::App for KeyVaultApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        theme::auto_zoom(&ctx);

        // Any input counts as activity for the idle timer.
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_activity = Instant::now();
        }
        if self.unlocked() {
            let idle = Duration::from_secs(u64::from(self.settings.auto_lock_minutes) * 60);
            if self.lock_signal.take() || self.last_activity.elapsed() >= idle {
                self.lock(&ctx);
                self.ok(self.t("ล็อกอัตโนมัติแล้ว", "Locked automatically"));
            }
        } else {
            self.lock_signal.take();
        }
        self.clip.tick();
        self.poll_unlock(&ctx);
        self.poll_update(&ctx);
        // Keep timers ticking while idle (cheap: one frame per second).
        ctx.request_repaint_after(Duration::from_secs(1));

        if let Some(msg) = self.open_error.clone() {
            let mut move_aside = false;
            let thai = self.settings.thai;
            let t = |th: &'static str, en: &'static str| if thai { th } else { en };
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(theme::BG).inner_margin(Margin::same(32)))
                .show(ui, |ui| {
                    theme::column(ui, 640.0, |ui| {
                        ui.add_space(GAP_XL);
                        theme::card().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(ic(I::WARNING, t("เปิดไฟล์ห้องนิรภัยไม่ได้", "Cannot open the vault file"))).size(18.0).strong().color(DANGER));
                            ui.add_space(GAP);
                            ui.label(RichText::new(msg).color(WEAK));
                            if self.old_format {
                                ui.add_space(GAP_L);
                                ui.label(t(
                                    "ไฟล์นี้มาจากรุ่นทดสอบก่อนหน้า ย้ายไฟล์เดิมไปเก็บไว้ (ไม่ลบ) แล้วสร้างห้องนิรภัยใหม่ได้",
                                    "This file comes from an earlier test build. You can move it aside (it is kept, not deleted) and create a new vault.",
                                ));
                                ui.add_space(GAP);
                                move_aside = theme::primary(ui, true, &ic(I::ARCHIVE, t("ย้ายไฟล์เดิมไปเก็บและเริ่มใหม่", "Move the old file aside and start fresh"))).clicked();
                            }
                        });
                    });
                });
            if move_aside {
                let stamp = keyvault::dates::now_unix();
                let mut aside = self.db_path.clone().into_os_string();
                aside.push(format!(".old-{stamp}"));
                match std::fs::rename(&self.db_path, &aside)
                    .map_err(Error::from)
                    .and_then(|()| Vault::open(&self.db_path))
                {
                    Ok(v) => {
                        self.vault = Some(v);
                        self.open_error = None;
                        self.old_format = false;
                        self.screen = Screen::Create;
                        let msg = format!(
                            "{} {}",
                            self.t("ย้ายไฟล์เดิมไปที่", "Old file moved to"),
                            std::path::Path::new(&aside).display()
                        );
                        self.ok(msg);
                    }
                    Err(e) => self.err(e),
                }
            }
            self.toast(&ctx);
            return;
        }

        if self.unlocked() {
            egui::Panel::left("sidebar")
                .exact_size(if ctx.content_rect().width() < 1100.0 {
                    SIDEBAR_NARROW
                } else {
                    SIDEBAR_WIDTH
                })
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(theme::SIDEBAR)
                        .inner_margin(Margin::same(16))
                        .stroke(Stroke::new(1.0, BORDER)),
                )
                .show(ui, |ui| self.ui_sidebar(ui));
        }
        if self.unlocked()
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::L))
        {
            self.lock(&ctx);
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(Margin {
                left: 32,
                right: 18,
                top: 24,
                bottom: 0,
            }))
            .show(ui, |ui| {
                // Each new screen fades in and rises a few pixels.
                if self.shown.0 != self.screen {
                    self.shown = (self.screen, Instant::now());
                }
                let p = (self.shown.1.elapsed().as_secs_f32() / FADE_S).min(1.0);
                if p < 1.0 {
                    let e = ease_out(p);
                    ui.multiply_opacity(e);
                    ui.add_space((1.0 - e) * 10.0);
                    ui.ctx().request_repaint();
                }
                self.ui_screen(ui);
            });
        self.modals(&ctx);
        self.toast(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.revealed = None;
        self.clip.clear_now();
        if let Some(v) = self.vault.as_mut() {
            v.lock();
        }
    }
}

/// The app mark (see `mark.rs`).
fn logo(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    crate::mark::paint(ui.painter(), rect);
}

/// Fill a key's details from a known service. Name and links are filled only when empty,
/// so nothing the user typed is overwritten.
fn apply_preset(m: &mut EntryMeta, p: &presets::Preset) {
    m.service = p.service.to_owned();
    m.kind = p.kind;
    if m.name.trim().is_empty() {
        m.name = p.name.to_owned();
    }
    if m.request_url.trim().is_empty() {
        m.request_url = p.request_url.to_owned();
    }
    if m.manage_url.trim().is_empty() {
        m.manage_url = p.manage_url.to_owned();
    }
}

/// Whether applying `p` would fill anything that is still empty.
fn preset_would_fill(m: &EntryMeta, p: &presets::Preset) -> bool {
    m.name.trim().is_empty()
        || (m.request_url.trim().is_empty() && !p.request_url.is_empty())
        || (m.manage_url.trim().is_empty() && !p.manage_url.is_empty())
}

/// Add `tag` to a comma-separated list, or remove it if present.
fn toggle_tag(tags: &mut String, tag: &str) {
    let mut list: Vec<String> = tags
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(i) = list.iter().position(|x| x == tag) {
        list.remove(i);
    } else {
        list.push(tag.to_owned());
    }
    *tags = list.join(", ");
}

/// Dialog buttons, laid out from the right edge: add the main action first.
fn dialog_buttons(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), theme::CONTROL_H),
        egui::Layout::right_to_left(egui::Align::Center),
        add,
    );
}

/// A summary tile. Returns true when clicked.
fn stat_tile(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    n: usize,
    color: Color32,
    active: bool,
) -> bool {
    // Drawn at a fixed size so a long label never widens the row: it is cut off with "…"
    // and shown whole in the tooltip.
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 72.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let h = theme::hover_t(ui, &resp, resp.hovered());
        let p = ui.painter();
        p.rect(
            rect,
            12,
            if active {
                theme::soft(color)
            } else {
                theme::mix(CARD, theme::RAISED, h)
            },
            Stroke::new(1.0, theme::mix(BORDER, color, if active { 1.0 } else { h })),
            egui::StrokeKind::Inside,
        );
        let left = rect.left() + 16.0;
        p.text(
            egui::pos2(left, rect.top() + 12.0),
            egui::Align2::LEFT_TOP,
            n.to_string(),
            egui::FontId::proportional(24.0),
            if n > 0 { color } else { MUTED },
        );
        let mut job = egui::text::LayoutJob::single_section(
            label.to_owned(),
            egui::TextFormat::simple(egui::FontId::proportional(12.5), WEAK),
        );
        job.wrap = egui::text::TextWrapping::truncate_at_width(rect.width() - 32.0);
        let galley = p.layout_job(job);
        p.galley(
            egui::pos2(left, rect.bottom() - 12.0 - galley.size().y),
            galley,
            WEAK,
        );
    }
    resp.on_hover_text(label)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

fn bump(list: &mut Vec<(String, usize)>, key: &str) {
    match list.iter_mut().find(|(k, _)| k == key) {
        Some((_, n)) => *n += 1,
        None => list.push((key.to_string(), 1)),
    }
}

fn human_size(n: i64) -> String {
    match n {
        n if n < 1024 => format!("{n} B"),
        n if n < 1024 * 1024 => format!("{:.1} KB", n as f64 / 1024.0),
        n => format!("{:.1} MB", n as f64 / 1024.0 / 1024.0),
    }
}

/// Icon followed by a label.
fn ic(icon: &str, text: &str) -> String {
    format!("{icon}  {text}")
}

/// egui's built-in fonts have no Thai glyphs: add Noto Sans Thai as a fallback.
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    fonts.font_data.insert(
        "noto_sans_thai".into(),
        std::sync::Arc::new(egui::FontData::from_static(THAI_FONT)),
    );
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .push("noto_sans_thai".into());
    }
    // Hack (egui's monospace font) has arrows and symbols the proportional font lacks.
    if fonts.font_data.contains_key("Hack") {
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .push("Hack".into());
    }
    ctx.set_fonts(fonts);
}

/// Ease-out cubic: fast start, gentle landing.
fn ease_out(t: f32) -> f32 {
    1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(3)
}

/// A left-aligned label in a fixed-width column, centred on the control row.
fn row_label(ui: &mut egui::Ui, width: f32, text: &str) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, theme::CONTROL_H),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_size(Vec2::new(width, theme::CONTROL_H));
            ui.add(egui::Label::new(text).truncate());
        },
    );
}
