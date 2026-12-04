//! The egui user interface. Plaintext secrets appear only after Reveal (while held) or Copy.
#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Margin, RichText, Stroke, Vec2};
use keyvault::crypto::{self, KdfParams, SecretKey};
use keyvault::dates::{self, Expiry};
use keyvault::seed;
use keyvault::{AttachmentInfo, Entry, EntryMeta, Error, Kind, Settings, Vault};
use secrecy::{ExposeSecret, SecretString};
use zeroize::{Zeroize, Zeroizing};

use crate::clip::Clip;
use crate::os::{self, LockSignal};
use crate::theme::{self, ACCENT, BORDER, CARD, DANGER, MUTED, OK, WARN, WEAK};
use crate::update::{self, Updater};
use egui_phosphor::regular as I;

const THAI_FONT: &[u8] = include_bytes!("../assets/fonts/NotoSansThai-Regular.ttf");
const MAX_ATTACHMENT: u64 = 10 * 1024 * 1024;
const MIN_PASSWORD_CHARS: usize = 12;
/// Target time for one master-password derivation.
const KDF_TARGET_MS: u128 = 700;
const SIDEBAR_WIDTH: f32 = 230.0;

#[derive(PartialEq)]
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
    auto_lock: u32,
    clip_secs: u32,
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

    fn err(&mut self, e: impl std::fmt::Display) {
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
            if ui
                .add(egui::Button::new(RichText::new(label).color(WEAK)).frame(false))
                .clicked()
            {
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
            ui.add_space(6.0);
            egui::Frame::new()
                .fill(theme::soft(WARN))
                .corner_radius(8)
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.label(RichText::new(I::WARNING).color(WARN).size(16.0));
                    ui.label(RichText::new(t(
                        "รหัสนี้ไม่ถูกเก็บไว้ที่ไหนเลย ถ้าลืม จะกู้ข้อมูลคืนไม่ได้ทุกกรณี จดไว้ในที่ปลอดภัย",
                        "This password is stored nowhere. If you forget it, the data cannot be recovered. Write it down somewhere safe.",
                    )).color(Color32::from_rgb(0xF6, 0xD8, 0xA8)).size(13.0));
                });
            ui.add_space(10.0);
            ui.vertical_centered_justified(|ui| {
                submit |=
                    theme::primary(ui, &ic(I::SHIELD_CHECK, t("สร้างห้องนิรภัย", "Create vault")))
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
                    submit |= theme::primary_enabled(
                        ui,
                        can,
                        &ic(I::LOCK_KEY_OPEN, t("ปลดล็อก", "Unlock")),
                    )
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

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            logo(ui, 28.0);
            ui.label(RichText::new("KeyVault").size(20.0).strong());
        });
        ui.label(
            RichText::new(self.t("คีย์และโทเคนของคุณ เก็บในเครื่อง", "Your keys, on this computer"))
                .size(12.0)
                .color(WEAK),
        );
        ui.add_space(14.0);

        let keys_label = format!(
            "{}  {}   {}",
            I::KEY,
            self.t("คีย์ทั้งหมด", "All keys"),
            self.entries.len()
        );
        if nav_item(
            ui,
            &keys_label,
            self.screen == Screen::List || self.screen == Screen::Edit,
        ) {
            self.edit = EditState::default();
            self.screen = Screen::List;
            self.filter_service.clear();
            self.filter_tag.clear();
            self.quick = Quick::All;
        }
        if nav_item(
            ui,
            &ic(I::GEAR, self.t("ตั้งค่าและสำรองข้อมูล", "Settings & backup")),
            self.screen == Screen::Settings,
        ) {
            self.open_settings();
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .max_height(ui.available_height() - 110.0)
            .show(ui, |ui| {
                if !services.is_empty() {
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(self.t("บริการ", "SERVICES"))
                            .size(12.0)
                            .color(WEAK)
                            .strong(),
                    );
                    for (s, n) in &services {
                        let active = self.filter_service == *s;
                        if nav_item(ui, &format!("{}  {s}   {n}", I::STACK), active) {
                            self.filter_service = if active { String::new() } else { s.clone() };
                            self.screen = Screen::List;
                        }
                    }
                }
                if !tags.is_empty() {
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(self.t("แท็ก", "TAGS"))
                            .size(12.0)
                            .color(WEAK)
                            .strong(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        for (tag, _) in &tags {
                            let active = self.filter_tag == *tag;
                            let text = RichText::new(format!("#{tag}"))
                                .size(12.5)
                                .color(if active { egui::Color32::WHITE } else { WEAK });
                            let b = egui::Button::new(text)
                                .fill(if active { ACCENT } else { CARD })
                                .stroke(Stroke::new(1.0, if active { ACCENT } else { BORDER }))
                                .corner_radius(12);
                            if ui.add(b).clicked() {
                                self.filter_tag = if active { String::new() } else { tag.clone() };
                                self.screen = Screen::List;
                            }
                        }
                    });
                }
            });

        // Bottom: clipboard timer, language, lock.
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(6.0);
            let lock = egui::Button::new(
                RichText::new(ic(I::LOCK, self.t("ล็อกตอนนี้", "Lock now"))).strong(),
            )
            .min_size(Vec2::new(ui.available_width(), 34.0));
            if ui.add(lock).clicked() {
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
            if ui.add(egui::Button::new(lang).frame(false)).clicked() {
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
            egui::Frame::new()
                .fill(theme::soft(DANGER))
                .stroke(Stroke::new(1.0, DANGER))
                .corner_radius(10)
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.label(RichText::new(ic(I::WARNING, t("ไฟล์ห้องนิรภัยถูกแก้ไขจากภายนอก", "The vault file was changed outside KeyVault"))).strong().color(DANGER));
                    ui.label(RichText::new(t(
                        "มีคีย์ถูกลบ เพิ่ม หรือย้อนกลับเป็นค่าเก่า หรือมีการแก้การตั้งค่า โดยไม่ได้ทำผ่านแอปนี้ ตรวจรายการด้านล่างให้ดี ถ้าคุณไม่ได้ทำเอง ให้นำกลับจากไฟล์สำรองและเปลี่ยนรหัสผ่านหลัก ระหว่างนี้จะแก้ไขอะไรไม่ได้",
                        "Keys were deleted, added or rolled back to older values, or settings were edited, without going through this app. Check the list below. If you did not do this, restore a backup and change the master password. Editing is blocked until you decide.",
                    )).size(13.0));
                    ui.add_space(4.0);
                    accept = ui.button(ic(I::CHECK, t("ตรวจแล้ว ยอมรับข้อมูลตอนนี้", "I've checked it; accept the vault as it is"))).clicked();
                });
            ui.add_space(10.0);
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

        // Header: title, search, add.
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(self.t("คีย์ของฉัน", "My keys"))
                    .size(24.0)
                    .strong(),
            );
            ui.add_space(12.0);
            let add_w = 130.0;
            let search_w = (ui.available_width() - add_w - 24.0).clamp(160.0, 420.0);
            let hint = ic(
                I::MAGNIFYING_GLASS,
                self.t(
                    "ค้นหาชื่อ บริการ ที่ใช้ แท็ก",
                    "Search name, service, where used, tags",
                ),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text(hint)
                    .desired_width(search_w)
                    .margin(Margin::symmetric(10, 7)),
            );
            if theme::primary(ui, &ic(I::PLUS, self.t("เพิ่มคีย์", "Add key"))).clicked()
            {
                self.edit = EditState::default();
                self.screen = Screen::Edit;
            }
        });
        ui.add_space(8.0);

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
                    Color32::from_rgb(0x8B, 0x7C, 0xF6),
                ),
            ];
            let w = ((ui.available_width() - 3.0 * 8.0) / 4.0).max(110.0);
            for (q, label, n, color) in tiles {
                if stat_tile(ui, w, &label, n, color, self.quick == q) {
                    self.quick = if self.quick == q { Quick::All } else { q };
                }
            }
        });

        // Active filter chips.
        if !self.filter_service.is_empty() || !self.filter_tag.is_empty() {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(self.t("กรอง:", "Filter:")).color(WEAK));
                if !self.filter_service.is_empty()
                    && ui
                        .button(format!("{}  {}", self.filter_service, I::X))
                        .clicked()
                {
                    self.filter_service.clear();
                }
                if !self.filter_tag.is_empty()
                    && ui
                        .button(format!("#{}  {}", self.filter_tag, I::X))
                        .clicked()
                {
                    self.filter_tag.clear();
                }
            });
        }
        ui.add_space(8.0);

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
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(self.t("ไม่พบคีย์ที่ตรงกับตัวกรอง", "No keys match the filters"))
                        .color(WEAK),
                );
            });
            return;
        }

        let mut any_held = false;
        let mut action = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for e in &visible {
                    let (held, a) = self.ui_row(ui, e, today);
                    any_held |= held;
                    if a.is_some() {
                        action = a;
                    }
                    ui.add_space(8.0);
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
                        let button = |text: &str, fill: Color32, stroke: Color32| {
                            egui::Button::new(RichText::new(text).size(14.5).color(Color32::WHITE))
                                .fill(fill)
                                .stroke(Stroke::new(1.0, stroke))
                                .corner_radius(10)
                                .min_size(Vec2::new(bw, 40.0))
                        };
                        ui.allocate_ui_with_layout(
                            Vec2::new(bw * 2.0 + gap, 40.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = gap;
                                add = ui.add(button(&add_text, ACCENT, ACCENT)).clicked();
                                import =
                                    ui.add(button(&import_text, theme::INPUT, BORDER)).clicked();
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
            _ if !e.has_secret => Color32::from_rgb(0x8B, 0x7C, 0xF6),
            _ => OK,
        };
        let thai = self.settings.thai;
        let t = |th: &'static str, en: &'static str| if thai { th } else { en };

        let resp = theme::card()
            .inner_margin(Margin {
                left: 20,
                right: 16,
                top: 14,
                bottom: 14,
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
                        let c = Color32::from_rgb(0x8B, 0x7C, 0xF6);
                        theme::pill(
                            ui,
                            &ic(I::KEYHOLE, t("ยังไม่ใส่ค่า", "No value yet")),
                            c,
                            theme::soft(c),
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
                ui.add_space(4.0);
                // Line 3: actions.
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if theme::primary_enabled(ui, e.has_secret, &ic(I::COPY, t("คัดลอก", "Copy")))
                        .clicked()
                    {
                        action = Some(RowAction::Copy(e.id));
                    }
                    let reveal = ui.add_enabled(
                        e.has_secret,
                        egui::Button::new(ic(I::EYE, t("กดค้างเพื่อดู", "Hold to reveal")))
                            .sense(egui::Sense::click_and_drag()),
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
                    if theme::ghost(
                        ui,
                        !e.meta.request_url.is_empty(),
                        &ic(I::ARROW_SQUARE_OUT, t("ขอคีย์ใหม่", "Get new key")),
                    )
                    .on_hover_text(&e.meta.request_url)
                    .clicked()
                    {
                        action = Some(RowAction::Open(e.meta.request_url.clone()));
                    }
                    if theme::ghost(
                        ui,
                        !e.meta.manage_url.is_empty(),
                        &ic(I::WRENCH, t("หน้าจัดการ", "Manage")),
                    )
                    .on_hover_text(&e.meta.manage_url)
                    .clicked()
                    {
                        action = Some(RowAction::Open(e.meta.manage_url.clone()));
                    }
                    ui.add_space(8.0);
                    if theme::ghost(ui, true, &ic(I::PENCIL_SIMPLE, t("แก้ไข", "Edit"))).clicked()
                    {
                        action = Some(RowAction::Edit(Box::new(e.clone())));
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(ic(I::TRASH, t("ลบ", "Delete"))).color(DANGER),
                            )
                            .fill(Color32::TRANSPARENT)
                            .stroke(Stroke::new(1.0, BORDER)),
                        )
                        .clicked()
                    {
                        action = Some(RowAction::Delete(e.id));
                    }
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
        let mut save = false;
        let mut cancel = false;
        ui.horizontal(|ui| {
            if ui
                .add(egui::Button::new(RichText::new(I::ARROW_LEFT).size(20.0)).frame(false))
                .on_hover_text(t("กลับ", "Back"))
                .clicked()
            {
                cancel = true;
            }
            let title = if self.edit.id.is_some() {
                t("แก้ไขคีย์", "Edit key")
            } else {
                t("เพิ่มคีย์ใหม่", "Add a key")
            };
            ui.label(RichText::new(title).size(24.0).strong());
        });
        ui.add_space(8.0);

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(760.0);
            theme::section(ui, &ic(I::NOTE_PENCIL, t("รายละเอียด", "Details")), |ui| {
                let m = &mut self.edit.meta;
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("ชื่อ *", "Name *"), egui::TextEdit::singleline(&mut m.name).hint_text("GITHUB_TOKEN"));
                    c[1].label(RichText::new(t("ชนิด", "Kind")).color(WEAK).size(13.0));
                    egui::ComboBox::from_id_salt("kind")
                        .width(c[1].available_width())
                        .selected_text(if thai { m.kind.label().0 } else { m.kind.label().1 })
                        .show_ui(&mut c[1], |ui| {
                            for k in Kind::ALL {
                                let (th, en) = k.label();
                                ui.selectable_value(&mut m.kind, k, if thai { th } else { en });
                            }
                        });
                });
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("บริการ", "Service"), egui::TextEdit::singleline(&mut m.service).hint_text("GitHub"));
                    theme::field(&mut c[1], t("หมดอายุ (YYYY-MM-DD, ว่าง = ไม่หมด)", "Expires (YYYY-MM-DD, empty = never)"), egui::TextEdit::singleline(&mut m.expires_at).hint_text("2027-12-31"));
                });
                theme::field(ui, t("ใช้ที่ไหน", "Where it is used"), egui::TextEdit::singleline(&mut m.used_in).hint_text("owner/repo → secret NAME"));
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("ลิงก์ขอคีย์ใหม่", "Link to get a new key"), egui::TextEdit::singleline(&mut m.request_url).hint_text("https://"));
                    theme::field(&mut c[1], t("ลิงก์หน้าจัดการ", "Link to manage it"), egui::TextEdit::singleline(&mut m.manage_url).hint_text("https://"));
                });
                ui.columns(2, |c| {
                    theme::field(&mut c[0], t("สิทธิ์ (scopes)", "Scopes"), egui::TextEdit::singleline(&mut m.scopes).hint_text("repo, read:packages"));
                    theme::field(&mut c[1], t("แท็ก (คั่นด้วย ,)", "Tags (comma separated)"), egui::TextEdit::singleline(&mut m.tags).hint_text("release, github"));
                });
                theme::field(ui, t("บันทึก", "Notes"), egui::TextEdit::multiline(&mut m.notes).desired_rows(4));
            });
            ui.add_space(10.0);

            theme::section(ui, &ic(I::LOCK, t("ค่าลับ (เข้ารหัสเสมอ)", "Secret value (always encrypted)")), |ui| {
                if self.edit.has_secret {
                    ui.label(RichText::new(t(
                        "มีค่าเก็บไว้แล้ว วางค่าใหม่เพื่อแทนที่ หรือเว้นว่างเพื่อใช้ค่าเดิม",
                        "A value is stored. Paste a new one to replace it, or leave empty to keep it.",
                    )).color(WEAK));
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
                ui.horizontal(|ui| {
                    if ui.button(ic(I::CLIPBOARD_TEXT, t("วางจากคลิปบอร์ด", "Paste from clipboard"))).clicked()
                        && let Some(text) = self.clip.read_text()
                    {
                        self.edit.new_secret = text;
                    }
                    ui.checkbox(&mut self.edit.show_typing, t("แสดงค่าที่พิมพ์", "Show what I type"));
                });
            });
            ui.add_space(10.0);

            let mut remove_att = None;
            let mut save_att = None;
            let mut drop_pending = None;
            let mut pick = false;
            theme::section(ui, &ic(I::PAPERCLIP, t("ไฟล์แนบ (เข้ารหัส)", "Attachments (encrypted)")), |ui| {
                ui.label(RichText::new(t(
                    "เช่น ไฟล์ .key หรือ private key ที่ export ออกมา (ไม่เกิน 10 MB)",
                    "For example a .key file or an exported private key (up to 10 MB)",
                )).color(WEAK).size(13.0));
                for a in &self.edit.attachments {
                    ui.horizontal(|ui| {
                        ui.label(a.name.as_str());
                        ui.label(RichText::new(human_size(a.size)).color(WEAK));
                        if ui.small_button(ic(I::FLOPPY_DISK, t("บันทึกออก", "Save as"))).clicked() {
                            save_att = Some(a.clone());
                        }
                        if ui.small_button(RichText::new(ic(I::TRASH, t("ลบ", "Remove"))).color(DANGER)).clicked() {
                            remove_att = Some(a.id);
                        }
                    });
                }
                for (i, (name, data)) in self.edit.pending_files.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(name.as_str());
                        ui.label(RichText::new(format!("{} · {}", human_size(data.len() as i64), t("รอบันทึก", "not saved yet"))).color(WARN));
                        if ui.small_button(RichText::new(ic(I::TRASH, t("ลบ", "Remove"))).color(DANGER)).clicked() {
                            drop_pending = Some(i);
                        }
                    });
                }
                pick = ui.button(ic(I::PLUS, t("แนบไฟล์...", "Attach a file..."))).clicked();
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

            ui.add_space(14.0);
            ui.horizontal(|ui| {
                save = theme::primary(ui, &ic(I::FLOPPY_DISK, t("บันทึก", "Save"))).clicked();
                cancel |= ui.button(t("ยกเลิก", "Cancel")).clicked();
            });
            ui.add_space(20.0);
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
                self.ok(self.t("บันทึกแล้ว", "Saved"));
            }
            Err(e) => self.err(e),
        }
    }

    // ------------------------------------------------------------------ settings

    fn open_settings(&mut self) {
        self.form = SettingsForm {
            auto_lock: self.settings.auto_lock_minutes,
            clip_secs: self.settings.clipboard_seconds,
            ..Default::default()
        };
        self.screen = Screen::Settings;
    }

    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        let thai = self.settings.thai;
        let t = |th: &'static str, en: &'static str| if thai { th } else { en };
        ui.label(
            RichText::new(t("ตั้งค่าและสำรองข้อมูล", "Settings & backup"))
                .size(24.0)
                .strong(),
        );
        ui.add_space(8.0);
        let mut do_save = false;
        let mut do_change = false;
        let mut do_export = false;
        let mut do_restore = false;
        let mut do_import_details = false;
        let mut do_export_details = false;
        let (mut do_check, mut do_install, mut do_restart) = (false, false, false);
        let mut do_toggle_auto: Option<bool> = None;
        let mut open_page: Option<String> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(760.0);
            theme::section(ui, &ic(I::SHIELD_CHECK, t("ความปลอดภัย", "Security")), |ui| {
                egui::Grid::new("settings_grid").num_columns(2).spacing([16.0, 10.0]).show(ui, |ui| {
                    ui.label(t("ล็อกอัตโนมัติเมื่อไม่ได้ใช้", "Auto-lock when idle"));
                    ui.add(egui::DragValue::new(&mut self.form.auto_lock).range(1..=240).suffix(t(" นาที", " min")));
                    ui.end_row();
                    ui.label(t("ล้างคลิปบอร์ดหลังคัดลอก", "Clear clipboard after copy"));
                    ui.add(egui::DragValue::new(&mut self.form.clip_secs).range(5..=600).suffix(t(" วินาที", " s")));
                    ui.end_row();
                });
                ui.label(RichText::new(t(
                    "ทุกช่องเข้ารหัสเสมอ ทั้งค่าลับ ชื่อ ลิงก์ บันทึก วันหมดอายุ และไฟล์แนบ ถ้ามีคนได้ไฟล์ฐานข้อมูลไปจะรู้แค่ว่ามีคีย์กี่ตัว",
                    "Every field is always encrypted: values, names, links, notes, dates and attachments. Someone with the database file learns only how many keys there are.",
                )).color(WEAK).size(12.5));
                if cfg!(windows) {
                    ui.label(RichText::new(t(
                        "ล็อกทันทีเมื่อกด Win+L หรือเครื่องเข้าโหมด sleep",
                        "Also locks right away on Win+L or when the computer sleeps.",
                    )).color(WEAK).size(12.5));
                }
                do_save = theme::primary(ui, &ic(I::FLOPPY_DISK, t("บันทึกการตั้งค่า", "Save settings"))).clicked();
            });
            ui.add_space(10.0);

            theme::section(ui, &ic(I::KEY, t("เปลี่ยนรหัสผ่านหลัก", "Change master password")), |ui| {
                ui.columns(3, |c| {
                    theme::field(&mut c[0], t("รหัสเดิม", "Current"), egui::TextEdit::singleline(&mut *self.form.old_pw).password(true));
                    theme::field(&mut c[1], t("รหัสใหม่", "New"), egui::TextEdit::singleline(&mut *self.form.new_pw).password(true));
                    theme::field(&mut c[2], t("รหัสใหม่อีกครั้ง", "Repeat new"), egui::TextEdit::singleline(&mut *self.form.new_pw2).password(true));
                });
                ui.label(RichText::new(t(
                    "ข้อมูลทั้งหมดจะถูกเข้ารหัสใหม่ด้วยกุญแจใหม่ รหัสผ่านเก่าใช้ไม่ได้อีก",
                    "Everything is re-encrypted under a new key; the old password stops working.",
                )).color(WEAK).size(12.5));
                do_change = ui.button(ic(I::KEY, t("เปลี่ยนรหัสผ่าน", "Change password"))).clicked();
            });
            ui.add_space(10.0);

            theme::section(ui, &ic(I::ARCHIVE, t("สำรองข้อมูล", "Backup")), |ui| {
                ui.label(RichText::new(t(
                    "ไฟล์สำรองเป็นไฟล์เข้ารหัสไฟล์เดียว ใช้รหัสผ่านหลักตอนส่งออก ตอนนำกลับต้องใช้รหัสของไฟล์สำรองนั้น และห้องนิรภัยจะยังใช้รหัสผ่านหลักปัจจุบันของคุณ",
                    "One encrypted file, locked with the master password at export time. To restore you need that file's password; afterwards the vault keeps your current master password.",
                )).color(WEAK).size(13.0));
                theme::field(ui, t("รหัสผ่านหลักปัจจุบันของคุณ", "Your current master password"), egui::TextEdit::singleline(&mut *self.form.backup_pw).password(true));
                ui.horizontal(|ui| {
                    do_export = theme::primary(ui, &ic(I::UPLOAD_SIMPLE, t("ส่งออกไฟล์สำรอง", "Export backup"))).clicked();
                    do_restore = ui.button(ic(I::DOWNLOAD_SIMPLE, t("นำกลับจากไฟล์สำรอง", "Restore backup"))).clicked();
                });
            });
            ui.add_space(10.0);

            theme::section(ui, &ic(I::FILE_TEXT, t("รายละเอียดคีย์ (JSON ไม่มีค่าลับ)", "Key details (JSON, no values)")), |ui| {
                ui.label(RichText::new(t(
                    "นำเข้ารายชื่อคีย์ที่คุณมีอยู่ แล้วค่อยวางค่าทีละตัว ดูตัวอย่างที่ examples/keys-example.json",
                    "Import a list of keys you already track, then paste each value. See examples/keys-example.json.",
                )).color(WEAK).size(13.0));
                ui.horizontal(|ui| {
                    do_import_details = ui.button(ic(I::DOWNLOAD_SIMPLE, t("นำเข้ารายละเอียด", "Import details"))).clicked();
                    do_export_details = ui.button(ic(I::UPLOAD_SIMPLE, t("ส่งออกรายละเอียด", "Export details"))).clicked();
                });
            });
            ui.add_space(10.0);

            theme::section(ui, &ic(I::CLOUD_ARROW_DOWN, t("อัปเดต", "Updates")), |ui| {
                ui.label(RichText::new(format!("{} {}", t("เวอร์ชันนี้", "This version"), update::CURRENT)).strong());
                ui.label(RichText::new(t(
                    "ต่อเน็ตเฉพาะตอนกดตรวจสอบเท่านั้น (ถามแค่ GitHub ว่ามีเวอร์ชันใหม่ไหม ไม่ส่งข้อมูลใด ๆ ออกไป) ไฟล์อัปเดตต้องมีลายเซ็นดิจิทัลที่ตรงกับกุญแจในแอปถึงจะติดตั้ง",
                    "Goes online only when you check (asks GitHub for the latest release; nothing about your vault is sent). An update installs only if its digital signature matches the key built into the app.",
                )).color(WEAK).size(12.5));
                ui.add_space(4.0);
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
                            do_install = theme::primary(ui, &ic(I::DOWNLOAD_SIMPLE, t("ดาวน์โหลดและติดตั้ง", "Download and install"))).clicked();
                            if ui.button(ic(I::ARROW_SQUARE_OUT, t("ดูหน้ารีลีส", "Release page"))).clicked() {
                                open_page = Some(r.page.clone());
                            }
                        });
                    }
                    update::State::Downloading(v) => {
                        ui.horizontal(|ui| { ui.spinner(); ui.label(format!("{} {v}…", t("กำลังดาวน์โหลดและตรวจลายเซ็น", "Downloading and checking the signature of"))); });
                    }
                    update::State::Replaced(v) => {
                        ui.colored_label(OK, ic(I::CHECK_CIRCLE, &format!("{} {v}", t("ติดตั้งแล้ว:", "Installed:"))));
                        do_restart = theme::primary(ui, &ic(I::ARROWS_CLOCKWISE, t("เปิดแอปใหม่", "Restart now"))).clicked();
                    }
                    update::State::InstallerStarted => {
                        ui.label(t("เปิดตัวติดตั้งแล้ว", "The installer has started."));
                    }
                    update::State::Failed(e) => {
                        ui.colored_label(DANGER, format!("{} {e}", t("อัปเดตไม่สำเร็จ:", "Update failed:")));
                    }
                }
                if !matches!(self.updater.state, update::State::Available(_) | update::State::Replaced(_)) {
                    do_check = theme::ghost(ui, !self.updater.busy(), &ic(I::ARROWS_CLOCKWISE, t("ตรวจสอบอัปเดต", "Check for updates"))).clicked();
                }
            });
            ui.add_space(20.0);
        });
        if do_save {
            self.settings.auto_lock_minutes = self.form.auto_lock;
            self.settings.clipboard_seconds = self.form.clip_secs;
            self.save_settings();
            self.ok(self.t("บันทึกแล้ว", "Saved"));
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
        let Some((s, at)) = &self.status else { return };
        if at.elapsed() > Duration::from_secs(6) {
            self.status = None;
            return;
        }
        let (msg, color, icon) = match s {
            Status::Ok(m) => (m.clone(), OK, I::CHECK_CIRCLE),
            Status::Err(m) => (m.clone(), DANGER, I::WARNING_CIRCLE),
        };
        egui::Area::new(egui::Id::unique("toast"))
            .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -24.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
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
            egui::Modal::new(egui::Id::unique("confirm_delete")).show(ctx, |ui| {
                ui.set_width(380.0);
                ui.label(
                    RichText::new(format!("{} \"{name}\"?", self.t("ลบคีย์", "Delete key")))
                        .size(18.0)
                        .strong(),
                );
                ui.label(
                    RichText::new(self.t(
                        "ลบแล้วกู้คืนไม่ได้ (ยกเว้นจากไฟล์สำรอง)",
                        "This cannot be undone (except from a backup).",
                    ))
                    .color(WEAK),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::danger(ui, self.t("ลบ", "Delete")).clicked() {
                        choice = Some(true);
                    }
                    if ui.button(self.t("ยกเลิก", "Cancel")).clicked() {
                        choice = Some(false);
                    }
                });
            });
            match choice {
                Some(true) => {
                    if let Some(v) = self.vault.as_mut()
                        && let Err(e) = v.delete_entry(id)
                    {
                        self.err(e);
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
            egui::Modal::new(egui::Id::unique("confirm_import")).show(ctx, |ui| {
                ui.set_width(420.0);
                ui.label(
                    RichText::new(self.t("นำกลับจากไฟล์สำรอง?", "Restore from backup?"))
                        .size(18.0)
                        .strong(),
                );
                ui.label(self.t(
                    "ข้อมูลทั้งหมดในห้องนิรภัยนี้จะถูกแทนที่ด้วยข้อมูลในไฟล์สำรอง",
                    "Everything in this vault will be replaced by the backup's contents.",
                ));
                let label = self.t("รหัสผ่านของไฟล์สำรอง", "The backup file's password");
                theme::field(
                    ui,
                    label,
                    egui::TextEdit::singleline(&mut *self.form.restore_pw).password(true),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::danger(ui, self.t("แทนที่", "Replace")).clicked() {
                        action = Some(true);
                    }
                    if ui.button(self.t("ยกเลิก", "Cancel")).clicked() {
                        action = Some(false);
                    }
                });
            });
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
            egui::CentralPanel::default().show(ui, |ui| {
                ui.add_space(24.0);
                ui.label(RichText::new(ic(I::WARNING, t("เปิดไฟล์ห้องนิรภัยไม่ได้", "Cannot open the vault file"))).size(20.0).strong().color(DANGER));
                ui.add_space(6.0);
                ui.label(RichText::new(msg).color(WEAK));
                if self.old_format {
                    ui.add_space(12.0);
                    ui.label(t(
                        "ไฟล์นี้มาจากรุ่นทดสอบก่อนหน้า ย้ายไฟล์เดิมไปเก็บไว้ (ไม่ลบ) แล้วสร้างห้องนิรภัยใหม่ได้",
                        "This file comes from an earlier test build. You can move it aside (it is kept, not deleted) and create a new vault.",
                    ));
                    ui.add_space(6.0);
                    move_aside = theme::primary(ui, &ic(I::ARCHIVE, t("ย้ายไฟล์เดิมไปเก็บและเริ่มใหม่", "Move the old file aside and start fresh"))).clicked();
                }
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
                .exact_size(SIDEBAR_WIDTH)
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(theme::SIDEBAR)
                        .inner_margin(Margin::same(16))
                        .stroke(Stroke::new(1.0, BORDER)),
                )
                .show(ui, |ui| self.ui_sidebar(ui));
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(Margin {
                left: 28,
                right: 28,
                top: 22,
                bottom: 12,
            }))
            .show(ui, |ui| match self.screen {
                Screen::Create => self.ui_create(ui),
                Screen::Unlock => self.ui_unlock(ui),
                Screen::List => self.ui_list(ui),
                Screen::Edit => self.ui_edit(ui),
                Screen::Settings => self.ui_settings(ui),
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

/// A full-width sidebar entry. Returns true when clicked.
fn nav_item(ui: &mut egui::Ui, text: &str, active: bool) -> bool {
    let b = egui::Button::new(RichText::new(text).color(if active {
        egui::Color32::WHITE
    } else {
        theme::TEXT
    }))
    .fill(if active {
        theme::ACCENT_DIM
    } else {
        Color32::TRANSPARENT
    })
    .stroke(if active {
        Stroke::new(1.0, ACCENT)
    } else {
        Stroke::NONE
    })
    .corner_radius(8)
    .min_size(Vec2::new(ui.available_width(), 34.0));
    ui.add(b.wrap_mode(egui::TextWrapMode::Truncate)).clicked()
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
    let frame = egui::Frame::new()
        .fill(if active { theme::soft(color) } else { CARD })
        .stroke(Stroke::new(1.0, if active { color } else { BORDER }))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(14, 10));
    let r = frame
        .show(ui, |ui| {
            ui.set_width(width - 28.0);
            ui.label(
                RichText::new(n.to_string())
                    .size(26.0)
                    .strong()
                    .color(if n > 0 { color } else { MUTED }),
            );
            ui.label(RichText::new(label).size(12.5).color(WEAK));
        })
        .response
        .interact(egui::Sense::click());
    r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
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
