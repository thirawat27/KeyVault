//! Look and feel: one dark palette, spacing, type scale and a few styled widgets.
#![forbid(unsafe_code)]

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, Response, RichText, Stroke, TextStyle,
    Ui, Vec2,
};

pub const BG: Color32 = Color32::from_rgb(0x0E, 0x11, 0x16);
pub const SIDEBAR: Color32 = Color32::from_rgb(0x13, 0x17, 0x1E);
pub const CARD: Color32 = Color32::from_rgb(0x19, 0x1E, 0x27);
pub const INPUT: Color32 = Color32::from_rgb(0x0B, 0x0D, 0x12);
pub const BORDER: Color32 = Color32::from_rgb(0x2A, 0x31, 0x3D);
pub const TEXT: Color32 = Color32::from_rgb(0xE6, 0xE9, 0xEF);
pub const WEAK: Color32 = Color32::from_rgb(0x8E, 0x98, 0xA8);
pub const ACCENT: Color32 = Color32::from_rgb(0x4C, 0x8D, 0xFF);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x1D, 0x2E, 0x4D);
pub const OK: Color32 = Color32::from_rgb(0x2F, 0xB3, 0x7A);
pub const WARN: Color32 = Color32::from_rgb(0xF2, 0xA9, 0x3B);
pub const DANGER: Color32 = Color32::from_rgb(0xE5, 0x48, 0x4D);
pub const MUTED: Color32 = Color32::from_rgb(0x55, 0x5E, 0x6E);

pub fn apply(ctx: &egui::Context) {
    ctx.all_styles_mut(configure);
}

fn configure(style: &mut egui::Style) {
    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(24.0, FontFamily::Proportional),
        ),
        (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(14.5, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(12.5, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(14.0, FontFamily::Monospace),
        ),
    ]
    .into();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.interact_size.y = 32.0;
    style.spacing.text_edit_width = 320.0;

    let v = &mut style.visuals;
    *v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(12);
    v.extreme_bg_color = INPUT;
    v.faint_bg_color = CARD;
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT_DIM;
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.text_cursor.stroke = Stroke::new(2.0, ACCENT);
    let r = CornerRadius::same(8);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = r;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(0x23, 0x29, 0x34);
    v.widgets.inactive.bg_fill = Color32::from_rgb(0x23, 0x29, 0x34);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x2C, 0x34, 0x42);
    v.widgets.hovered.bg_fill = Color32::from_rgb(0x2C, 0x34, 0x42);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.active.weak_bg_fill = ACCENT_DIM;
    v.widgets.active.bg_fill = ACCENT_DIM;
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
}

/// A rounded surface with a border.
pub fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(12)
        .inner_margin(Margin::same(16))
}

/// A titled section card.
pub fn section<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    card()
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).size(16.5).strong());
            ui.add_space(4.0);
            add(ui)
        })
        .inner
}

fn filled(ui: &mut Ui, text: &str, fill: Color32, enabled: bool) -> Response {
    let fill = if enabled { fill } else { MUTED };
    ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).color(Color32::WHITE).strong())
            .fill(fill)
            .stroke(Stroke::NONE)
            .corner_radius(8)
            .min_size(Vec2::new(0.0, 34.0)),
    )
}

pub fn primary(ui: &mut Ui, text: &str) -> Response {
    filled(ui, text, ACCENT, true)
}

pub fn primary_enabled(ui: &mut Ui, enabled: bool, text: &str) -> Response {
    filled(ui, text, ACCENT, enabled)
}

pub fn danger(ui: &mut Ui, text: &str) -> Response {
    filled(ui, text, DANGER, true)
}

/// A quiet button with no fill until hovered.
pub fn ghost(ui: &mut Ui, enabled: bool, text: &str) -> Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(text)
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::new(1.0, BORDER)),
    )
}

/// A small rounded pill.
pub fn pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .corner_radius(10)
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(12.0).color(fg).strong());
        });
}

/// Mix a colour toward the card background, for soft pill backgrounds.
pub fn soft(c: Color32) -> Color32 {
    let m = |a: u8, b: u8| ((u16::from(a) * 30 + u16::from(b) * 70) / 100) as u8;
    Color32::from_rgb(m(c.r(), CARD.r()), m(c.g(), CARD.g()), m(c.b(), CARD.b()))
}

/// Labelled text field stacked vertically, full width.
pub fn field(ui: &mut Ui, label: &str, edit: egui::TextEdit<'_>) -> Response {
    ui.label(RichText::new(label).color(WEAK).size(13.0));
    ui.add(
        edit.desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 7)),
    )
}
