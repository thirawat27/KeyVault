//! Look and feel: one dark palette, a spacing and type scale, and the few widgets every
//! screen is built from, so buttons, fields and sections look and line up the same way.
#![forbid(unsafe_code)]

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Layout, Margin,
    Response, RichText, Sense, Stroke, StrokeKind, TextStyle, Ui, Vec2,
    text::{LayoutJob, TextFormat, TextWrapping},
};

pub const BG: Color32 = Color32::from_rgb(0x0E, 0x11, 0x16);
pub const SIDEBAR: Color32 = Color32::from_rgb(0x13, 0x17, 0x1E);
pub const CARD: Color32 = Color32::from_rgb(0x19, 0x1E, 0x27);
pub const RAISED: Color32 = Color32::from_rgb(0x23, 0x29, 0x34);
pub const HOVER: Color32 = Color32::from_rgb(0x2C, 0x34, 0x42);
pub const INPUT: Color32 = Color32::from_rgb(0x0B, 0x0D, 0x12);
pub const BORDER: Color32 = Color32::from_rgb(0x2A, 0x31, 0x3D);
pub const TEXT: Color32 = Color32::from_rgb(0xE6, 0xE9, 0xEF);
pub const WEAK: Color32 = Color32::from_rgb(0x8E, 0x98, 0xA8);
pub const ACCENT: Color32 = Color32::from_rgb(0x4C, 0x8D, 0xFF);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x1D, 0x2E, 0x4D);
pub const OK: Color32 = Color32::from_rgb(0x2F, 0xB3, 0x7A);
pub const WARN: Color32 = Color32::from_rgb(0xF2, 0xA9, 0x3B);
pub const DANGER: Color32 = Color32::from_rgb(0xE5, 0x48, 0x4D);
pub const VIOLET: Color32 = Color32::from_rgb(0x8B, 0x7C, 0xF6);
pub const MUTED: Color32 = Color32::from_rgb(0x55, 0x5E, 0x6E);

// Type scale.
pub const SIZE_TITLE: f32 = 22.0;
pub const SIZE_SECTION: f32 = 16.0;
pub const SIZE_BODY: f32 = 14.5;
pub const SIZE_SMALL: f32 = 12.5;

// Spacing scale.
pub const GAP_S: f32 = 4.0;
pub const GAP: f32 = 8.0;
pub const GAP_L: f32 = 16.0;
pub const GAP_XL: f32 = 24.0;

/// Height of every button, field and drop-down.
pub const CONTROL_H: f32 = 34.0;
const RADIUS: u8 = 8;

/// Width of the content column on wide windows.
pub const CONTENT_MAX: f32 = 900.0;

pub fn apply(ctx: &egui::Context) {
    ctx.all_styles_mut(configure);
    // The zoom follows the window size (see auto_zoom), not Ctrl +/-.
    ctx.options_mut(|o| o.zoom_with_keyboard = false);
}

/// Scale the whole UI with the window, so a large window is not a small layout in a sea of
/// space. Sizes are measured in DPI-independent points before zoom; the zoom moves in 5 %
/// steps between 1.0 (the designed size, 1180 x 780) and 1.3, and never below the design
/// size, where the responsive layout takes over.
pub fn auto_zoom(ctx: &egui::Context) {
    let zoom = ctx.zoom_factor();
    let r = ctx.content_rect();
    let (w, h) = (r.width() * zoom, r.height() * zoom);
    if w < 1.0 || h < 1.0 {
        return;
    }
    let target = ((w / 1180.0).min(h / 780.0).clamp(1.0, 1.3) * 20.0).floor() / 20.0;
    if (target - zoom).abs() > 0.01 {
        ctx.set_zoom_factor(target);
    }
}

fn configure(style: &mut egui::Style) {
    style.animation_time = 0.15;
    // Text is not selectable by dragging (it only got in the way of clicks); values are
    // copied with the Copy buttons.
    style.interaction.selectable_labels = false;
    style.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(SIZE_TITLE, FontFamily::Proportional),
        ),
        (
            TextStyle::Body,
            FontId::new(SIZE_BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Button,
            FontId::new(SIZE_BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(SIZE_SMALL, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(13.5, FontFamily::Monospace),
        ),
    ]
    .into();
    style.spacing.item_spacing = Vec2::new(GAP, GAP);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.interact_size.y = CONTROL_H;
    style.spacing.text_edit_width = 320.0;
    style.spacing.combo_height = 320.0;
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating = false;

    let v = &mut style.visuals;
    *v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.window_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(14);
    v.extreme_bg_color = INPUT;
    v.faint_bg_color = CARD;
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT_DIM;
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.text_cursor.stroke = Stroke::new(2.0, ACCENT);
    let r = CornerRadius::same(RADIUS);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = r;
        w.expansion = 0.0;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.inactive.weak_bg_fill = RAISED;
    v.widgets.inactive.bg_fill = RAISED;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.hovered.weak_bg_fill = HOVER;
    v.widgets.hovered.bg_fill = HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.active.weak_bg_fill = ACCENT_DIM;
    v.widgets.active.bg_fill = ACCENT_DIM;
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    v.widgets.open.weak_bg_fill = RAISED;
    v.widgets.open.bg_stroke = Stroke::new(1.0, ACCENT);
}

// ---------------------------------------------------------------- layout

/// A centred column no wider than `max`, so every screen lines up the same way.
pub fn column<R>(ui: &mut Ui, max: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let w = ui.available_width().min(max);
    let pad = ((ui.available_width() - w) / 2.0).max(0.0);
    ui.horizontal_top(|ui| {
        ui.add_space(pad);
        ui.allocate_ui_with_layout(
            Vec2::new(w, ui.available_height()),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_width(w);
                add(ui)
            },
        )
        .inner
    })
    .inner
}

/// Page header: a title on the left and actions laid out from the right edge.
pub fn page_header(ui: &mut Ui, title: &str, actions: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), CONTROL_H + 2.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.label(RichText::new(title).size(SIZE_TITLE).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), actions);
        },
    );
    ui.add_space(GAP_L);
}

/// A rounded surface with a border.
pub fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(12)
        .inner_margin(Margin::same(20))
}

/// A titled section card with an optional one-line description.
pub fn section<R>(
    ui: &mut Ui,
    title: &str,
    description: &str,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let r = card()
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).size(SIZE_SECTION).strong());
            if !description.is_empty() {
                ui.add_space(2.0);
                hint(ui, description);
            }
            ui.add_space(GAP + 4.0);
            add(ui)
        })
        .inner;
    ui.add_space(GAP_L);
    r
}

/// Secondary text: explanations under a title or a field.
pub fn hint(ui: &mut Ui, text: &str) -> Response {
    ui.label(RichText::new(text).color(WEAK).size(SIZE_SMALL))
}

/// A small coloured line of text, for an inline error or warning under a field.
pub fn note(ui: &mut Ui, text: &str, color: Color32) -> Response {
    ui.label(RichText::new(text).color(color).size(SIZE_SMALL))
}

// ---------------------------------------------------------------- buttons

/// Button styles. Every button is drawn by [`button`], so they share one height, radius,
/// padding and set of states (hover, pressed, disabled, keyboard focus).
#[derive(Clone, Copy, PartialEq)]
pub enum Style {
    /// The main action of a screen or card.
    Primary,
    /// Every other action: bordered, same height as primary.
    Secondary,
    /// A destructive action that has already been confirmed (inside a dialog).
    Danger,
}

/// Blend `a` toward `b` by `t` (0..1).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// How long hover highlights take to fade, in seconds.
const HOVER_S: f32 = 0.12;

/// 0..1: how far a widget's hover highlight has faded in.
pub fn hover_t(ui: &Ui, resp: &Response, hovered: bool) -> f32 {
    ui.ctx()
        .animate_bool_with_time(resp.id.with("hover_fade"), hovered, HOVER_S)
}

/// Draw a button and return its response. `sense` is usually `Sense::click()`; the
/// press-and-hold Reveal button passes `click_and_drag` so holding is tracked.
pub fn button(ui: &mut Ui, style: Style, enabled: bool, text: &str, sense: Sense) -> Response {
    ui.add_enabled_ui(enabled, |ui| {
        let font = FontId::proportional(SIZE_BODY);
        let galley = ui
            .painter()
            .layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER);
        let size = Vec2::new((galley.size().x + 28.0).max(CONTROL_H), CONTROL_H);
        let (rect, resp) = ui.allocate_exact_size(size, sense);
        if ui.is_rect_visible(rect) {
            let hovered = enabled && resp.hovered();
            let pressed = enabled && resp.is_pointer_button_down_on();
            let (base, border, fg) = match style {
                _ if !enabled => (RAISED, BORDER, MUTED),
                Style::Primary => (ACCENT, ACCENT, Color32::WHITE),
                Style::Danger => (DANGER, DANGER, Color32::WHITE),
                Style::Secondary => (RAISED, BORDER, TEXT),
            };
            let h = hover_t(ui, &resp, hovered);
            let fill = match (style, pressed) {
                (Style::Secondary, true) => ACCENT_DIM,
                (_, true) => mix(base, Color32::BLACK, 0.15),
                (Style::Secondary, false) => mix(base, HOVER, h),
                (_, false) => mix(base, mix(base, Color32::WHITE, 0.12), h),
            };
            let border = if style == Style::Secondary && enabled {
                mix(border, mix(BORDER, ACCENT, 0.6), h)
            } else {
                border
            };
            let p = ui.painter();
            p.rect(
                rect,
                RADIUS,
                fill,
                Stroke::new(1.0, border),
                StrokeKind::Inside,
            );
            if resp.has_focus() {
                p.rect_stroke(
                    rect.expand(2.0),
                    RADIUS + 2,
                    Stroke::new(2.0, ACCENT.gamma_multiply(0.7)),
                    StrokeKind::Outside,
                );
            }
            let pos = rect.center() - galley.size() / 2.0
                + Vec2::new(0.0, if pressed { 1.0 } else { 0.0 });
            p.galley(pos, galley, fg);
        }
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, text));
        if enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        }
    })
    .inner
}

pub fn primary(ui: &mut Ui, enabled: bool, text: &str) -> Response {
    button(ui, Style::Primary, enabled, text, Sense::click())
}

pub fn danger(ui: &mut Ui, enabled: bool, text: &str) -> Response {
    button(ui, Style::Danger, enabled, text, Sense::click())
}

pub fn secondary(ui: &mut Ui, enabled: bool, text: &str) -> Response {
    button(ui, Style::Secondary, enabled, text, Sense::click())
}

/// A square icon-only button with a tooltip. `color` tints the icon on hover.
pub fn icon_button(ui: &mut Ui, icon: &str, tooltip: &str, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(CONTROL_H), Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let pressed = resp.is_pointer_button_down_on();
        let h = hover_t(ui, &resp, hovered);
        let p = ui.painter();
        p.rect(
            rect,
            RADIUS,
            if pressed {
                soft(color)
            } else {
                RAISED.gamma_multiply(h)
            },
            Stroke::new(1.0, mix(BORDER, color, h)),
            StrokeKind::Inside,
        );
        if resp.has_focus() {
            p.rect_stroke(
                rect.expand(2.0),
                RADIUS + 2,
                Stroke::new(2.0, ACCENT.gamma_multiply(0.7)),
                StrokeKind::Outside,
            );
        }
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            icon,
            FontId::proportional(17.0),
            mix(WEAK, color, h),
        );
    }
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tooltip));
    resp.on_hover_text(tooltip)
        .on_hover_cursor(CursorIcon::PointingHand)
}

/// A select box drawn like a text field (same height, fill and border), with a list of
/// `options` in a pop-up. Returns the index picked this frame.
pub fn dropdown(
    ui: &mut Ui,
    id: &str,
    width: f32,
    current: usize,
    options: &[String],
) -> Option<usize> {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, CONTROL_H), Sense::click());
    let open = egui::Popup::is_id_open(ui.ctx(), egui::Id::unique(("dropdown", id)));
    if ui.is_rect_visible(rect) {
        let h = hover_t(ui, &resp, resp.hovered());
        let border = if open {
            ACCENT
        } else {
            mix(BORDER, mix(BORDER, ACCENT, 0.6), h)
        };
        let p = ui.painter();
        p.rect(
            rect,
            RADIUS,
            INPUT,
            Stroke::new(1.0, border),
            StrokeKind::Inside,
        );
        let caret = if open {
            egui_phosphor::regular::CARET_UP
        } else {
            egui_phosphor::regular::CARET_DOWN
        };
        let cr = p.text(
            egui::pos2(rect.right() - 12.0, rect.center().y),
            Align2::RIGHT_CENTER,
            caret,
            FontId::proportional(14.0),
            mix(WEAK, TEXT, h),
        );
        let text = options.get(current).cloned().unwrap_or_default();
        let mut job = LayoutJob::single_section(
            text,
            TextFormat::simple(FontId::proportional(SIZE_BODY), TEXT),
        );
        job.wrap = TextWrapping::truncate_at_width((cr.left() - rect.left() - 22.0).max(10.0));
        let galley = p.layout_job(job);
        p.galley(
            egui::pos2(rect.left() + 12.0, rect.center().y - galley.size().y / 2.0),
            galley,
            TEXT,
        );
    }
    let label = options.get(current).cloned().unwrap_or_default();
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::ComboBox, true, &label));
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let mut picked = None;
    egui::Popup::from_toggle_button_response(&resp)
        .id(egui::Id::unique(("dropdown", id)))
        .width(width)
        // Close only on a click outside; a pick closes it below. (CloseOnClick would close
        // the list before the clicked row saw the click.)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(width - 12.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            egui::ScrollArea::vertical()
                .max_height(280.0)
                .show(ui, |ui| {
                    for (i, o) in options.iter().enumerate() {
                        if option_row(ui, o, i == current).clicked() {
                            picked = Some(i);
                        }
                    }
                });
        });
    if picked.is_some() {
        egui::Popup::close_id(ui.ctx(), egui::Id::unique(("dropdown", id)));
    }
    picked
}

/// One row of a dropdown list: left-aligned text, a check on the current choice.
fn option_row(ui: &mut Ui, text: &str, selected: bool) -> Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
    let h = hover_t(ui, &resp, resp.hovered());
    let fill = if selected {
        mix(ACCENT_DIM, HOVER, h * 0.5)
    } else {
        RAISED.gamma_multiply(h)
    };
    let p = ui.painter();
    p.rect(rect, 6, fill, Stroke::NONE, StrokeKind::Inside);
    p.text(
        egui::pos2(rect.left() + 10.0, rect.center().y),
        Align2::LEFT_CENTER,
        text,
        FontId::proportional(SIZE_BODY),
        if selected { Color32::WHITE } else { TEXT },
    );
    if selected {
        p.text(
            egui::pos2(rect.right() - 10.0, rect.center().y),
            Align2::RIGHT_CENTER,
            egui_phosphor::regular::CHECK,
            FontId::proportional(14.0),
            ACCENT,
        );
    }
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, selected, text));
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// A plain text link-style button (language switch and similar).
pub fn link(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Button::new(RichText::new(text).color(WEAK)).frame(false))
        .on_hover_cursor(CursorIcon::PointingHand)
}

// ---------------------------------------------------------------- navigation

/// A full-width sidebar row: icon, label (cut off with … when long) and a count on the
/// right. Returns true when clicked.
pub fn nav_item(ui: &mut Ui, icon: &str, text: &str, count: Option<usize>, active: bool) -> bool {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::click());
    let hovered = resp.hovered();
    let h = hover_t(ui, &resp, hovered);
    let a = ui
        .ctx()
        .animate_bool_with_time(resp.id.with("active_fade"), active, HOVER_S * 1.5);
    let p = ui.painter();
    p.rect(
        rect,
        RADIUS,
        if a > 0.0 {
            mix(RAISED, ACCENT_DIM, a).gamma_multiply(a.max(h))
        } else {
            RAISED.gamma_multiply(h)
        },
        if active {
            Stroke::new(1.0, ACCENT)
        } else {
            Stroke::NONE
        },
        StrokeKind::Inside,
    );
    let fg = if active { Color32::WHITE } else { TEXT };
    let left = rect.left() + 12.0;
    p.text(
        egui::pos2(left + 8.0, rect.center().y),
        Align2::CENTER_CENTER,
        icon,
        FontId::proportional(15.0),
        if active { Color32::WHITE } else { WEAK },
    );
    let mut right = rect.right() - 12.0;
    if let Some(n) = count {
        let r = p.text(
            egui::pos2(right, rect.center().y),
            Align2::RIGHT_CENTER,
            n.to_string(),
            FontId::proportional(SIZE_SMALL),
            if active { Color32::WHITE } else { WEAK },
        );
        right = r.left() - 8.0;
    }
    let text_left = left + 26.0;
    let mut job = LayoutJob::single_section(
        text.to_owned(),
        TextFormat::simple(FontId::proportional(14.0), fg),
    );
    job.wrap = TextWrapping::truncate_at_width((right - text_left).max(10.0));
    let galley = p.layout_job(job);
    let y = rect.center().y - galley.size().y / 2.0;
    p.galley(egui::pos2(text_left, y), galley, fg);
    resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

/// A small heading over a group of sidebar rows.
pub fn nav_heading(ui: &mut Ui, text: &str) {
    ui.add_space(GAP_L);
    ui.label(RichText::new(text).size(11.5).color(WEAK).strong());
    ui.add_space(2.0);
}

// ---------------------------------------------------------------- small pieces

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

/// The label above a field.
pub fn label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).color(WEAK).size(13.0));
}

/// Labelled text field stacked vertically, full width of its column.
pub fn field(ui: &mut Ui, label_text: &str, edit: egui::TextEdit<'_>) -> Response {
    label(ui, label_text);
    ui.add(
        edit.desired_width(f32::INFINITY)
            .margin(Margin::symmetric(10, 8)),
    )
}

/// A coloured message box (warnings, the tamper notice).
pub fn callout(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(soft(color))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.6)))
        .corner_radius(10)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
}
