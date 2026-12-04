//! Expiry date input: a text field (YYYY-MM-DD) with a calendar pop-up and quick choices
//! (+30 days, +90 days, +6 months, +1 year, never). The stored value stays `YYYY-MM-DD`,
//! or empty for "never expires".
#![forbid(unsafe_code)]

use eframe::egui::{
    self, Align2, Color32, CursorIcon, FontId, Id, Margin, Popup, PopupCloseBehavior, RichText,
    Sense, Stroke, StrokeKind, Vec2,
};
use egui_phosphor::regular as I;
use keyvault::dates;

use crate::theme::{self, ACCENT, ACCENT_DIM, BORDER, MUTED, TEXT, WEAK};

const MONTHS_TH: [&str; 12] = [
    "มกราคม",
    "กุมภาพันธ์",
    "มีนาคม",
    "เมษายน",
    "พฤษภาคม",
    "มิถุนายน",
    "กรกฎาคม",
    "สิงหาคม",
    "กันยายน",
    "ตุลาคม",
    "พฤศจิกายน",
    "ธันวาคม",
];
const MONTHS_EN: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS_TH: [&str; 7] = ["จ", "อ", "พ", "พฤ", "ศ", "ส", "อา"];
const DAYS_EN: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];

const CELL: Vec2 = Vec2::new(36.0, 32.0);

/// Draw the expiry input. Returns true when the value changed.
pub fn date_field(ui: &mut egui::Ui, id: &str, value: &mut String, thai: bool) -> bool {
    let t = |th: &'static str, en: &'static str| if thai { th } else { en };
    let before = value.clone();
    let today = dates::today_days();
    let picked = dates::parse_ymd(value);

    ui.horizontal(|ui| {
        let btn_w = theme::CONTROL_H;
        let field_w = (ui.available_width() - btn_w - ui.spacing().item_spacing.x).max(80.0);
        ui.add(
            egui::TextEdit::singleline(value)
                .hint_text(t("ไม่หมดอายุ", "Never expires"))
                .desired_width(field_w)
                .margin(Margin::symmetric(10, 8)),
        );
        let btn = theme::icon_button(
            ui,
            I::CALENDAR_BLANK,
            t("เลือกจากปฏิทิน", "Pick from a calendar"),
            ACCENT,
        );
        let month_id = Id::unique(("date_month", id));
        let mode_id = Id::unique(("date_mode", id));
        if btn.clicked() {
            // Open on the chosen date's month, or this month, showing days.
            let (y, m, _) = dates::civil_from_days(picked.unwrap_or(today));
            ui.memory_mut(|mem| {
                mem.data.insert_temp(month_id, (y, m));
                mem.data.insert_temp(mode_id, false);
            });
        }
        let popup_id = Popup::default_response_id(&btn);
        Popup::from_toggle_button_response(&btn)
            .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                let (mut y, mut m) = ui
                    .memory(|mem| mem.data.get_temp::<(i64, u32)>(month_id))
                    .unwrap_or_else(|| {
                        let (y, m, _) = dates::civil_from_days(picked.unwrap_or(today));
                        (y, m)
                    });
                let mut months = ui
                    .memory(|mem| mem.data.get_temp::<bool>(mode_id))
                    .unwrap_or(false);
                ui.set_width(CELL.x * 7.0 + 6.0 * 2.0);
                ui.spacing_mut().item_spacing = Vec2::new(2.0, 2.0);
                if months {
                    if month_grid(ui, &mut y, &mut m, picked, today, thai) {
                        months = false;
                    }
                } else if let Some(day) =
                    calendar(ui, &mut y, &mut m, &mut months, picked, today, thai)
                {
                    *value = dates::format_ymd(day);
                    Popup::close_id(ui.ctx(), popup_id);
                }
                ui.memory_mut(|mem| {
                    mem.data.insert_temp(month_id, (y, m));
                    mem.data.insert_temp(mode_id, months);
                });
            });
    });

    // Quick choices, counted from today.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
        let choices: [(&str, Option<i64>); 5] = [
            (t("+30 วัน", "+30 days"), Some(today + 30)),
            (t("+90 วัน", "+90 days"), Some(today + 90)),
            (t("+6 เดือน", "+6 months"), Some(dates::add_months(today, 6))),
            (t("+1 ปี", "+1 year"), Some(dates::add_months(today, 12))),
            (t("ไม่หมดอายุ", "Never"), None),
        ];
        for (label, day) in choices {
            let selected = match day {
                Some(d) => picked == Some(d),
                None => value.trim().is_empty(),
            };
            if chip(ui, label, selected).clicked() {
                *value = day.map(dates::format_ymd).unwrap_or_default();
            }
        }
    });
    *value != before
}

/// A small selectable chip.
pub fn chip(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let text = RichText::new(label)
        .size(12.5)
        .color(if selected { Color32::WHITE } else { WEAK });
    ui.add(
        egui::Button::new(text)
            .fill(if selected { ACCENT_DIM } else { theme::CARD })
            .stroke(Stroke::new(1.0, if selected { ACCENT } else { BORDER }))
            .corner_radius(12)
            .min_size(Vec2::new(0.0, 26.0)),
    )
    .on_hover_cursor(CursorIcon::PointingHand)
}

fn step(y: &mut i64, m: &mut u32, n: i64) {
    let d = dates::add_months(dates::days_from_civil(*y, *m, 1), n);
    let (ny, nm, _) = dates::civil_from_days(d);
    *y = ny;
    *m = nm;
}

fn month_name(m: u32, thai: bool) -> &'static str {
    if thai {
        MONTHS_TH[m as usize - 1]
    } else {
        MONTHS_EN[m as usize - 1]
    }
}

/// One month of days. The header steps a month (single arrows) or a year (double arrows),
/// and its title opens the month and year picker. Returns the day clicked, as days since
/// the epoch.
fn calendar(
    ui: &mut egui::Ui,
    y: &mut i64,
    m: &mut u32,
    months: &mut bool,
    picked: Option<i64>,
    today: i64,
    thai: bool,
) -> Option<i64> {
    let mut clicked = None;
    let t = |th: &'static str, en: &'static str| if thai { th } else { en };

    ui.horizontal(|ui| {
        if nav(ui, I::CARET_DOUBLE_LEFT, t("ปีก่อน", "Previous year")).clicked() {
            step(y, m, -12);
        }
        if nav(ui, I::CARET_LEFT, t("เดือนก่อน", "Previous month")).clicked() {
            step(y, m, -1);
        }
        let title = format!("{} {y}  {}", month_name(*m, thai), I::CARET_DOWN);
        if title_button(ui, &title, CELL.x * 3.0 + 4.0)
            .on_hover_text(t("เลือกเดือนและปี", "Choose month and year"))
            .clicked()
        {
            *months = true;
        }
        if nav(ui, I::CARET_RIGHT, t("เดือนถัดไป", "Next month")).clicked() {
            step(y, m, 1);
        }
        if nav(ui, I::CARET_DOUBLE_RIGHT, t("ปีถัดไป", "Next year")).clicked() {
            step(y, m, 12);
        }
    });
    ui.add_space(4.0);

    let days = if thai { DAYS_TH } else { DAYS_EN };
    ui.horizontal(|ui| {
        for (i, d) in days.iter().enumerate() {
            ui.add_sized(
                CELL,
                egui::Label::new(RichText::new(*d).size(12.0).color(if i >= 5 {
                    MUTED
                } else {
                    WEAK
                })),
            );
        }
    });

    let first = dates::days_from_civil(*y, *m, 1);
    let lead = dates::weekday(first) as i64;
    let len = i64::from(dates::days_in_month(*y, *m));
    for week in 0..6 {
        let start = week * 7 - lead;
        if start >= len {
            break;
        }
        ui.horizontal(|ui| {
            for col in 0..7 {
                let n = start + col;
                if n < 0 || n >= len {
                    ui.allocate_exact_size(CELL, Sense::hover());
                    continue;
                }
                let day = first + n;
                if day_cell(ui, (n + 1) as u32, picked == Some(day), day == today).clicked() {
                    clicked = Some(day);
                }
            }
        });
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if theme::secondary(ui, true, if thai { "วันนี้" } else { "Today" }).clicked() {
            clicked = Some(today);
        }
    });
    clicked
}

/// The month and year picker: a year stepper, the twelve months, and a row of the next few
/// years. Returns true when a month was chosen (back to the days).
fn month_grid(
    ui: &mut egui::Ui,
    y: &mut i64,
    m: &mut u32,
    picked: Option<i64>,
    today: i64,
    thai: bool,
) -> bool {
    let t = |th: &'static str, en: &'static str| if thai { th } else { en };
    let mut done = false;
    let (ty, tm, _) = dates::civil_from_days(today);
    let picked_ym = picked.map(|d| {
        let (py, pm, _) = dates::civil_from_days(d);
        (py, pm)
    });

    ui.horizontal(|ui| {
        if nav(ui, I::CARET_LEFT, t("ปีก่อน", "Previous year")).clicked() {
            *y -= 1;
        }
        ui.add_sized(
            [CELL.x * 5.0 + 8.0, CELL.y],
            egui::Label::new(RichText::new(y.to_string()).strong().size(15.0)),
        );
        if nav(ui, I::CARET_RIGHT, t("ปีถัดไป", "Next year")).clicked() {
            *y += 1;
        }
    });
    ui.add_space(4.0);

    // Twelve months, three to a row.
    let w = (CELL.x * 7.0 + 2.0 * 6.0 - 2.0 * 2.0) / 3.0;
    for row in 0..4u32 {
        ui.horizontal(|ui| {
            for col in 0..3u32 {
                let mm = row * 3 + col + 1;
                let selected = picked_ym == Some((*y, mm));
                let current = (*y, mm) == (ty, tm);
                if cell(
                    ui,
                    Vec2::new(w, CELL.y),
                    month_name(mm, thai),
                    selected,
                    current,
                )
                .clicked()
                {
                    *m = mm;
                    done = true;
                }
            }
        });
    }

    // Quick years: this year and the next four (one row).
    ui.add_space(6.0);
    ui.label(RichText::new(t("ปี", "Year")).size(12.0).color(WEAK));
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
        for yy in ty..=ty + 4 {
            if chip(ui, &yy.to_string(), yy == *y).clicked() {
                *y = yy;
            }
        }
    });
    done
}

/// The clickable "Month Year" title of the day view.
fn title_button(ui: &mut egui::Ui, text: &str, w: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, CELL.y), Sense::click());
    let h = theme::hover_t(ui, &resp, resp.hovered());
    ui.painter().rect(
        rect,
        6,
        theme::RAISED.gamma_multiply(h),
        Stroke::NONE,
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::proportional(14.0),
        TEXT,
    );
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// A month cell in the month picker.
fn cell(
    ui: &mut egui::Ui,
    size: Vec2,
    text: &str,
    selected: bool,
    current: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let h = theme::hover_t(ui, &resp, resp.hovered());
    let fill = if selected {
        ACCENT
    } else {
        theme::RAISED.gamma_multiply(h)
    };
    let stroke = if current && !selected {
        Stroke::new(1.0, ACCENT)
    } else {
        Stroke::NONE
    };
    ui.painter()
        .rect(rect.shrink(1.0), 6, fill, stroke, StrokeKind::Inside);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::proportional(13.5),
        if selected { Color32::WHITE } else { TEXT },
    );
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

fn nav(ui: &mut egui::Ui, icon: &str, tooltip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(CELL, Sense::click());
    let hovered = resp.hovered();
    ui.painter().rect(
        rect,
        6,
        if hovered {
            theme::RAISED
        } else {
            Color32::TRANSPARENT
        },
        Stroke::NONE,
        StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        icon,
        FontId::proportional(16.0),
        if hovered { TEXT } else { WEAK },
    );
    resp.on_hover_text(tooltip)
        .on_hover_cursor(CursorIcon::PointingHand)
}

fn day_cell(ui: &mut egui::Ui, n: u32, selected: bool, today: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(CELL, Sense::click());
    let hovered = resp.hovered();
    let fill = if selected {
        ACCENT
    } else if hovered {
        theme::RAISED
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if today && !selected {
        Stroke::new(1.0, ACCENT)
    } else {
        Stroke::NONE
    };
    ui.painter()
        .rect(rect.shrink(1.0), 6, fill, stroke, StrokeKind::Inside);
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        n.to_string(),
        FontId::proportional(13.5),
        if selected { Color32::WHITE } else { TEXT },
    );
    resp.on_hover_cursor(CursorIcon::PointingHand)
}
