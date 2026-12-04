//! Minimal civil-date helpers so expiry badges need no date crate.
#![forbid(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Parse `YYYY-MM-DD` into days since the epoch.
pub fn parse_ymd(s: &str) -> Option<i64> {
    let mut it = s.trim().splitn(3, '-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let days = days_from_civil(y, m, d);
    // Reject dates like 2026-02-31 that roll over.
    (civil_from_days(days) == (y, m, d)).then_some(days)
}

pub fn today_days() -> i64 {
    now_unix().div_euclid(86_400)
}

pub fn format_ymd(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// Day of the week, 0 = Monday … 6 = Sunday (1970-01-01 was a Thursday).
pub fn weekday(days: i64) -> u32 {
    (days + 3).rem_euclid(7) as u32
}

/// The same day `n` months later (or earlier), kept inside the target month:
/// 31 January + 1 month is 28 or 29 February.
pub fn add_months(days: i64, n: i64) -> i64 {
    let (y, m, d) = civil_from_days(days);
    let total = y * 12 + i64::from(m) - 1 + n;
    let (ny, nm) = (total.div_euclid(12), (total.rem_euclid(12) + 1) as u32);
    days_from_civil(ny, nm, d.min(days_in_month(ny, nm)))
}

pub fn format_unix_date(secs: i64) -> String {
    format_ymd(secs.div_euclid(86_400))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    None,
    Ok { days_left: i64 },
    Soon { days_left: i64 },
    Expired { days_ago: i64 },
    Invalid,
}

/// Red when expired, yellow within 30 days.
pub fn expiry_status(expires_at: &str, today: i64) -> Expiry {
    if expires_at.trim().is_empty() {
        return Expiry::None;
    }
    match parse_ymd(expires_at) {
        None => Expiry::Invalid,
        Some(d) if d < today => Expiry::Expired {
            days_ago: today - d,
        },
        Some(d) if d - today <= 30 => Expiry::Soon {
            days_left: d - today,
        },
        Some(d) => Expiry::Ok {
            days_left: d - today,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_validation() {
        let d = parse_ymd("2026-12-04").unwrap();
        assert_eq!(format_ymd(d), "2026-12-04");
        assert_eq!(parse_ymd("1970-01-01"), Some(0));
        assert_eq!(parse_ymd("2026-02-31"), None);
        assert_eq!(parse_ymd("nope"), None);
    }

    #[test]
    fn calendar_helpers() {
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(2100, 2), 28);
        assert_eq!(weekday(0), 3); // 1970-01-01, Thursday
        assert_eq!(weekday(parse_ymd("2026-12-07").unwrap()), 0); // Monday
        let jan31 = parse_ymd("2026-01-31").unwrap();
        assert_eq!(format_ymd(add_months(jan31, 1)), "2026-02-28");
        assert_eq!(format_ymd(add_months(jan31, 12)), "2027-01-31");
        assert_eq!(format_ymd(add_months(jan31, -2)), "2025-11-30");
    }

    #[test]
    fn badges() {
        let t = parse_ymd("2026-12-04").unwrap();
        assert_eq!(expiry_status("", t), Expiry::None);
        assert_eq!(
            expiry_status("2026-12-03", t),
            Expiry::Expired { days_ago: 1 }
        );
        assert_eq!(
            expiry_status("2027-01-03", t),
            Expiry::Soon { days_left: 30 }
        );
        assert_eq!(expiry_status("2027-01-04", t), Expiry::Ok { days_left: 31 });
    }
}
