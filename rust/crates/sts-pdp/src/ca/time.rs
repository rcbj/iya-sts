// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_time.ts`: a time zone's clock, for a time window.
//!
//! **A ZONE NOBODY KNOWS IS REFUSED**, never read as the server's own.
//! Everything here runs inside a decision: a hot path, so nothing carries a
//! span (the logging rule's exemption).

use chrono::{DateTime, Datelike, FixedOffset, TimeZone, Timelike, Utc};
use serde_json::Value;

use crate::js;

/// What a zone's wall clock reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    /// Minutes since midnight.
    pub minutes: u32,
    /// 0 is Sunday.
    pub dow: u32,
    pub date: String,
}

enum Zone {
    Named(chrono_tz::Tz),
    Offset(FixedOffset),
}

/// `+05:30`, `-0800` or `+01`, which `Intl` takes beside the names.
fn offset_of(zone: &str) -> Option<FixedOffset> {
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest = &zone[1..];
    let digits: String = match rest.len() {
        2 | 4 => rest.to_string(),
        5 if rest.as_bytes()[2] == b':' => rest.replacen(':', "", 1),
        _ => return None,
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = digits[..2].parse().ok()?;
    let minutes: i32 = digits.get(2..).unwrap_or("0").parse().unwrap_or(0);
    if hours > 23 || minutes > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (hours * 3600 + minutes * 60))
}

fn zone_of(zone: &str) -> Option<Zone> {
    if let Ok(named) = chrono_tz::Tz::from_str_insensitive(zone) {
        return Some(Zone::Named(named));
    }
    offset_of(zone).map(Zone::Offset)
}

/// `zoneKey()`: a zone's name inside an attribute id.
pub fn zone_key(zone: &str) -> String {
    zone.replace('/', "_")
}

/// `zoneOk()`.
pub fn zone_ok(zone: &str) -> bool {
    zone_of(zone).is_some()
}

fn read<T: TimeZone>(at: &DateTime<T>) -> Clock {
    Clock {
        minutes: at.hour() * 60 + at.minute(),
        dow: at.weekday().num_days_from_sunday(),
        date: format!("{:04}-{:02}-{:02}", at.year(), at.month(), at.day()),
    }
}

/// `clock()`: what the zone's clock reads; `None` for a zone nobody knows.
pub fn clock(now: DateTime<Utc>, zone: &str) -> Option<Clock> {
    Some(match zone_of(zone)? {
        Zone::Named(zone) => read(&now.with_timezone(&zone)),
        Zone::Offset(zone) => read(&now.with_timezone(&zone)),
    })
}

/// `minutesOf()`: minutes from midnight, given as that or as `HH:MM`.
pub fn minutes_of(value: Option<&Value>) -> Option<u32> {
    if let Some(n) = value.and_then(Value::as_f64) {
        let whole = n.fract() == 0.0 && (0.0..=1439.0).contains(&n);
        // A number that is no minute is no `HH:MM` either.
        return whole.then_some(n as u32);
    }
    let text = js::defined(value);
    let (hour, minute) = text.split_once(':')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !(1..=2).contains(&hour.len())
        || minute.len() != 2
        || !digits(hour)
        || !digits(minute)
    {
        return None;
    }
    let (hour, minute): (u32, u32) = (hour.parse().ok()?, minute.parse().ok()?);
    (hour <= 23 && minute <= 59).then_some(hour * 60 + minute)
}

/// The instant a simulation names: an ISO date or date-time, or
/// milliseconds.
pub fn instant(value: Option<&Value>) -> Option<DateTime<Utc>> {
    match value {
        Some(Value::Number(ms)) => {
            DateTime::from_timestamp_millis(ms.as_f64()? as i64)
        }
        Some(Value::String(text)) => {
            if let Ok(at) = DateTime::parse_from_rfc3339(text) {
                return Some(at.with_timezone(&Utc));
            }
            let day: chrono::NaiveDate = text.parse().ok()?;
            Some(day.and_hms_opt(0, 0, 0)?.and_utc())
        }
        _ => None,
    }
}
