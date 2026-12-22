// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE LIMITS OF AN ACCESS RIGHT (`common/access_limits.ts`): an amount in
//! a currency, a count, the receivers, a repeating interval and a window —
//! their shape, whether one set asks for more than another, and the period
//! of an interval a moment falls in.
//!
//! An amount is counted in millionths as an integer, never as a float.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value as Json};

use crate::js;

/// The members this service understands, in the order they are shown.
pub const MEMBERS: [&str; 6] = [
    "amount", "currency", "count", "receiver", "interval", "window",
];
/// The digits after the point an amount may carry.
pub const FRACTION_DIGITS: usize = 6;
const UNIT: i128 = 1_000_000;
const MAX_RECEIVERS: usize = 64;
const MAX_RECEIVER_LENGTH: usize = 512;
const AVERAGE_MONTH_S: f64 = 2_629_746.0;
const DAY_S: i64 = 86_400;
/// The furthest a JavaScript Date reaches either side of 1970, in seconds.
const DATE_LIMIT_S: f64 = 8.64e12;

type Pattern = LazyLock<Option<Regex>>;

fn pattern(text: &str) -> Option<Regex> {
    Regex::new(text)
        .map_err(|e| tracing::error!("the pattern {text}: {e}"))
        .ok()
}

static RFC3339: Pattern = LazyLock::new(|| {
    pattern(
        "^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\
         (?:\\.[0-9]{1,9})?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$",
    )
});
static DURATION: Pattern = LazyLock::new(|| {
    pattern(
        "^P(?:([0-9]{1,7})Y)?(?:([0-9]{1,7})M)?(?:([0-9]{1,7})W)?\
         (?:([0-9]{1,7})D)?(?:T(?:([0-9]{1,7})H)?(?:([0-9]{1,7})M)?\
         (?:([0-9]{1,9})S)?)?$",
    )
});
static INTERVAL: Pattern =
    LazyLock::new(|| pattern("^R([0-9]{0,7})/([^/]{1,64})/(P[^/]{1,64})$"));

fn captures<'t>(
    pattern: &'static Pattern,
    text: &'t str,
) -> Option<regex::Captures<'t>> {
    pattern.as_ref().and_then(|p| p.captures(text))
}

/// A duration: calendar months, and seconds beside them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Duration {
    pub months: i64,
    pub seconds: i64,
}

/// A repeating interval; no repetitions is one without an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub repetitions: Option<i64>,
    pub start: i64,
    pub duration: Duration,
}

/// Where a moment falls in an interval.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Period {
    /// The period's number, its start and its end; an end past what a date
    /// can hold is `None`.
    Within {
        index: i64,
        start: Option<i64>,
        end: Option<i64>,
    },
    Before,
    After,
}

/// `units(value)`: a decimal string, or a number, in millionths.
#[tracing::instrument(level = "trace", skip_all)]
pub fn units(value: &Json) -> Option<i128> {
    let text = match value {
        Json::String(s) => s.clone(),
        Json::Number(n) => js::number(n.as_f64().filter(|n| *n >= 0.0)?),
        _ => return None,
    };
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => {
            if !(1..=FRACTION_DIGITS).contains(&fraction.len()) {
                return None;
            }
            (whole, fraction)
        }
        None => (text.as_str(), ""),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !(1..=18).contains(&whole.len()) || !digits(whole) || !digits(fraction) {
        return None;
    }
    let fraction: i128 = format!("{fraction:0<6}").parse().ok()?;
    Some(whole.parse::<i128>().ok()? * UNIT + fraction)
}

/// `decimal(units)`.
#[tracing::instrument(level = "trace")]
pub fn decimal(units: i128) -> String {
    let sign = if units < 0 { "-" } else { "" };
    let abs = units.unsigned_abs();
    let unit = UNIT.unsigned_abs();
    let fraction = format!("{:06}", abs % unit);
    let fraction = fraction.trim_end_matches('0');
    let point = if fraction.is_empty() { "" } else { "." };
    format!("{sign}{}{point}{fraction}", abs / unit)
}

/// The days from 1970-01-01 to a proleptic Gregorian date; a day past the
/// month's end runs into the next.
fn days_from(year: i64, month: i64, day: i64) -> i64 {
    let year = year + (month - 1).div_euclid(12);
    let month = (month - 1).rem_euclid(12) + 1;
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468 + day - 1
}

fn civil_from(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `timeOf(text)`: an RFC 3339 date-time in seconds.
#[tracing::instrument(level = "trace")]
pub fn time_of(text: &str) -> Option<i64> {
    let c = captures(&RFC3339, text)?;
    let n = |i: usize| {
        c.get(i)
            .and_then(|m| m.as_str().parse::<i64>().ok())
            .unwrap_or(0)
    };
    let (month, day, hour, minute, second) = (n(2), n(3), n(4), n(5), n(6));
    let midnight = hour == 24 && minute == 0 && second == 0;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(hour < 24 || midnight)
        || minute > 59
        || second > 59
        || n(8) > 23
        || n(9) > 59
    {
        return None;
    }
    let offset = (n(8) * 60 + n(9)) * 60;
    let offset = match c.get(7).map(|m| m.as_str()) {
        Some("-") => -offset,
        _ => offset,
    };
    let days = days_from(n(1), month, day);
    Some(days * DAY_S + hour * 3600 + minute * 60 + second - offset)
}

/// `durationOf(text)`: an ISO 8601 duration of whole units.
#[tracing::instrument(level = "trace")]
pub fn duration_of(text: &str) -> Option<Duration> {
    let c = captures(&DURATION, text).filter(|_| !text.ends_with('T'))?;
    let n = |i: usize| {
        c.get(i)
            .and_then(|m| m.as_str().parse::<i64>().ok())
            .unwrap_or(0)
    };
    let duration = Duration {
        months: n(1) * 12 + n(2),
        seconds: n(3) * 604_800 + n(4) * DAY_S + n(5) * 3600 + n(6) * 60 + n(7),
    };
    (duration.months + duration.seconds > 0).then_some(duration)
}

/// `intervalOf(text)`: an ISO 8601 repeating interval with a start.
#[tracing::instrument(level = "trace")]
pub fn interval_of(text: &str) -> Option<Interval> {
    let c = captures(&INTERVAL, text)?;
    let repetitions = match &c[1] {
        "" => None,
        digits => Some(digits.parse::<i64>().ok()?),
    };
    if repetitions == Some(0) {
        return None;
    }
    Some(Interval {
        repetitions,
        start: time_of(&c[2])?,
        duration: duration_of(&c[3])?,
    })
}

/// `after(start, duration, k)`: the start of period `k`, or `None` past
/// what a date can hold.
#[tracing::instrument(level = "trace")]
pub fn after(start: i64, duration: Duration, k: i64) -> Option<i64> {
    let mut at = start;
    if duration.months > 0 {
        let (year, month, day) = civil_from(start.div_euclid(DAY_S));
        let month = month.checked_add(duration.months.checked_mul(k)?)?;
        at = days_from(year, month, day)
            .checked_mul(DAY_S)?
            .checked_add(start.rem_euclid(DAY_S))?;
    }
    if (at as f64).abs() > DATE_LIMIT_S {
        return None;
    }
    at.checked_add(duration.seconds.checked_mul(k)?)
}

/// `new Date(at * 1000).toISOString()`.
#[tracing::instrument(level = "trace")]
pub fn date_text(at: i64) -> String {
    let (year, month, day) = civil_from(at.div_euclid(DAY_S));
    let rest = at.rem_euclid(DAY_S);
    let year = match year {
        0..=9999 => format!("{year:04}"),
        _ if year < 0 => format!("-{:06}", -year),
        _ => format!("+{year:06}"),
    };
    format!(
        "{year}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// `periodAt(interval, now)`.
#[tracing::instrument(level = "debug")]
pub fn period_at(interval: &Interval, now: i64) -> Period {
    let Interval {
        repetitions,
        start,
        duration,
    } = *interval;
    if now < start {
        return Period::Before;
    }
    let span =
        duration.months as f64 * AVERAGE_MONTH_S + duration.seconds as f64;
    let mut index = ((now - start) as f64 / span).floor() as i64;
    // The average month put the guess at most a few periods out.
    for _ in 0..8 {
        if after(start, duration, index).is_some_and(|at| at > now) {
            index -= 1;
        }
    }
    for _ in 0..8 {
        if after(start, duration, index + 1).is_some_and(|at| at <= now) {
            index += 1;
        }
    }
    let index = index.max(0);
    if repetitions.is_some_and(|most| index >= most) {
        return Period::After;
    }
    Period::Within {
        index,
        start: after(start, duration, index),
        end: after(start, duration, index + 1),
    }
}

/// `receiversOf(limits)`: the receivers a right is limited to, if it is.
#[tracing::instrument(level = "trace", skip_all)]
pub fn receivers_of(limits: &Json) -> Option<Vec<String>> {
    limits.get("receiver").map(|value| match value {
        Json::Array(list) => list.iter().map(js::string).collect(),
        one => vec![js::string(one)],
    })
}

fn is_currency(value: &Json) -> bool {
    value.as_str().is_some_and(|text| {
        text.len() == 3 && text.bytes().all(|b| b.is_ascii_uppercase())
    })
}

fn window_holds(window: &Json) -> bool {
    let Some(map) = window.as_object().filter(|m| !m.is_empty()) else {
        return false;
    };
    let end = |name: &str| map.get(name).map(|v| v.as_str().and_then(time_of));
    let (before, after) = (end("notBefore"), end("notAfter"));
    map.keys().all(|k| k == "notBefore" || k == "notAfter")
        && before != Some(None)
        && after != Some(None)
        && match (before.flatten(), after.flatten()) {
            (Some(from), Some(to)) => from < to,
            _ => true,
        }
}

/// `problem(limits)`: what is wrong with a set of limits, if anything.
#[tracing::instrument(level = "debug", skip_all)]
pub fn problem(limits: &Json) -> Option<String> {
    let Some(map) = limits.as_object() else {
        return Some("limits is not a JSON object".to_string());
    };
    let amount = map.get("amount");
    let currency = map.get("currency");
    let receiver_holds = |value: &Json| {
        let list = match value {
            Json::Array(list) => list.as_slice(),
            one => std::slice::from_ref(one),
        };
        (1..=MAX_RECEIVERS).contains(&list.len())
            && list.iter().all(|one| {
                one.as_str().is_some_and(|text| {
                    !text.is_empty()
                        && js::len(text) <= MAX_RECEIVER_LENGTH
                        && !js::has_control(text)
                })
            })
    };
    let why = if amount.is_some_and(|a| units(a).is_none()) {
        format!(
            "limits.amount must be a non-negative decimal of at most 18 \
             integer and {FRACTION_DIGITS} fraction digits"
        )
    } else if amount.is_some() != currency.is_some() {
        "limits.amount and limits.currency come together: an amount is in \
         a currency, and a currency limits nothing alone"
            .to_string()
    } else if currency.is_some_and(|c| !is_currency(c)) {
        "limits.currency must be an ISO 4217 code of three capital letters"
            .to_string()
    } else if map.get("count").is_some_and(|n| {
        !n.as_f64().is_some_and(|n| {
            n.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&n)
        })
    }) {
        "limits.count must be a non-negative integer".to_string()
    } else if map.get("receiver").is_some_and(|r| !receiver_holds(r)) {
        format!(
            "limits.receiver must be a non-empty string, or an array of 1 \
             to {MAX_RECEIVERS} of them, with no control character"
        )
    } else if map
        .get("interval")
        .is_some_and(|i| i.as_str().and_then(interval_of).is_none())
    {
        "limits.interval must be an ISO 8601 repeating interval \"R[n]/<RFC \
         3339 start>/<duration>\" of whole units, n at least 1 where given"
            .to_string()
    } else if map.get("window").is_some_and(|w| !window_holds(w)) {
        "limits.window must be an object of \"notBefore\" and/or \
         \"notAfter\", each an RFC 3339 date-time, the first earlier"
            .to_string()
    } else {
        return None;
    };
    Some(why)
}

fn member_raised(
    name: &str,
    was: &Json,
    now: &Json,
    original: &Json,
    proposed: &Json,
) -> Option<String> {
    let time = |of: &Json, end: &str| of[end].as_str().and_then(time_of);
    match name {
        "amount" => (!matches!(
            (units(was), units(now)),
            (Some(a), Some(b)) if b <= a
        ))
        .then(|| format!("limits.amount is more than {}", js::string(was))),
        "currency" => (now != was)
            .then(|| format!("limits.currency must stay {}", js::string(was))),
        "count" => (!matches!(
            (was.as_f64(), now.as_f64()),
            (Some(a), Some(b)) if b <= a
        ))
        .then(|| format!("limits.count is more than {}", js::string(was))),
        "receiver" => {
            let from = receivers_of(original).unwrap_or_default();
            let to = receivers_of(proposed).unwrap_or_default();
            to.iter().any(|one| !from.contains(one)).then(|| {
                "limits.receiver names somebody the original does not"
                    .to_string()
            })
        }
        "interval" => {
            let read = |v: &Json| v.as_str().and_then(interval_of);
            let (a, b) = match (read(was), read(now)) {
                (Some(a), Some(b)) if a.start == b.start => (a, b),
                _ => {
                    return Some(
                        "limits.interval must keep its start".to_string(),
                    )
                }
            };
            if b.duration.months < a.duration.months
                || b.duration.seconds < a.duration.seconds
            {
                return Some(
                    "limits.interval's period is shorter, and a shorter \
                     period resets the budget more often"
                        .to_string(),
                );
            }
            a.repetitions
                .filter(|most| b.repetitions.is_none_or(|n| n > *most))
                .map(|most| {
                    format!(
                        "limits.interval repeats more often than {most} times"
                    )
                })
        }
        "window" => {
            let wider = time(was, "notBefore").is_some_and(|from| {
                time(now, "notBefore").is_none_or(|n| n < from)
            }) || time(was, "notAfter")
                .is_some_and(|to| time(now, "notAfter").is_none_or(|n| n > to));
            wider
                .then(|| "limits.window is wider than the original".to_string())
        }
        _ => (!js::same(was, now)).then(|| {
            format!(
                "limits.{name} is the API's own member, and this service \
                 cannot say what lowering it would mean"
            )
        }),
    }
}

/// `raised(original, proposed)`: why the proposed limits are not within the
/// original's, if they are not. No original limits nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn raised(
    original: Option<&Json>,
    proposed: Option<&Json>,
) -> Option<String> {
    let original = original.filter(|v| !v.is_null())?;
    let Some(proposed) = proposed.filter(|v| !v.is_null()) else {
        return Some(
            "the limits were removed, and no limit is the most of all"
                .to_string(),
        );
    };
    if let Some(why) = problem(proposed) {
        return Some(why);
    }
    // Limits nobody can read cannot be shown to have been kept.
    let (Some(was), Some(now)) = (original.as_object(), proposed.as_object())
    else {
        return Some("limits is not a JSON object".to_string());
    };
    let names = js::keys(was);
    if let Some(gone) = names.iter().find(|k| !now.contains_key(**k)) {
        return Some(format!("limits.{gone} was removed"));
    }
    let added = js::keys(now).into_iter().find(|k| {
        !was.contains_key(*k) && (!MEMBERS.contains(k) || *k == "interval")
    });
    if let Some(name) = added {
        let why = if name == "interval" {
            "a reset is more to spend, not less"
        } else {
            "this service does not know what it would mean"
        };
        return Some(format!("limits.{name} cannot be added: {why}"));
    }
    names.into_iter().find_map(|name| {
        member_raised(name, &was[name], &now[name], original, proposed)
    })
}

/// `rows(limits)`: the limits as a page shows them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rows(limits: &Json) -> Vec<Json> {
    let empty = Map::new();
    let map = limits.as_object().unwrap_or(&empty);
    let place = |k: &str| {
        MEMBERS
            .iter()
            .position(|m| *m == k)
            .unwrap_or(MEMBERS.len())
    };
    let mut names = js::keys(map);
    names.sort_by(|a, b| {
        place(a).cmp(&place(b)).then_with(|| js::compare(a, b))
    });
    names
        .into_iter()
        .map(|k| {
            let v = &map[k];
            let (label, text) = match k {
                "amount" => {
                    let of = map
                        .get("currency")
                        .filter(|c| js::truthy(c))
                        .map(|c| format!(" {}", js::string(c)));
                    let of = of.unwrap_or_default();
                    ("At most", format!("{}{of}", js::string(v)))
                }
                "currency" => ("In", js::string(v)),
                "count" => {
                    let s = if v.as_f64() == Some(1.0) { "" } else { "s" };
                    ("At most", format!("{} operation{s}", js::string(v)))
                }
                "receiver" => (
                    "Only to",
                    receivers_of(limits).unwrap_or_default().join(", "),
                ),
                "interval" => ("Resetting every", js::string(v)),
                "window" if v.is_object() || v.is_array() => {
                    let end = |name: &str, word: &str| {
                        v.get(name)
                            .filter(|one| js::truthy(one))
                            .map(|one| format!("{word} {}", js::string(one)))
                    };
                    let ends: Vec<String> =
                        [end("notBefore", "from"), end("notAfter", "until")]
                            .into_iter()
                            .flatten()
                            .collect();
                    ("Only", ends.join(" "))
                }
                other => (other, js::stringify(v)),
            };
            json!({ "member": k, "label": label, "value": text })
        })
        .collect()
}
