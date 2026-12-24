// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a report's rows lean on in JavaScript: how a value is written, how
//! two strings compare, and what `Date.parse()` makes of a timestamp.
//!
//! Each is asked for every cell of every row, so none carries a span.

use serde_json::Value as Json;
use sts_xacml::value::js_number_string as js_number;

/// A string as `JSON.stringify()` writes it, which is serde's own way.
// A hot path: no span.
fn js_string(text: &str) -> String {
    Json::from(text).to_string()
}

/// `String(value)`.
// A hot path: no span.
pub fn text(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => js_number(n.as_f64().unwrap_or(0.0)),
        Json::String(s) => s.clone(),
        Json::Array(list) => {
            let each = |one: &Json| match one {
                Json::Null => String::new(),
                other => text(other),
            };
            list.iter().map(each).collect::<Vec<_>>().join(",")
        }
        Json::Object(_) => "[object Object]".into(),
    }
}

/// A member as text, or '' where it is absent or null.
// A hot path: no span.
pub fn member(value: &Json, name: &str) -> String {
    match value.get(name) {
        None | Some(Json::Null) => String::new(),
        Some(other) => text(other),
    }
}

/// `JSON.stringify(value)`. serde writes the same text but for a number,
/// which JavaScript writes its own way.
// A hot path: no span.
pub fn stringify(value: &Json) -> String {
    match value {
        Json::Null => "null".into(),
        Json::Bool(b) => b.to_string(),
        Json::Number(n) => js_number(n.as_f64().unwrap_or(0.0)),
        Json::String(s) => js_string(s),
        Json::Array(list) => {
            let each: Vec<String> = list.iter().map(stringify).collect();
            format!("[{}]", each.join(","))
        }
        Json::Object(map) => {
            let each: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}:{}", js_string(k), stringify(v)))
                .collect();
            format!("{{{}}}", each.join(","))
        }
    }
}

/// `a < b`, `a > b` on strings: UTF-16 code units.
// A hot path: no span.
pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `new Date(ms).toISOString()`, or `None` out of a date's range.
// A hot path: no span.
pub fn iso(ms: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_millis(ms).map(sts_core::time::iso)
}

/// `reportIso(ms)`: an instant, or null for none.
// A hot path: no span.
pub fn iso_or_null(ms: Option<f64>) -> Json {
    match ms {
        Some(at) if at.is_finite() && at > 0.0 => {
            iso(at as i64).map_or(Json::Null, Json::String)
        }
        _ => Json::Null,
    }
}

// ---------------------------------------------------------------------------
// `Date.parse()`, V8's. A filter's timestamp and a row's are both read with
// it, so a saved definition that ran on Node has to mean the same instant
// here. V8 tries ECMAScript's own format first and then the older one, a
// day, a month and a year in the orders people write them; a time with no
// zone is local time, which in the service is UTC.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Token {
    Number {
        value: i64,
        length: usize,
    },
    Symbol(char),
    Space,
    Month(i64),
    Zone(i64),
    AmPm(i64),
    /// Any other word; its letters, for the `T` of a date and time.
    Word(char),
    End,
}

fn word(text: &str) -> Token {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
        "nov", "dec",
    ];
    const ZONES: [(&str, i64); 12] = [
        ("ut", 0),
        ("utc", 0),
        ("z", 0),
        ("gmt", 0),
        ("cdt", -5),
        ("cst", -6),
        ("edt", -4),
        ("est", -5),
        ("mdt", -6),
        ("mst", -7),
        ("pdt", -7),
        ("pst", -8),
    ];
    let lower = text.to_ascii_lowercase();
    let prefix = lower.get(..3).unwrap_or(&lower);
    if let Some(at) = MONTHS.iter().position(|m| *m == prefix) {
        return Token::Month(at as i64 + 1);
    }
    if let Some((_, hours)) = ZONES.iter().find(|(z, _)| *z == lower) {
        return Token::Zone(*hours);
    }
    match lower.as_str() {
        "am" => Token::AmPm(0),
        "pm" => Token::AmPm(12),
        "t" => Token::Word('t'),
        _ => Token::Word(' '),
    }
}

fn tokens(text: &str) -> Vec<Token> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let start = at;
        let c = chars[at];
        let run = |at: &mut usize, held: fn(char) -> bool| {
            while *at < chars.len() && held(chars[*at]) {
                *at += 1;
            }
        };
        if c.is_ascii_digit() {
            run(&mut at, |c| c.is_ascii_digit());
            // Nine significant digits; the rest are read past.
            let value = chars[start..at]
                .iter()
                .skip_while(|c| **c == '0')
                .take(9)
                .fold(0, |n, c| n * 10 + i64::from(*c as u32 - 48));
            let length = at - start;
            out.push(Token::Number { value, length });
        } else if c.is_ascii_alphabetic() {
            run(&mut at, |c| c.is_ascii_alphabetic());
            out.push(word(&chars[start..at].iter().collect::<String>()));
        } else if c.is_whitespace() || c == '\u{feff}' {
            run(&mut at, |c| c.is_whitespace() || c == '\u{feff}');
            out.push(Token::Space);
        } else {
            at += 1;
            out.push(Token::Symbol(c));
        }
    }
    out.push(Token::End);
    out
}

#[derive(Default)]
struct Parsed {
    day: Vec<i64>,
    month: Option<i64>,
    iso: bool,
    time: Vec<i64>,
    afternoon: Option<i64>,
    zone_sign: Option<i64>,
    zone_hour: Option<i64>,
    zone_minute: Option<i64>,
}

fn millis(value: i64, length: usize) -> i64 {
    // Read to three digits, whatever was written.
    match length {
        1 => value * 100,
        2 => value * 10,
        3 => value,
        n => {
            // `value` holds at most nine digits, without leading zeros.
            let drop = n.min(9) as u32 - 3;
            value / 10_i64.pow(drop)
        }
    }
}

struct Reader {
    tokens: Vec<Token>,
    at: usize,
}

impl Reader {
    fn peek(&self) -> Token {
        self.tokens.get(self.at).copied().unwrap_or(Token::End)
    }
    fn next(&mut self) -> Token {
        let one = self.peek();
        self.at += 1;
        one
    }
    fn skip(&mut self, symbol: char) -> bool {
        let held = self.peek() == Token::Symbol(symbol);
        if held {
            self.at += 1;
        }
        held
    }
    fn fixed(&self, digits: usize) -> Option<i64> {
        match self.peek() {
            Token::Number { value, length } if length == digits => Some(value),
            _ => None,
        }
    }
}

// ECMAScript's own format. `Some(true)` where the whole text was one,
// `Some(false)` where the older reading goes on from here, `None` where the
// text is no date in either.
fn standard(r: &mut Reader, out: &mut Parsed) -> Option<bool> {
    let signed = match (r.peek(), r.tokens.get(1)) {
        (
            Token::Symbol(sign @ ('+' | '-')),
            Some(Token::Number { value, length: 6 }),
        ) => Some((sign, *value)),
        _ => None,
    };
    if let Some((sign, value)) = signed {
        r.at += 2;
        // No year of its own; what follows it is read the older way.
        if sign == '-' && value == 0 {
            return Some(false);
        }
        out.day.push(if sign == '-' { -value } else { value });
    } else if let Some(year) = r.fixed(4) {
        r.at += 1;
        out.day.push(year);
    } else {
        return Some(false);
    }
    for most in [12, 31] {
        if !r.skip('-') {
            break;
        }
        match r.fixed(2) {
            Some(n) if (1..=most).contains(&n) => out.day.push(n),
            _ => return Some(false),
        }
        r.at += 1;
    }
    if r.peek() != Token::Word('t') {
        out.iso = r.peek() == Token::End;
        return Some(out.iso);
    }
    r.at += 1;
    let hour = r.fixed(2).filter(|n| (0..=24).contains(n))?;
    r.at += 1;
    if !r.skip(':') {
        return None;
    }
    let sixty = |n: &i64| (0..60).contains(n);
    let past = |n: i64| hour == 24 && n > 0;
    let minute = r.fixed(2).filter(sixty).filter(|n| !past(*n))?;
    r.at += 1;
    out.time = vec![hour, minute];
    if r.skip(':') {
        let second = r.fixed(2).filter(sixty).filter(|n| !past(*n))?;
        r.at += 1;
        out.time.push(second);
        if r.skip('.') {
            let Token::Number { value, length } = r.next() else {
                return None;
            };
            if past(value) {
                return None;
            }
            out.time.push(millis(value, length));
        }
    }
    match r.peek() {
        Token::Zone(0) => {
            r.at += 1;
            out.zone_sign = Some(1);
            out.zone_hour = Some(0);
            out.zone_minute = Some(0);
        }
        Token::Symbol(sign @ ('+' | '-')) => {
            r.at += 1;
            out.zone_sign = Some(if sign == '-' { -1 } else { 1 });
            let is_hour = |n: &i64| (0..24).contains(n);
            // `hhmm`, which V8 takes beside the standard's `hh:mm`.
            let (hour, minute) = if let Some(both) = r.fixed(4) {
                (both / 100, both % 100)
            } else {
                let hour = r.fixed(2)?;
                r.at += 1;
                if !r.skip(':') {
                    return None;
                }
                (hour, r.fixed(2)?)
            };
            r.at += 1;
            out.zone_hour = Some(hour).filter(is_hour);
            out.zone_minute = Some(minute).filter(sixty);
            out.zone_hour.and(out.zone_minute)?;
        }
        _ => {}
    }
    if r.peek() != Token::End {
        return None;
    }
    while out.time.len() < 4 {
        out.time.push(0);
    }
    out.iso = true;
    Some(true)
}

fn expects(time: &[i64], n: i64) -> bool {
    match time.len() {
        1 | 2 => (0..60).contains(&n),
        3 => (0..1000).contains(&n),
        _ => false,
    }
}

// The older reading, over what the standard one left.
fn older(r: &mut Reader, out: &mut Parsed) -> Option<()> {
    let mut numbered = !out.day.is_empty();
    loop {
        match r.next() {
            Token::End => return Some(()),
            Token::Number { value, .. } => {
                numbered = true;
                number(r, out, value)?;
            }
            Token::AmPm(offset) if !out.time.is_empty() => {
                out.afternoon = Some(offset);
            }
            Token::Month(month) => {
                out.month = Some(month);
                r.skip('-');
            }
            Token::Zone(hours) if numbered => {
                out.zone_sign = Some(if hours < 0 { -1 } else { 1 });
                out.zone_hour = Some(hours.abs());
                out.zone_minute = Some(0);
            }
            Token::Zone(_) | Token::AmPm(_) | Token::Word(_) => {
                // A word that says nothing is read past before a number.
                if numbered || matches!(r.peek(), Token::Number { .. }) {
                    return None;
                }
            }
            Token::Symbol(sign @ ('+' | '-'))
                if !out.time.is_empty()
                    || (out.zone_hour == Some(0)
                        && out.zone_minute == Some(0)) =>
            {
                numbered = true;
                offset(r, out, if sign == '-' { -1 } else { 1 })?;
            }
            Token::Symbol('+' | '-' | ')') if numbered => return None,
            Token::Symbol('(') => {
                let mut depth = 1;
                while depth > 0 && r.peek() != Token::End {
                    match r.next() {
                        Token::Symbol('(') => depth += 1,
                        Token::Symbol(')') => depth -= 1,
                        _ => {}
                    }
                }
            }
            Token::Symbol(_) | Token::Space => {}
        }
    }
}

fn number(r: &mut Reader, out: &mut Parsed, value: i64) -> Option<()> {
    if r.skip(':') {
        if r.skip(':') {
            if !out.time.is_empty() {
                return None;
            }
            out.time.extend([value, 0]);
            return Some(());
        }
        if out.time.len() >= 4 {
            return None;
        }
        out.time.push(value);
        r.skip('.');
        return Some(());
    }
    let expected = expects(&out.time, value);
    if r.peek() == Token::Symbol('.') && expected {
        r.at += 1;
        out.time.push(value);
        let Token::Number { value, length } = r.next() else {
            return None;
        };
        if out.time.len() >= 4 {
            return None;
        }
        out.time.push(millis(value, length));
        out.time.resize(4, 0);
        return Some(());
    }
    if out.zone_hour.is_some() && out.zone_minute.is_none() && value < 60 {
        out.zone_minute = Some(value);
        return Some(());
    }
    if expected {
        out.time.push(value);
        out.time.resize(4, 0);
        let ends = matches!(
            r.peek(),
            Token::End
                | Token::Space
                | Token::Zone(0)
                | Token::Symbol('+')
                | Token::Symbol('-')
        );
        return ends.then_some(());
    }
    if out.day.len() >= 3 {
        return None;
    }
    out.day.push(value);
    r.skip('-');
    Some(())
}

fn offset(r: &mut Reader, out: &mut Parsed, sign: i64) -> Option<()> {
    out.zone_sign = Some(sign);
    let (mut value, mut length) = (0, 0);
    if let Token::Number {
        value: v,
        length: n,
    } = r.peek()
    {
        r.at += 1;
        (value, length) = (v, n);
    }
    if r.peek() == Token::Symbol(':') {
        out.zone_hour = Some(value);
        out.zone_minute = None;
        return Some(());
    }
    let (hour, minute) = match length {
        1 | 2 => (value, 0),
        3 | 4 => (value / 100, value % 100),
        _ => return None,
    };
    out.zone_hour = Some(hour);
    out.zone_minute = Some(minute);
    Some(())
}

// The year, the month and the day, in whichever order they were written.
fn civil(out: &Parsed) -> Option<(i64, i64, i64)> {
    let is_day = |n: i64| (1..=31).contains(&n);
    if out.day.is_empty() {
        return None;
    }
    let mut d = out.day.clone();
    d.resize(3, 1);
    let (mut year, month, day) = match out.month {
        None if out.iso || !is_day(d[0]) => (d[0], d[1], d[2]),
        None => (d[2], d[0], d[1]),
        Some(month) if !is_day(d[0]) => (d[0], month, d[1]),
        Some(month) => (d[1], month, d[0]),
    };
    if !out.iso {
        year += match year {
            0..=49 => 2000,
            50..=99 => 1900,
            _ => 0,
        };
    }
    ((1..=12).contains(&month) && is_day(day)).then_some((year, month, day))
}

fn clock(out: &Parsed) -> Option<i64> {
    let mut t = out.time.clone();
    t.resize(4, 0);
    if let Some(offset) = out.afternoon {
        if !(0..=12).contains(&t[0]) {
            return None;
        }
        t[0] = t[0] % 12 + offset;
    }
    let held = (0..24).contains(&t[0])
        && (0..60).contains(&t[1])
        && (0..60).contains(&t[2])
        && (0..1000).contains(&t[3]);
    if !held && t != [24, 0, 0, 0] {
        return None;
    }
    Some(((t[0] * 60 + t[1]) * 60 + t[2]) * 1000 + t[3])
}

/// `Date.parse(text)`; `None` for its NaN.
// A hot path, a row's timestamp: no span.
pub fn date_parse(text: &str) -> Option<i64> {
    // A date's range: 100,000,000 days either side of 1970.
    const MOST: i64 = 8_640_000_000_000_000;
    let tokens = tokens(text);
    let mut r = Reader { tokens, at: 0 };
    let mut out = Parsed::default();
    if !standard(&mut r, &mut out)? {
        older(&mut r, &mut out)?;
    }
    let (year, month, day) = civil(&out)?;
    let ms = clock(&out)?;
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let of_era = y - era * 400;
    let of_year = (153 * m + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100
        + of_year
        - 719_468;
    let zone = out.zone_sign.map_or(0, |sign| {
        let hours = out.zone_hour.unwrap_or(0);
        sign * (hours * 60 + out.zone_minute.unwrap_or(0)) * 60_000
    });
    let at = days.checked_mul(86_400_000)?.checked_add(ms - zone)?;
    (at.abs() <= MOST).then_some(at)
}
