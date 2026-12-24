// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REGULAR EXPRESSIONS AN ADMINISTRATOR WRITES (#2220): the check of the
//! two settings that hold them (`common/config.js`'s `csvPatternProblem()`
//! over `common/pattern_safety.js`), and the reader that runs one.
//!
//! * `spiffe.httpChallengeAllowedDnsPatterns` is [`PatternSetting::Regex`];
//! * `spiffe.dockerSigstoreAllowedIdentities` is
//!   [`PatternSetting::IdentityPairs`].
//!
//! [`problem_of`] is what a WRITE of either asks, refusing
//! STS-CORE-0183. A value from the environment is asked too and only warned
//! about (STS-CORE-0184), and a stored one is not asked at all, because a
//! pattern written before the rule must still be restored.
//!
//! **The patterns are JavaScript's.** [`JsPattern`] translates one for the
//! `regex` crate, whose matching is linear in the input, so what the check
//! refuses for its running time could not run long here either; it is refused
//! all the same, because the setting is Node's too. A look-around, a
//! backreference and an inline flag have no translation and do not compile
//! here: a stored pattern holding one admits nobody, which is the direction
//! an allow-list must fail in.

use std::sync::Arc;

use regex::Regex;
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, Settings, Source, WriteRule};

use crate::js;

/// `PatternSafety.PATTERN_MAX`, in UTF-16 units.
pub const PATTERN_MAX: usize = 256;

/// How an element of the setting reads (`csvPatterns`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternSetting {
    /// Each element is a regular expression.
    Regex,
    /// Each element is `issuer=subject`, either half a regular expression
    /// when it holds one of `*+?^${}[]|()`.
    IdentityPairs,
}

impl PatternSetting {
    /// The kind of a setting, by its key; `None` for one that holds none.
    #[tracing::instrument(level = "debug")]
    pub fn of(key: &str) -> Option<PatternSetting> {
        match key {
            "spiffe.httpChallengeAllowedDnsPatterns" => Some(Self::Regex),
            "spiffe.dockerSigstoreAllowedIdentities" => {
                Some(Self::IdentityPairs)
            }
            _ => None,
        }
    }
}

/// THE RULE EVERY WRITE OF THE TWO SETTINGS IS CHECKED AGAINST, whichever
/// door it came through. A value read back from the store is not asked.
pub struct PatternRule;

impl PatternRule {
    /// The settings a rule answers for.
    const KEYS: [&'static str; 2] = [
        "spiffe.httpChallengeAllowedDnsPatterns",
        "spiffe.dockerSigstoreAllowedIdentities",
    ];

    /// The rule added to the settings, and a value the environment or a file
    /// gave WARNED about: it is used as configured, and refused on its next
    /// save.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn install(settings: &Settings) {
        settings.add_write_rule(Arc::new(PatternRule));
        for key in Self::KEYS {
            let given = matches!(
                settings.source_named(key),
                Source::Env
                    | Source::EnvLegacy
                    | Source::Appconfig
                    | Source::Defaults
            );
            let held = settings.value_of(key);
            if let Some(why) = Self::why(key, &held).filter(|_| given) {
                tracing::warn!(
                    "{}config: \"{key}\" {why}. It is used as configured; \
                     /admin/config and the management API refuse it on the \
                     next save.",
                    sts_core::log::tag(codes::STS_CORE_0184)
                );
            }
        }
    }

    fn why(key: &str, value: &SettingValue) -> Option<String> {
        let list = value.as_list().iter().map(|one| Json::from(one.as_str()));
        problem_of(PatternSetting::of(key)?, &Json::Array(list.collect()))
    }
}

impl WriteRule for PatternRule {
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        let why = Self::why(key, parsed)?;
        Some((format!("\"{key}\" {why}."), codes::STS_CORE_0183))
    }
}

/// Whether half of an identity pair is a regular expression.
#[tracing::instrument(level = "debug")]
pub fn is_pattern(half: &str) -> bool {
    half.contains(['*', '+', '?', '^', '$', '{', '}', '[', ']', '|', '(', ')'])
}

/// A list setting's elements, given as text or as a list.
// A hot path, every reader's one-line helper: no span.
pub(crate) fn elements(raw: &Json) -> Vec<String> {
    let parts: Vec<String> = match raw {
        Json::Array(list) => {
            list.iter().map(|one| js::string(Some(one))).collect()
        }
        Json::Null => Vec::new(),
        other => js::string(Some(other))
            .split(',')
            .map(str::to_string)
            .collect(),
    };
    parts
        .iter()
        .map(|part| js::trim(part).to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

/// `csvPatternProblem(raw, setting)`: why the value may not be stored.
#[tracing::instrument(level = "debug", skip(raw))]
pub fn problem_of(setting: PatternSetting, raw: &Json) -> Option<String> {
    for part in elements(raw) {
        let halves: Vec<&str> = match (setting, part.find('=')) {
            (PatternSetting::IdentityPairs, Some(cut)) if cut > 0 => {
                vec![&part[..cut], &part[cut + 1..]]
            }
            _ => vec![part.as_str()],
        };
        for pattern in halves {
            if setting == PatternSetting::IdentityPairs && !is_pattern(pattern)
            {
                continue;
            }
            let problem = safety_problem(pattern).or_else(|| {
                JsPattern::new(pattern)
                    .err()
                    .map(|why| format!("it does not compile: {why}"))
            });
            if let Some(problem) = problem {
                return Some(format!(
                    "holds the regular expression \"{}\", which is refused: \
                     {problem}",
                    js::slice(pattern, 0, 80)
                ));
            }
        }
    }
    None
}

/// `PatternSafety.problem(text)`.
fn safety_problem(pattern: &str) -> Option<String> {
    let units: Vec<u16> = pattern.encode_utf16().collect();
    if units.len() > PATTERN_MAX {
        return Some(format!(
            "it is {} characters long, and at most {PATTERN_MAX} are accepted",
            units.len()
        ));
    }
    let said = if has_backreference(pattern) {
        "it uses a backreference, which a pattern here may not"
    } else if nested_quantifier(pattern) {
        "it applies a quantifier to a group that is itself quantified or an \
         alternation, the shape that makes a match take exponential time; \
         write the repetition once"
    } else if adjacent_quantified_dots(pattern) {
        "it repeats a quantified dot with nothing but grouping between the \
         dots, which takes polynomial time; keep each quantified dot bounded \
         by a literal"
    } else {
        return None;
    };
    Some(said.to_string())
}

/// `/\\[1-9]|\\k</`, which does not ask whether the backslash is escaped.
fn has_backreference(pattern: &str) -> bool {
    pattern.match_indices('\\').any(|(at, _)| {
        let rest = &pattern[at + 1..];
        rest.starts_with(|c: char| ('1'..='9').contains(&c))
            || rest.starts_with("k<")
    })
}

/// Past a character class that begins at `at`; `leading` is whether a `]`
/// first in it (after `^`) is one of its characters.
fn after_class(p: &[char], at: usize, leading: bool) -> usize {
    let mut j = at + 1;
    if leading {
        if p.get(j) == Some(&'^') {
            j += 1;
        }
        if p.get(j) == Some(&']') {
            j += 1;
        }
    }
    while j < p.len() && p[j] != ']' {
        j += if p[j] == '\\' { 2 } else { 1 };
    }
    j + 1
}

/// `PatternSafety.nestedQuantifier()`.
fn nested_quantifier(pattern: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let repeats = |at: usize| matches!(p.get(at), Some('+' | '*' | '{'));
    // One flag per open group: whether what it holds repeats or alternates.
    let mut open: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < p.len() {
        let mut risky = false;
        match p[i] {
            '\\' => {
                i += 2;
                continue;
            }
            '[' => {
                i = after_class(&p, i, false);
                risky = repeats(i);
            }
            '(' => {
                open.push(false);
                i += 1;
            }
            ')' => {
                let inner = open.pop().unwrap_or(false);
                i += 1;
                if inner && (repeats(i) || p.get(i) == Some(&'?')) {
                    return true;
                }
                risky = inner || repeats(i);
            }
            c => {
                risky = c == '|'
                    || repeats(i)
                    || (c == '?' && i > 0 && p[i - 1] != '(');
                i += 1;
            }
        }
        if let (true, Some(group)) = (risky, open.last_mut()) {
            *group = true;
        }
    }
    false
}

/// `PatternSafety.adjacentQuantifiedDots()`.
fn adjacent_quantified_dots(pattern: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    let mut previous_end: Option<usize> = None;
    while i < p.len() {
        match p[i] {
            '\\' => i += 2,
            '[' => i = after_class(&p, i, true),
            '.' if matches!(p.get(i + 1), Some('*' | '+' | '?' | '{')) => {
                let mut end = i + 2;
                if p[i + 1] == '{' {
                    end = p[i..]
                        .iter()
                        .position(|c| *c == '}')
                        .map_or(p.len(), |close| i + close + 1);
                }
                if p.get(end) == Some(&'?') {
                    end += 1;
                }
                if previous_end.is_some_and(|from| grouping_only(&p[from..i])) {
                    return true;
                }
                previous_end = Some(end);
                i = end;
            }
            _ => i += 1,
        }
    }
    false
}

fn grouping_only(mut gap: &[char]) -> bool {
    loop {
        gap = match gap {
            [] => return true,
            ['(', '?', ':', rest @ ..] => rest,
            ['(' | ')' | '|' | '^' | '$', rest @ ..] => rest,
            _ => return false,
        };
    }
}

/// A JavaScript regular expression without flags, as `new RegExp(text)`
/// reads one, matched anywhere in the text as `test()` does.
#[derive(Clone, Debug)]
pub struct JsPattern(Regex);

impl JsPattern {
    /// Compiles one, or says why it is not one.
    #[tracing::instrument(level = "debug")]
    pub fn new(pattern: &str) -> Result<JsPattern, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let text = Translator { p: &chars, i: 0 }.pattern()?;
        Regex::new(&text)
            .map(JsPattern)
            .map_err(|_| "it is not a regular expression".to_string())
    }

    /// `pattern.test(text)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_match(&self, text: &str) -> bool {
        self.0.is_match(text)
    }
}

const DIGIT: &str = "0-9";
const WORD: &str = "0-9A-Za-z_";
const SPACE: &str = concat!(
    r"\t\n\x0b\x0c\r \x{a0}\x{1680}\x{2000}-\x{200a}",
    r"\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}"
);

/// One member of a character class, or one escape.
enum Atom {
    One(char),
    /// The inside of a class, and whether it is the complement.
    Set(&'static str, bool),
}

struct Translator<'a> {
    p: &'a [char],
    i: usize,
}

impl Translator<'_> {
    fn take(&mut self) -> Option<char> {
        let c = self.p.get(self.i).copied();
        self.i += 1;
        c
    }

    fn at(&self, text: &str) -> bool {
        text.chars()
            .enumerate()
            .all(|(n, c)| self.p.get(self.i + n) == Some(&c))
    }

    fn pattern(&mut self) -> Result<String, String> {
        let mut out = String::new();
        // Whether what came last may be repeated: JavaScript refuses a
        // quantifier on nothing, on an assertion and on a quantifier.
        let mut repeatable = false;
        while let Some(c) = self.take() {
            let mut next = true;
            match c {
                '\\' if self.at("b") => {
                    self.i += 1;
                    out.push_str(r"(?-u:\b)");
                    next = false;
                }
                '\\' if self.at("B") => {
                    return Err("\\B is not supported".into());
                }
                '\\' => match self.escape(false)? {
                    Atom::One(c) => out.push_str(&literal(c)),
                    Atom::Set(set, not) => {
                        let not = if not { "^" } else { "" };
                        out.push_str(&format!("[{not}{set}]"));
                    }
                },
                '[' => out.push_str(&self.class()?),
                '.' => out.push_str(r"[^\n\r\x{2028}\x{2029}]"),
                '(' => {
                    out.push_str(self.group()?);
                    next = false;
                }
                '^' | '$' | '|' => {
                    // `$` is the end of the text in both languages.
                    out.push(c);
                    next = false;
                }
                ')' => out.push(c),
                '*' | '+' | '?' => {
                    self.repeat(&mut out, &c.to_string(), repeatable)?;
                    next = false;
                }
                '{' => match self.bounds() {
                    Some(bounds) => {
                        self.repeat(&mut out, &bounds, repeatable)?;
                        next = false;
                    }
                    None => out.push_str(&literal(c)),
                },
                other => out.push_str(&literal(other)),
            }
            repeatable = next;
        }
        Ok(out)
    }

    fn repeat(
        &mut self,
        out: &mut String,
        quantifier: &str,
        repeatable: bool,
    ) -> Result<(), String> {
        if !repeatable {
            return Err("nothing to repeat".into());
        }
        out.push_str(quantifier);
        if self.at("?") {
            self.i += 1;
            out.push('?');
        }
        Ok(())
    }

    /// `{n}`, `{n,}` or `{n,m}` after its brace; anything else is text.
    fn bounds(&mut self) -> Option<String> {
        let rest = &self.p[self.i..];
        let close = rest.iter().position(|c| *c == '}')?;
        let inner: String = rest[..close].iter().collect();
        let (low, high) = inner.split_once(',').unwrap_or((&inner, "0"));
        let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
        if low.is_empty() || !digits(low) || !digits(high) {
            return None;
        }
        self.i += close + 1;
        Some(format!("{{{inner}}}"))
    }

    /// What opens a group, past its `(`.
    fn group(&mut self) -> Result<&'static str, String> {
        if !self.at("?") {
            return Ok("(");
        }
        if self.at("?:") {
            self.i += 2;
            return Ok("(?:");
        }
        if self.at("?<") && !self.at("?<=") && !self.at("?<!") {
            let from = self.i + 2;
            let len = self.p[from..].iter().position(|c| *c == '>');
            let name = &self.p[from..from + len.unwrap_or(0)];
            let word = |c: &char| c.is_alphanumeric() || "_$".contains(*c);
            if name.is_empty() || name[0].is_numeric() || !name.iter().all(word)
            {
                return Err("invalid capture group name".into());
            }
            self.i = from + name.len() + 1;
            // Nothing reads a capture here, so the name is not kept.
            return Ok("(");
        }
        Err("a look-around or an inline flag is not supported".into())
    }

    fn hex(&mut self, digits: usize) -> Option<char> {
        let text: String =
            self.p.get(self.i..self.i + digits)?.iter().collect();
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let value = u32::from_str_radix(&text, 16).ok()?;
        self.i += digits;
        // Half a surrogate pair matches no character here.
        Some(char::from_u32(value).unwrap_or('\u{10ffff}'))
    }

    /// What follows a backslash.
    fn escape(&mut self, in_class: bool) -> Result<Atom, String> {
        let Some(c) = self.take() else {
            return Err("\\ at end of pattern".into());
        };
        Ok(match c {
            'd' | 'D' => Atom::Set(DIGIT, c == 'D'),
            'w' | 'W' => Atom::Set(WORD, c == 'W'),
            's' | 'S' => Atom::Set(SPACE, c == 'S'),
            't' => Atom::One('\t'),
            'n' => Atom::One('\n'),
            'r' => Atom::One('\r'),
            'v' => Atom::One('\u{b}'),
            'f' => Atom::One('\u{c}'),
            'b' if in_class => Atom::One('\u{8}'),
            'x' => Atom::One(self.hex(2).unwrap_or('x')),
            'u' => Atom::One(self.hex(4).unwrap_or('u')),
            '0'..='9' | 'k' | 'c' => {
                return Err(format!("\\{c} is not supported"));
            }
            // Without the `u` flag any other escape is the character.
            other => Atom::One(other),
        })
    }

    /// A character class, past its `[`.
    fn class(&mut self) -> Result<String, String> {
        let not = self.at("^");
        self.i += usize::from(not);
        let mut inside = String::new();
        loop {
            let Some(c) = self.take() else {
                return Err("unterminated character class".into());
            };
            if c == ']' {
                break;
            }
            let atom = self.member(c)?;
            let ranged = self.at("-")
                && self.p.get(self.i + 1).is_some_and(|c| *c != ']');
            let low = match (atom, ranged) {
                (Atom::One(low), true) => low,
                (Atom::One(one), false) => {
                    inside.push_str(&literal(one));
                    continue;
                }
                (Atom::Set(set, not), _) => {
                    push_set(&mut inside, set, not);
                    continue;
                }
            };
            self.i += 1;
            let high = self.take().unwrap_or(']');
            match self.member(high)? {
                Atom::One(high) if high < low => {
                    return Err("range out of order in character class".into())
                }
                Atom::One(high) => {
                    inside.push_str(&literal(low));
                    inside.push('-');
                    inside.push_str(&literal(high));
                }
                // `[a-\d]` is the three things and no range.
                Atom::Set(set, not) => {
                    inside.push_str(&literal(low));
                    inside.push_str(&literal('-'));
                    push_set(&mut inside, set, not);
                }
            }
        }
        Ok(match (inside.is_empty(), not) {
            // `[]` matches nothing and `[^]` anything.
            (true, false) => r"[^\x{0}-\x{10ffff}]".to_string(),
            (true, true) => r"[\x{0}-\x{10ffff}]".to_string(),
            (false, false) => format!("[{inside}]"),
            (false, true) => format!("[^{inside}]"),
        })
    }

    fn member(&mut self, c: char) -> Result<Atom, String> {
        if c == '\\' {
            self.escape(true)
        } else {
            Ok(Atom::One(c))
        }
    }
}

fn push_set(out: &mut String, set: &str, not: bool) {
    if not {
        out.push_str(&format!("[^{set}]"));
    } else {
        out.push_str(set);
    }
}

/// A character that means itself, in a class or out of one.
fn literal(c: char) -> String {
    if c.is_ascii_alphanumeric() {
        c.to_string()
    } else {
        format!("\\x{{{:x}}}", u32::from(c))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use serde_json::json;

    use super::*;

    /// A write is held to the rule; what the environment gave and what the
    /// store holds are not.
    #[test]
    fn a_write_is_refused_and_a_value_already_held_is_read() {
        let key = "spiffe.httpChallengeAllowedDnsPatterns";
        let runaway = "^(a+)+$";
        let settings = Settings::new(
            json!({}),
            std::collections::HashMap::from([(
                "STS_SPIFFE_HTTP_CHALLENGE_ALLOWED_DNS_PATTERNS".to_string(),
                runaway.to_string(),
            )]),
        );
        PatternRule::install(&settings);
        assert_eq!(settings.value_of(key).as_list(), [runaway]);
        let refused = settings.check_override(key, &json!(runaway), None);
        assert_eq!(refused.unwrap().code, codes::STS_CORE_0183);
        let stored = settings.check_stored_override(key, &json!(runaway), None);
        assert!(stored.is_none());
        let fine = settings.check_override(key, &json!("^a+$"), None);
        assert!(fine.is_none());
    }
}
