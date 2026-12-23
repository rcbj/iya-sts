// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `fedSubjectPattern`: the pattern that the DN of the entry a partner's
//! subject names must match, whole and in any case. An administrator writes
//! it in JavaScript's syntax, and it is read here with JavaScript's meaning:
//! `\d`, `\w` and `\s` name what they name there, and a bracket or `&&`
//! inside a class is a character.
//!
//! **Where the two engines cannot agree, the subject is refused.** A
//! look-ahead or a back-reference does not compile here, so it is refused
//! when it is written and matches nobody where it is stored. And the two
//! letters outside ASCII that fold onto `k` and `s` (U+212A, U+017F) never
//! match an ASCII pattern, since JavaScript does not fold them.

use regex::RegexBuilder;
use sts_registers::js;

use crate::surface;

/// `subjectPatternProblem(text)`: why a pattern cannot be used; '' where it
/// can.
#[tracing::instrument(level = "debug", skip_all)]
pub fn problem(pattern: &str) -> String {
    if pattern.is_empty() {
        return String::new();
    }
    let max = surface::number("PATTERN_MAX") as usize;
    let length = js::len_utf16(pattern);
    if length > max {
        return format!(
            "it is {length} characters long, and at most {max} are accepted"
        );
    }
    let unsafe_shape = sts_pdp::pattern_safety::problem(pattern);
    if !unsafe_shape.is_empty() {
        return unsafe_shape;
    }
    match compiled(pattern) {
        Ok(_) => String::new(),
        Err(e) => format!("it does not compile: {e}"),
    }
}

/// `subjectPatternMatches(pattern, value)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn matches(pattern: &str, subject: &str) -> bool {
    let max = surface::number("PATTERN_INPUT_MAX") as usize;
    if !problem(pattern).is_empty() || js::len_utf16(subject) > max {
        return false;
    }
    let folds =
        |c: char| matches!(c, '\u{212a}' | '\u{17f}') && !pattern.contains(c);
    if subject.chars().any(folds) {
        return false;
    }
    compiled(pattern).is_ok_and(|re| re.is_match(subject))
}

fn compiled(pattern: &str) -> Result<regex::Regex, String> {
    let anchored = format!("^(?:{})$", as_javascript(pattern));
    // It has to compile as it was written, and then as it is used.
    RegexBuilder::new(&as_javascript(pattern))
        .build()
        .and_then(|_| {
            RegexBuilder::new(&anchored).case_insensitive(true).build()
        })
        .map_err(|e| e.to_string().replace('\n', " "))
}

const SPACE: &str = r"\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}";

/// The pattern with JavaScript's meaning, in this engine's syntax.
fn as_javascript(pattern: &str) -> String {
    let mut out = String::new();
    let mut class = false;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(next) = chars.next() else {
                    out.push('\\');
                    break;
                };
                let set = match next.to_ascii_lowercase() {
                    'd' => "0-9",
                    'w' => "0-9A-Za-z_",
                    's' => SPACE,
                    _ => "",
                };
                match (set, next.is_ascii_uppercase()) {
                    ("", _) if matches!(next, 'b' | 'B') && !class => {
                        // JavaScript's word is ASCII.
                        out.push_str(&format!("(?-u:\\{next})"));
                    }
                    ("", _) if next == 'b' => out.push_str(r"\x08"),
                    ("", _) => {
                        out.push('\\');
                        out.push(next);
                    }
                    (set, true) => out.push_str(&format!("[^{set}]")),
                    (set, false) if class => out.push_str(set),
                    (set, false) => out.push_str(&format!("[{set}]")),
                }
            }
            '[' if class => out.push_str(r"\["),
            '[' => {
                class = true;
                out.push('[');
                if chars.peek() == Some(&'^') {
                    chars.next();
                    out.push('^');
                }
            }
            ']' if class => {
                class = false;
                out.push(']');
            }
            '&' | '~' if class => {
                out.push('\\');
                out.push(c);
            }
            // A line's end is any of four there, and one here.
            '.' if !class => out.push_str(r"[^\n\r\u{2028}\u{2029}]"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_holds_the_whole_subject() {
        assert!(matches(r"[a-z]+@work\.example", "Ann@WORK.example"));
        assert!(!matches(r"[a-z]+@work\.example", "ann@work.example.evil"));
        assert!(!matches("a|b", "ab"));
        assert!(!matches("a.c", "a\nc"));
    }

    #[test]
    fn a_letter_that_folds_only_here_does_not_match() {
        assert!(!matches("kim", "\u{212a}im"));
        assert!(!matches("sam", "\u{17f}am"));
        assert!(!matches(r"\d+", "\u{661}\u{662}"));
    }

    #[test]
    fn a_pattern_that_cannot_be_read_matches_nobody() {
        for bad in ["(a+)+", "(", r"(a)\1", &"a".repeat(257)] {
            assert!(!problem(bad).is_empty(), "{bad}");
            assert!(!matches(bad, "a"), "{bad}");
        }
        assert!(problem("").is_empty());
    }
}
