// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GUARD 9. A RANDOM VALUE THAT COULD NOT BE DRAWN IS NEVER REPLACED. An
//! empty password, a claim's reservation of zeros or a user code of one
//! letter is a value everybody knows, and it is written and used as if it
//! were one nobody does.
//!
//! Every draw answers a `Result` (`sts_crypto::random`). A caller hands the
//! error on, or, with no refusal in its own signature, gives the draw to
//! `random::or_stop()`, which ends the operation as a throw does in Node.
//! What this refuses, on a call named as a draw is (`random_…`, `rand_…`,
//! `generate_…`, `…::random`):
//!
//!   1. a default anywhere in its chain (`.unwrap_or…`, `.map_or…`), or the
//!      error dropped (`.ok()` not handed on by `?`, `.is_ok()`,
//!      `.is_err()`);
//!   2. the call matched on where it stands, with an arm for the error that
//!      does not leave (`return`, `Err(…)`): that arm makes a value up.

#![allow(clippy::unwrap_used)] // tests

use regex::Regex;
use sts_guards::{is_service_code, listed, ratchet, Workspace};

/// `file|function`: a value nobody is meant to be unable to guess.
const MARKS: &[&str] = &[
    // Tells one line of the remote PEP's log from another.
    "bins/xacml-pep/src/credential.rs|log_mark",
];

/// The end of the group opened just before `at`.
fn after_group(code: &[u8], mut at: usize) -> usize {
    let mut depth = 1;
    while depth > 0 && at < code.len() {
        match code[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        at += 1;
    }
    at
}

/// Whether what follows a draw is the body of a `match` whose arm for the
/// error answers a value.
fn made_up_in_match(rest: &str) -> bool {
    let body = rest.trim_start();
    if !body.starts_with('{') {
        return false;
    }
    let body = &body[..after_group(body.as_bytes(), 1)];
    let arm = Regex::new(r"\bErr\([^)]*\)\s*=>").unwrap();
    !arm.find(body).is_some_and(|found| {
        let does = &body[found.end()..];
        does.contains("return") || does.contains("Err(")
    })
}

/// Where a draw's error is lost, by offset.
fn lost(code: &str) -> Vec<usize> {
    let draw =
        Regex::new(r"\b(?:random|rand_\w+|random_\w+|generate_\w+)\s*\(")
            .unwrap();
    let link =
        Regex::new(r"^\s*(\?|\.\s*(\w+)\s*(?:::<[^>]*>)?\s*(\()?)").unwrap();
    let matched = Regex::new(r"\bmatch\s+[\w:.&]*$").unwrap();
    let declared = Regex::new(r"\bfn\s+$").unwrap();
    let mut out = Vec::new();
    for m in draw.find_iter(code) {
        let before = &code[..m.start()];
        if declared.is_match(before) {
            continue;
        }
        let mut at = after_group(code.as_bytes(), m.end());
        let mut is_lost =
            matched.is_match(before) && made_up_in_match(&code[at..]);
        while let Some(next) = link.captures(&code[at..]) {
            let whole = next.get(0).unwrap();
            // Handed on: what follows is about the value.
            if next.get(1).unwrap().as_str() == "?" {
                break;
            }
            at += whole.end();
            if next.get(3).is_some() {
                at = after_group(code.as_bytes(), at);
            }
            let name = next.get(2).unwrap().as_str();
            is_lost |= name.starts_with("unwrap_or")
                || name.starts_with("map_or")
                || name == "is_ok"
                || name == "is_err"
                || name == "ok" && !code[at..].trim_start().starts_with('?');
        }
        if is_lost {
            out.push(m.start());
        }
    }
    out
}

#[test]
fn a_draw_that_failed_is_never_given_a_value() {
    let mut found = Vec::new();
    let mut lines = Vec::new();
    for f in Workspace::here().sources().unwrap() {
        if !is_service_code(&f.rel) || f.rel.ends_with("_tests.rs") {
            continue;
        }
        for at in lost(&f.code) {
            let name = f.function_at(at).map(|one| one.name);
            found.push(format!("{}|{}", f.rel, name.unwrap_or_default()));
            lines.push(format!("{}:{}", f.rel, f.line_of(at)));
        }
    }
    let (new, stale) = ratchet(found, MARKS.iter().copied());
    assert!(
        new.is_empty(),
        "a random value that could not be drawn is refused, by `?` or by \
         sts_crypto::random::or_stop(): {}\nof {}",
        listed(&new),
        listed(&lines)
    );
    assert!(stale.is_empty(), "no longer there: {}", listed(&stale));
}

#[test]
fn what_is_refused_and_what_is_not() {
    for wrong in [
        "let a = random_bytes(16).unwrap_or_default();",
        "let a = random_bytes(16).map(|b| hex(&b)).unwrap_or_default();",
        "let a = x::random_token(None)\n    .unwrap_or_else(|_| f(1));",
        "let a = policies.generate_password(&(p, q)).ok();",
        "if rand_bytes(&mut b).is_ok() { x }",
        "let a = random_int(0, 4).map_or(1, |n| n);",
        "let a = match random_bytes(4) { Ok(b) => b, Err(e) => vec![0] };",
        "match x::random_id(4) { Err(_) => String::new(), Ok(b) => b }",
    ] {
        assert_eq!(lost(wrong).len(), 1, "{wrong}");
    }
    for right in [
        "let a = random_bytes(16)?;",
        "let a = or_stop(random_bytes(16));",
        "rand_bytes(&mut b).ok()?;",
        "let a = random_bytes(16).map_err(|e| e.to_string())?;",
        "let a = random_bytes(16)?.first().copied().unwrap_or(0);",
        "fn random_bytes(n: usize) -> Vec<u8> { x.unwrap_or(1) }",
        "let id = self.random_id(16);",
        "let a = match random_bytes(4) { Ok(b) => b, Err(e) => return e };",
    ] {
        assert!(lost(right).is_empty(), "{right}");
    }
}
