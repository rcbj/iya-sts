// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RFC 7644 section 3.4.2.2's filters: read, matched against resources, and
//! used to cut a resource to the attributes a client asked for.
//!
//! An expression is a list of ALTERNATIVES, each an object from a dotted
//! path to its terms (`["eq", "x"]`, or `["not", "eq", "x"]`); a resource
//! matches when it satisfies every member of one of them. The reading is the
//! one Node's SCIM library does, step for step, because a client's filter
//! has to select the same resources on both. The tokens are read here by
//! hand, in one pass over the text, rather than by a pattern.
//!
//! What the library does not understand it stops at in one of two ways: a
//! sentence (400 `invalidFilter`), or an internal error. The second is
//! [`unreadable`] here.

use std::cmp::Ordering;

use indexmap::IndexMap;
use serde_json::{json, Value};

use crate::error::{ScimType, Thrown};
use crate::js;
use crate::schema::{Kind, Object, Schema, Target};

/// The most alternatives an expression may expand into.
const MAX_ALTERNATIVES: usize = 1024;

/// A part of an expression while it is read, and once it is.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Expr {
    /// JavaScript's `undefined`: a place with nothing in it.
    Nothing,
    /// A string, a number, a boolean or `null`.
    Value(Value),
    List(Vec<Expr>),
    Members(IndexMap<String, Expr>),
    Token(Token),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Number,
    Value,
    Boolean,
    Empty,
    Operator,
    Comparator,
    Group,
    Word,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Token {
    kind: TokenKind,
    value: Value,
}

const COMPARATORS: [&str; 11] = [
    "eq", "ne", "co", "sw", "ew", "gt", "lt", "ge", "le", "pr", "np",
];
const OPERATORS: [&str; 3] = ["and", "or", "not"];

/// An expression whose parts are not where they have to be.
fn unreadable() -> Thrown {
    Thrown::Type("The filter expression could not be read".to_string())
}

fn invalid(detail: impl Into<String>) -> Thrown {
    Thrown::scim(400, Some(ScimType::InvalidFilter), detail)
}

fn too_many() -> Thrown {
    invalid(format!(
        "This filter expands into more than {MAX_ALTERNATIVES} alternatives. \
         Ask for fewer combinations of \"or\" in one request."
    ))
}

impl Expr {
    fn text(value: impl Into<String>) -> Expr {
        Expr::Value(Value::String(value.into()))
    }

    // `t?.value ?? t`.
    fn plain(&self) -> Expr {
        match self {
            Expr::Token(t) => Expr::Value(t.value.clone()),
            other => other.clone(),
        }
    }

    fn list(&self) -> Option<&[Expr]> {
        match self {
            Expr::List(items) => Some(items),
            _ => None,
        }
    }

    // A string in lower case, or the reason it is not one.
    fn lower(&self) -> Result<String, Thrown> {
        match self {
            Expr::Value(Value::String(s)) => Ok(s.to_lowercase()),
            _ => Err(unreadable()),
        }
    }

    // `[…].join(" ")`'s and a template's view of a part.
    fn written(&self) -> String {
        match self {
            Expr::Value(Value::Null) | Expr::Nothing => String::new(),
            Expr::Value(v) => js::string(v),
            _ => "[object Object]".to_string(),
        }
    }
}

fn all_lists(items: &[Expr]) -> bool {
    items.iter().all(|e| matches!(e, Expr::List(_)))
}

fn all_members(items: &[Expr]) -> bool {
    items.iter().all(|e| matches!(e, Expr::Members(_)))
}

// ---------------------------------------------------------------------------
// Tokens.
// ---------------------------------------------------------------------------

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn ends_line(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

// How far a run of characters goes, in bytes.
fn run(text: &str, keep: impl Fn(char) -> bool) -> usize {
    text.find(|c| !keep(c)).unwrap_or(text.len())
}

// A number, unless it runs on into a word: its length in bytes.
fn number_len(text: &str) -> Option<usize> {
    let digit = |c: char| c.is_ascii_digit();
    let sign = usize::from(text.starts_with(['-', '+']));
    let whole = run(&text[sign..], digit);
    if whole == 0 {
        return None;
    }
    let whole = sign + whole;
    let mut end = whole;
    if let Some(rest) = text[whole..].strip_prefix('.') {
        let part = run(rest, digit);
        if part > 0 {
            end = whole + 1 + part;
        }
    }
    let fraction = end;
    if let Some(rest) = text[end..].strip_prefix(['e', 'E']) {
        let sign = usize::from(rest.starts_with(['-', '+']));
        let power = run(&rest[sign..], digit);
        if power > 0 {
            end = fraction + 1 + sign + power;
        }
    }
    let free = |at: usize| {
        !text[at..].starts_with(|c| is_word(c) || c == '+' || c == '-')
    };
    // `1.5a` is the number 1 and then `.5a`.
    [end, fraction, whole].into_iter().find(|at| free(*at))
}

// One or more of these words run together; the last one said.
fn repeated<'t>(text: &'t str, words: &[&str]) -> Option<(usize, &'t str)> {
    let mut at = 0;
    let mut last = None;
    while let Some(word) = words.iter().find_map(|w| {
        text.get(at..at + w.len())
            .filter(|t| t.eq_ignore_ascii_case(w))
    }) {
        at += word.len();
        last = Some(word);
    }
    last.map(|word| (at, word))
}

// One of these words, with no letter or digit after it.
fn keyword<'t>(text: &'t str, words: &[&str]) -> Option<&'t str> {
    words.iter().find_map(|w| {
        text.get(..w.len()).filter(|t| {
            t.eq_ignore_ascii_case(w)
                && !text[w.len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric())
        })
    })
}

// What is between an opening character and the first closing one.
fn enclosed(text: &str, open: char, close: char) -> Option<usize> {
    let rest = text.strip_prefix(open)?;
    let at = rest.find(|c| c == close || (close != '"' && ends_line(c)))?;
    rest[at..].starts_with(close).then_some(at + 2)
}

fn tokenise(query: &str) -> Result<Vec<Token>, Thrown> {
    let mut rest = query;
    let mut tokens: Vec<Token> = Vec::new();
    while !rest.is_empty() {
        let space = run(rest, js::is_space);
        if space > 0 {
            rest = &rest[space..];
            continue;
        }
        let mut push = |kind: TokenKind, value: Value| {
            tokens.push(Token { kind, value });
        };
        if let Some(len) = number_len(rest) {
            push(TokenKind::Number, js::number(js::to_number(&rest[..len])));
            rest = &rest[len..];
        } else if let Some((len, word)) = repeated(rest, &["false", "true"]) {
            push(TokenKind::Boolean, json!(word == "true"));
            rest = &rest[len..];
        } else if let Some((len, _)) = repeated(rest, &["null"]) {
            push(TokenKind::Empty, json!("null"));
            rest = &rest[len..];
        } else if let Some(len) = enclosed(rest, '"', '"') {
            push(TokenKind::Value, json!(rest[..len]));
            rest = &rest[len..];
        } else if let Some(len) = enclosed(rest, '(', ')') {
            push(TokenKind::Group, json!(rest[1..len - 1]));
            rest = &rest[len..];
        } else if let Some(word) = keyword(rest, &OPERATORS) {
            push(TokenKind::Operator, json!(word));
            rest = &rest[word.len()..];
        } else if let Some(word) = keyword(rest, &COMPARATORS) {
            push(TokenKind::Comparator, json!(word));
            rest = &rest[word.len()..];
        } else {
            let Some((len, word)) = word_at(rest, &mut tokens) else {
                break;
            };
            if !push_word(&mut tokens, word) {
                break;
            }
            rest = &rest[len..];
        }
    }
    if rest.is_empty() {
        return Ok(tokens);
    }
    Err(invalid(if rest.starts_with('(') {
        format!("Missing closing ')' token in filter '{rest}'")
    } else if rest.starts_with('[') {
        format!("Missing closing ']' token in filter '{rest}'")
    } else {
        format!("Unexpected token '{rest}' in filter")
    }))
}

// A word, or a bracketed filter joined to what is before it.
fn word_at(text: &str, tokens: &mut Vec<Token>) -> Option<(usize, String)> {
    if let Some(mut len) = enclosed(text, '[', ']') {
        if text[len..].starts_with('.') {
            len += 1;
        }
        let before = tokens
            .pop()
            .map_or("undefined".to_string(), |t| js::string(&t.value));
        return Some((len, before + &text[..len]));
    }
    let first = text.chars().next()?;
    if !(is_word(first) || first == '-' || first == '$') {
        return None;
    }
    let len = run(text, |c| is_word(c) || "-$._:/%".contains(c));
    Some((len, text[..len].to_string()))
}

fn push_word(tokens: &mut Vec<Token>, word: String) -> bool {
    let mut current = Token {
        kind: TokenKind::Word,
        value: json!(word),
    };
    if let Some(last) = tokens.last() {
        let joins = last.kind == TokenKind::Word
            && last.value.as_str().is_some_and(|v| v.ends_with('.'));
        if joins {
            current.value = json!(js::string(&last.value) + &word);
            tokens.pop();
        } else if last.kind == TokenKind::Comparator {
            current = Token {
                kind: TokenKind::Value,
                value: json!(format!("\"{word}\"")),
            };
        } else if last.kind != TokenKind::Operator {
            return false;
        }
    }
    tokens.push(current);
    true
}

// ---------------------------------------------------------------------------
// Paths.
// ---------------------------------------------------------------------------

/// A path cut at its dots, but not at the dot of a version (`:2.0:`) or at
/// one inside a bracketed filter.
// A hot path: once per path of every filter and PATCH operation.
pub(crate) fn split_path(path: &str) -> Vec<&str> {
    let bytes = path.as_bytes();
    // Whether the next bracket after each place closes one.
    let mut closes = vec![false; bytes.len() + 1];
    for (at, b) in bytes.iter().enumerate().rev() {
        closes[at] = match b {
            b']' => true,
            b'[' => false,
            _ => closes[at + 1],
        };
    }
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let digit = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_digit);
    let mut out = Vec::new();
    let mut start = 0;
    for (at, b) in bytes.iter().enumerate() {
        if *b != b'.' {
            continue;
        }
        let after_version = at >= 2 && digit(at - 1) && !word(bytes[at - 2]);
        let before_version =
            digit(at + 1) && bytes.get(at + 2).is_some_and(|b| !word(*b));
        if after_version || before_version || closes[at + 1] {
            continue;
        }
        out.push(&path[start..at]);
        start = at + 1;
    }
    out.push(&path[start..]);
    out
}

/// A part of a path, and the bracketed filter at its end.
// A hot path, as `split_path()`.
pub(crate) fn split_filter(part: &str) -> Option<(&str, Option<&str>)> {
    if part.is_empty() || part.contains(ends_line) {
        return None;
    }
    if part.ends_with(']') {
        let first = part.chars().next().map_or(0, char::len_utf8);
        if let Some(at) = part[first..].find('[') {
            return Some((&part[..first + at], Some(&part[first + at..])));
        }
    }
    Some((part, None))
}

fn is_plain(part: &str) -> Result<bool, Thrown> {
    let (_, filter) = split_filter(part).ok_or_else(unreadable)?;
    Ok(filter.is_none())
}

fn all_plain<'p>(parts: impl Iterator<Item = &'p str>) -> Result<bool, Thrown> {
    for part in parts {
        if !is_plain(part)? {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// The expression.
// ---------------------------------------------------------------------------

fn operations(input: &[Token], operator: &str) -> Vec<Vec<Token>> {
    let mut out = Vec::new();
    let mut held = Vec::new();
    for token in input {
        let splits = token.kind == TokenKind::Operator
            && token
                .value
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case(operator));
        if splits {
            out.push(std::mem::take(&mut held));
        } else {
            held.push(token.clone());
        }
    }
    if !held.is_empty() {
        out.push(held);
    }
    out
}

fn path_of(token: Option<&Token>) -> Result<&str, Thrown> {
    token.and_then(|t| t.value.as_str()).ok_or_else(unreadable)
}

fn token_or_nothing(token: Option<Token>) -> Expr {
    token.map_or(Expr::Nothing, Expr::Token)
}

// The alternatives a bracketed filter adds, each an expression on the full
// path of what is inside the brackets.
fn bracketed(filter: &str, spent: &str) -> Result<Vec<Vec<Expr>>, Thrown> {
    let inner = tokenise(&filter[1..filter.len() - 1])?;
    let mut out = Vec::new();
    for branch in operations(&inner, "or") {
        let mut joins = Vec::new();
        for join in parse(&branch, true)? {
            let Expr::List(mut join) = join else {
                return Err(unreadable());
            };
            let ends_in_comparator = join.last().is_some_and(|e| {
                e.lower().is_ok_and(|t| COMPARATORS.contains(&t.as_str()))
            });
            let negated =
                join.len() == 4 || (join.len() == 3 && ends_in_comparator);
            let negative = match negated.then(|| join.remove(0)) {
                None | Some(Expr::Nothing) => Expr::Nothing,
                Some(n) => Expr::text(n.lower()?),
            };
            let mut join = join.into_iter();
            let path = match join.next() {
                None | Some(Expr::Nothing) => "undefined".to_string(),
                Some(Expr::Value(Value::Null)) => "null".to_string(),
                Some(p) => p.written(),
            };
            joins.push(Expr::List(vec![
                negative,
                Expr::text(format!("{spent}.{path}")),
                join.next().unwrap_or(Expr::Nothing),
                join.next().unwrap_or(Expr::Nothing),
            ]));
        }
        out.push(joins);
    }
    Ok(out)
}

// One join whose path has a bracketed filter in it, as alternatives.
fn expand(
    path: &str,
    negative: Option<&Token>,
    comparator: Option<&Token>,
    value: Option<&Token>,
) -> Result<Vec<Vec<Expr>>, Thrown> {
    let parts: Vec<&str> = split_path(path)
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    let plain = |t: Option<&Token>| {
        t.map_or(Expr::Nothing, |t| Expr::Value(t.value.clone()))
    };
    let own = |spent: &[&str]| {
        Expr::List(vec![
            plain(negative),
            Expr::text(spent.join(".")),
            plain(comparator),
            plain(value),
        ])
    };
    let mut results: Vec<Vec<Expr>> = Vec::new();
    let mut spent: Vec<&str> = Vec::new();
    for part in &parts {
        // The first place a part is at, as `indexOf()` finds it.
        let last =
            parts.iter().position(|p| p == part) == Some(parts.len() - 1);
        let (key, filter) = split_filter(part).ok_or_else(unreadable)?;
        spent.push(key);
        let Some(filter) = filter else {
            if last && !results.is_empty() {
                if comparator.is_none() {
                    return Err(unreadable());
                }
                for result in &mut results {
                    result.push(own(&spent));
                }
            }
            continue;
        };
        let mut branches = bracketed(filter, &spent.join("."))?;
        if last && comparator.is_some() {
            for branch in &mut branches {
                branch.push(own(&spent));
            }
        }
        if results.is_empty() {
            results = branches;
            continue;
        }
        let branches: Vec<Expr> = branches.into_iter().flatten().collect();
        if results.len().saturating_mul(branches.len()) > MAX_ALTERNATIVES {
            return Err(too_many());
        }
        if let [only] = &branches[..] {
            for result in &mut results {
                result.push(only.clone());
            }
        } else {
            results = results
                .iter()
                .flat_map(|result| {
                    branches.iter().map(|branch| {
                        let mut one = result.clone();
                        one.push(branch.clone());
                        one
                    })
                })
                .collect();
        }
    }
    Ok(results)
}

// Alternatives written out as the text of a group.
fn written(results: &[Vec<Expr>]) -> String {
    results
        .iter()
        .map(|result| {
            result
                .iter()
                .map(|e| {
                    e.list()
                        .unwrap_or_default()
                        .iter()
                        .map(Expr::written)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect::<Vec<_>>()
                .join(" and ")
        })
        .collect::<Vec<_>>()
        .join(" or ")
}

/// `Filter.#parse()`: `nested` where the tokens are a branch of a larger
/// expression, whose terms are handed back as they were read.
fn parse(tokens: &[Token], nested: bool) -> Result<Vec<Expr>, Thrown> {
    let values = |tokens: &[Token]| {
        Expr::List(
            tokens
                .iter()
                .map(|t| Expr::Value(t.value.clone()))
                .collect(),
        )
    };
    let simple = !tokens
        .iter()
        .any(|t| matches!(t.kind, TokenKind::Operator | TokenKind::Group));
    if simple && !tokens.is_empty() {
        let path = path_of(tokens.first())?;
        if all_plain(split_path(path).into_iter())? {
            let all = values(tokens);
            return Ok(vec![if nested { all } else { objectify(all)? }]);
        }
    }
    let mut expressions: Vec<Vec<Expr>> = Vec::new();
    for branch in operations(tokens, "or") {
        expressions.extend(conjunction(&branch)?);
        if expressions.len() > MAX_ALTERNATIVES {
            return Err(too_many());
        }
    }
    let mut results = Vec::new();
    for expression in expressions {
        if nested && all_lists(&expression) {
            results.extend(expression);
        } else {
            results.push(objectify(Expr::List(expression))?);
        }
    }
    Ok(results)
}

// One branch of an "or": the alternatives its groups make of it.
fn conjunction(branch: &[Token]) -> Result<Vec<Vec<Expr>>, Thrown> {
    let grouped = |e: &Vec<Token>| e.iter().any(|t| t.kind == TokenKind::Group);
    let (groups, plain): (Vec<_>, Vec<_>) =
        operations(branch, "and").into_iter().partition(grouped);
    let mut expression: Vec<Expr> = Vec::new();
    // Each is a negation and the text of a group.
    let mut waiting: Vec<(bool, Value)> = groups
        .into_iter()
        .map(|g| {
            let mut g = g.into_iter();
            let first = g.next().map_or(Value::Null, |t| t.value);
            match g.next() {
                Some(second) => (true, second.value),
                None => (false, first),
            }
        })
        .collect();
    for mut join in plain {
        let first = join.first().ok_or_else(unreadable)?;
        let negated = first.kind == TokenKind::Operator
            && first
                .value
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case("not"));
        let negative = negated.then(|| join.remove(0));
        let mut join = join.into_iter();
        let (path, comparator, value) = (join.next(), join.next(), join.next());
        let text = path_of(path.as_ref())?;
        let parts = split_path(text);
        if all_plain(parts.into_iter().filter(|p| !p.is_empty()))? {
            expression.push(Expr::List(vec![
                token_or_nothing(negative),
                token_or_nothing(path),
                token_or_nothing(comparator),
                token_or_nothing(value),
            ]));
            continue;
        }
        let mut results = expand(
            text,
            negative.as_ref(),
            comparator.as_ref(),
            value.as_ref(),
        )?;
        if results.len() == 1 {
            expression.extend(results.remove(0));
        } else {
            waiting.push((false, json!(written(&results))));
        }
    }
    let mut alternatives: Vec<Vec<Expr>> = Vec::new();
    let mut opened = false;
    for (negated, text) in waiting {
        let text = text.as_str().ok_or_else(unreadable)?;
        let tokens = if negated {
            tokenise(&negate(text))?
        } else {
            tokenise(text)?
        };
        let branches = operations(&tokens, "or");
        if let [only] = &branches[..] {
            expression.extend(parse(only, true)?);
            continue;
        }
        let parsed = branches
            .iter()
            .map(|b| parse(b, true))
            .collect::<Result<Vec<_>, _>>()?;
        if alternatives.is_empty() {
            alternatives.push(Vec::new());
        }
        let nothing = [Expr::List(Vec::new())];
        let heads: &[Expr] = if expression.is_empty() {
            &nothing
        } else {
            &expression
        };
        let size = alternatives
            .len()
            .saturating_mul(heads.len())
            .saturating_mul(parsed.len());
        if size > MAX_ALTERNATIVES {
            return Err(too_many());
        }
        let mut next = Vec::with_capacity(size);
        for group in &alternatives {
            for head in heads {
                for branch in &parsed {
                    let mut one = Vec::new();
                    if let Some(terms) = head.list().filter(|t| !t.is_empty()) {
                        one.push(Expr::List(
                            terms.iter().map(Expr::plain).collect(),
                        ));
                    }
                    one.extend(group.iter().cloned());
                    one.extend(branch.iter().cloned());
                    next.push(one);
                }
            }
        }
        alternatives = next;
        opened = true;
    }
    if opened && !alternatives.is_empty() {
        return Ok(alternatives);
    }
    let mut out = Vec::new();
    for e in expression {
        let Expr::List(terms) = e else {
            return Err(unreadable());
        };
        out.push(Expr::List(terms.iter().map(Expr::plain).collect()));
    }
    Ok(vec![out])
}

// "not" carried over a group's members, as the library writes it.
fn negate(text: &str) -> String {
    let text = text
        .replace(" and ", " and not ")
        .replace(" or ", " or not ")
        .replace(" and not not ", " and ")
        .replace(" or not not ", " or ");
    format!("not {text}")
}

// A value as an expression holds it: `null`, or without its quotes.
fn unquoted(value: Expr) -> Expr {
    let Expr::Value(Value::String(text)) = &value else {
        return value;
    };
    if text == "null" {
        return Expr::Value(Value::Null);
    }
    let quoted = text.len() >= 2
        && text.starts_with('"')
        && text.ends_with('"')
        && !text.contains(ends_line);
    if quoted {
        return Expr::text(&text[1..text.len() - 1]);
    }
    value
}

fn first_lower(key: &str) -> String {
    let mut chars = key.chars();
    chars
        .next()
        .map(|c| c.to_lowercase().collect::<String>() + chars.as_str())
        .unwrap_or_default()
}

/// `Filter.#objectify()`: lists of terms as one object, a path a member.
fn objectify(expressions: Expr) -> Result<Expr, Thrown> {
    let items = match expressions {
        Expr::List(items) => items,
        other => return Ok(other),
    };
    if all_members(&items) {
        return Ok(Expr::List(items));
    }
    let lists = if all_lists(&items) {
        items
    } else {
        vec![Expr::List(items)]
    };
    let mut result: IndexMap<String, Expr> = IndexMap::new();
    for list in lists {
        let Expr::List(mut terms) = list else {
            return Err(unreadable());
        };
        let negative = (terms.len() == 4).then(|| terms.remove(0));
        let negative = negative.and_then(|n| n.lower().ok());
        let mut terms = terms.into_iter();
        let path = match terms.next() {
            Some(Expr::Value(Value::String(p))) => p,
            _ => return Err(unreadable()),
        };
        let comparator = terms.next().unwrap_or(Expr::Nothing);
        let value = unquoted(terms.next().unwrap_or(Expr::Nothing));
        let parts: Vec<&str> = split_path(&path)
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect();
        let mut names = Vec::new();
        let mut ends = false;
        for key in &parts {
            names.push(first_lower(key));
            // The first place the key is at, as `indexOf()` finds it.
            let at = parts.iter().position(|p| p == key);
            if at == Some(parts.len() - 1) {
                ends = true;
                break;
            }
        }
        if !ends {
            reach(&mut result, &names);
            continue;
        }
        let mut expression = Vec::new();
        expression.extend(negative.map(Expr::text));
        expression.push(Expr::text(comparator.lower()?));
        if value != Expr::Nothing {
            expression.push(value);
        }
        let Some(last) = names.pop() else { continue };
        let Some(target) = reach(&mut result, &names) else {
            continue;
        };
        let expression = Expr::List(expression);
        match target.get_mut(&last) {
            None => {
                target.insert(last, expression);
            }
            Some(Expr::List(held)) if all_lists(held) => held.push(expression),
            Some(held) => {
                let before = std::mem::replace(held, Expr::Nothing);
                *held = Expr::List(vec![before, expression]);
            }
        }
    }
    Ok(Expr::Members(result))
}

// The object at the end of a path, made on the way. `None` where a term is
// already there: what is below a term is not kept.
fn reach<'r>(
    result: &'r mut IndexMap<String, Expr>,
    names: &[String],
) -> Option<&'r mut IndexMap<String, Expr>> {
    let mut target = result;
    for name in names {
        let held = target
            .entry(name.clone())
            .or_insert_with(|| Expr::Members(IndexMap::new()));
        match held {
            Expr::Members(inner) => target = inner,
            _ => return None,
        }
    }
    Some(target)
}

/// A filter, read.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter {
    pub(crate) alternatives: Vec<IndexMap<String, Expr>>,
}

impl Filter {
    /// A filter from its text.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(expression: &str) -> Result<Filter, Thrown> {
        if js::trim(expression).is_empty() {
            return Err(Thrown::Type(
                "Expected 'expression' parameter string value to not be \
                 empty in Filter constructor"
                    .to_string(),
            ));
        }
        let read = parse(&tokenise(expression)?, false)?;
        let mut alternatives = Vec::with_capacity(read.len());
        for one in read {
            alternatives.push(match one {
                Expr::Members(m) => m,
                Expr::List(items) => items
                    .into_iter()
                    .enumerate()
                    .map(|(at, e)| (at.to_string(), e))
                    .collect(),
                _ => return Err(unreadable()),
            });
        }
        Ok(Filter { alternatives })
    }

    // A hot path: once per resource or value, so no span.
    /// A filter from expression objects, checked.
    pub(crate) fn of(
        alternatives: Vec<IndexMap<String, Expr>>,
    ) -> Result<Filter, Thrown> {
        for (at, one) in alternatives.iter().enumerate() {
            validate(one, at + 1, "")?;
        }
        Ok(Filter { alternatives })
    }

    // A hot path: once per resource or value, so no span.
    /// The part of an attribute filter that is about an extension, on the
    /// extension's own names.
    pub(crate) fn for_extension(&self, id: &str) -> Option<Filter> {
        let prefix = format!("{id}:");
        let alternatives: Vec<IndexMap<String, Expr>> = self
            .alternatives
            .iter()
            .map(|one| {
                one.iter()
                    .filter_map(|(k, v)| {
                        k.strip_prefix(&prefix)
                            .map(|rest| (rest.to_string(), v.clone()))
                    })
                    .collect::<IndexMap<_, _>>()
            })
            .filter(|one| !one.is_empty())
            .collect();
        (!alternatives.is_empty()).then_some(Filter { alternatives })
    }

    /// Which of these values match, by their place in the list.
    #[tracing::instrument(level = "debug", skip_all, fields(n = values.len()))]
    pub fn matches(&self, values: &[Value]) -> Result<Vec<usize>, Thrown> {
        let mut out = Vec::new();
        for (at, value) in values.iter().enumerate() {
            if self.fits(Some(value))? {
                out.push(at);
            }
        }
        Ok(out)
    }

    fn fits(&self, value: Option<&Value>) -> Result<bool, Thrown> {
        for one in &self.alternatives {
            let mut all = true;
            for (attribute, expressions) in one {
                let actual = member(value, attribute)?;
                if !satisfied(attribute, expressions, actual)? {
                    all = false;
                    break;
                }
            }
            if all {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

// A member of a value, its name in any case. Nothing has no members to ask.
fn member<'v>(
    value: Option<&'v Value>,
    name: &str,
) -> Result<Option<&'v Value>, Thrown> {
    match value {
        None | Some(Value::Null) => Err(Thrown::Type(
            "Cannot convert undefined or null to object".to_string(),
        )),
        Some(Value::Object(map)) => {
            let lower = name.to_lowercase();
            Ok(map
                .iter()
                .find(|(k, _)| k.to_lowercase() == lower)
                .map(|(_, v)| v))
        }
        Some(Value::Array(items)) => {
            Ok(name.parse::<usize>().ok().and_then(|at| items.get(at)))
        }
        Some(_) => Ok(None),
    }
}

fn satisfied(
    attribute: &str,
    expressions: &Expr,
    actual: Option<&Value>,
) -> Result<bool, Thrown> {
    if let Some(Value::Array(items)) = actual {
        let own = |e: &Expr| -> Result<bool, Thrown> {
            let inner = match e {
                Expr::List(_) => {
                    IndexMap::from([(attribute.to_string(), e.clone())])
                }
                Expr::Members(m) => m.clone(),
                _ => return Err(unreadable()),
            };
            let filter = Filter::of(vec![inner])?;
            // Every value is asked, as a filter over a list asks them.
            Ok(!filter.matches(items)?.is_empty())
        };
        let one = std::slice::from_ref(expressions);
        for e in expressions.list().unwrap_or(one) {
            if own(e)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    match expressions {
        Expr::Members(m) => Filter::of(vec![m.clone()])?.fits(actual),
        Expr::List(items) => {
            let one = std::slice::from_ref(expressions);
            let mut result = false;
            for terms in if all_lists(items) { items } else { one } {
                result = compare(terms.list().unwrap_or_default(), actual)?;
                if !result {
                    break;
                }
            }
            Ok(result)
        }
        _ => Err(unreadable()),
    }
}

fn compare(terms: &[Expr], actual: Option<&Value>) -> Result<bool, Thrown> {
    let first = terms.first().ok_or_else(unreadable)?.lower()?;
    let negate = first == "not";
    let rest = &terms[usize::from(negate)..];
    let comparator = rest.first().ok_or_else(unreadable)?.lower()?;
    let mut expected = match rest.get(1) {
        Some(Expr::Value(v)) => Some(v.clone()),
        _ => None,
    };
    if ["eq", "ne"].contains(&comparator.as_str())
        && actual.is_some_and(Value::is_boolean)
    {
        let word = expected.as_ref().and_then(Value::as_str);
        match word.map(str::to_lowercase).as_deref() {
            Some("true") => expected = Some(json!(true)),
            Some("false") => expected = Some(json!(false)),
            _ => {}
        }
    }
    let text =
        |v: Option<&Value>| v.map_or("undefined".to_string(), js::string);
    let equal = || {
        let expected = expected.as_ref().filter(|v| !v.is_null());
        match (actual, expected) {
            (None, None) => true,
            (Some(Value::Number(a)), Some(Value::Number(b))) => {
                a.as_f64() == b.as_f64()
            }
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    };
    let order = || ordered(actual, expected.as_ref());
    let result = match comparator.as_str() {
        "eq" => equal(),
        "ne" => !equal(),
        "co" => text(actual).contains(&text(expected.as_ref())),
        "sw" => text(actual).starts_with(&text(expected.as_ref())),
        "ew" => text(actual).ends_with(&text(expected.as_ref())),
        "gt" => order() == Some(Ordering::Greater),
        "lt" => order() == Some(Ordering::Less),
        "ge" => order().is_some_and(Ordering::is_ge),
        "le" => order().is_some_and(Ordering::is_le),
        "pr" => actual.is_some(),
        "np" => actual.is_none(),
        _ => false,
    };
    Ok(result != negate)
}

// Two values in order: dates as instants, and otherwise two values of one
// type.
fn ordered(a: Option<&Value>, b: Option<&Value>) -> Option<Ordering> {
    let (a, b) = (a?, b?);
    if let Some(text) = a.as_str().filter(|t| js::is_iso_date(t)) {
        if let Some(at) = js::date_ms(text) {
            let other = match b {
                Value::Null => Some(0),
                Value::Bool(b) => Some(i64::from(*b)),
                Value::Number(n) => n.as_f64().map(|f| f.trunc() as i64),
                Value::String(s) => js::date_ms(s),
                _ => None,
            }?;
            return Some(at.cmp(&other));
        }
    }
    match (a, b) {
        (Value::String(a), Value::String(b)) => {
            Some(a.encode_utf16().cmp(b.encode_utf16()))
        }
        (Value::Number(a), Value::Number(b)) => {
            a.as_f64()?.partial_cmp(&b.as_f64()?)
        }
        (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
        _ => None,
    }
}

/// `Filter.#validate()`.
fn validate(
    one: &IndexMap<String, Expr>,
    index: usize,
    prefix: &str,
) -> Result<(), Thrown> {
    let fail = |text: String| Err(Thrown::Type(text));
    let at = format!("Filter expression object #{index}");
    if one.is_empty() {
        return fail(if prefix.is_empty() {
            format!("Missing expression properties for {at}")
        } else {
            let mut name = prefix.to_string();
            name.pop();
            format!("Missing expressions for property '{name}' of {at}")
        });
    }
    for (attribute, expression) in one {
        let name = format!("{prefix}{attribute}");
        let items = match expression {
            Expr::Members(m) => {
                validate(m, index, &format!("{name}."))?;
                continue;
            }
            Expr::List(items) => items,
            _ => {
                return fail(format!(
                    "Expected plain object or expression array in property \
                     '{name}' of {at}"
                ))
            }
        };
        let nested = items.iter().any(|e| matches!(e, Expr::List(_)));
        let known = |e: &Expr| matches!(e, Expr::List(_) | Expr::Members(_));
        if nested && !items.iter().all(known) {
            return fail(format!(
                "Unexpected nested array in property '{name}' of {at}"
            ));
        }
        let own = std::slice::from_ref(expression);
        for e in if nested { items } else { own } {
            let terms = match e {
                Expr::Members(m) => {
                    validate(m, index, &name)?;
                    continue;
                }
                other => other.list().unwrap_or_default(),
            };
            let negated = terms
                .first()
                .is_some_and(|t| t.lower().is_ok_and(|t| t == "not"));
            let terms = &terms[usize::from(negated)..];
            let comparator = match terms.first() {
                Some(Expr::Value(Value::String(c))) if !c.is_empty() => c,
                _ => {
                    return fail(format!(
                        "Missing comparator in property '{name}' of {at}"
                    ))
                }
            };
            let alone =
                ["pr", "np"].contains(&comparator.to_lowercase().as_str());
            let expected = terms.get(1).is_some_and(|e| *e != Expr::Nothing);
            if alone && expected {
                return fail(format!(
                    "Unexpected comparison value for '{comparator}' \
                     comparator in property '{name}' of {at}"
                ));
            }
            if !alone && !expected {
                return fail(format!(
                    "Missing expected comparison value for '{comparator}' \
                     comparator in property '{name}' of {at}"
                ));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Case. RFC 7643 section 2.2: a string compares without case unless its
// attribute says `caseExact`. The matcher above compares exactly, so both
// sides are lowered first, for exactly the attributes that ask for it.
// ---------------------------------------------------------------------------

/// A filter made ready for one schema: its values lowered where the schema
/// compares without case, and the paths whose stored values have to be.
#[derive(Debug, Clone)]
pub struct Folded {
    filter: Filter,
    paths: Vec<Vec<String>>,
}

impl Folded {
    /// `foldFilter()`. An ordering comparison of a value with no order is
    /// refused (RFC 7644 section 3.4.2.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(filter: &Filter, schema: &Schema) -> Result<Folded, Thrown> {
        let mut paths = Vec::new();
        let mut alternatives = Vec::new();
        for one in &filter.alternatives {
            alternatives.push(fold(one, &[], schema, &mut paths)?);
        }
        let filter = if paths.is_empty() {
            filter.clone()
        } else {
            Filter::of(alternatives)?
        };
        Ok(Folded { filter, paths })
    }

    /// Which resources match, by their place in the list.
    #[tracing::instrument(level = "debug", skip_all, fields(n = values.len()))]
    pub fn matches(&self, values: &[Value]) -> Result<Vec<usize>, Thrown> {
        if self.paths.is_empty() {
            return self.filter.matches(values);
        }
        let folded: Vec<Value> = values
            .iter()
            .map(|value| {
                let mut copy = value.clone();
                for path in &self.paths {
                    fold_value(&mut copy, path);
                }
                copy
            })
            .collect();
        self.filter.matches(&folded)
    }
}

fn fold(
    node: &IndexMap<String, Expr>,
    prefix: &[String],
    schema: &Schema,
    paths: &mut Vec<Vec<String>>,
) -> Result<IndexMap<String, Expr>, Thrown> {
    let mut out = IndexMap::new();
    for (key, value) in node {
        let mut path = prefix.to_vec();
        path.push(key.clone());
        let folded = match value {
            Expr::Members(m) => Expr::Members(fold(m, &path, schema, paths)?),
            Expr::List(items) => {
                let leaf = matches!(
                    items.first(),
                    Some(Expr::Value(Value::String(_)))
                );
                if leaf {
                    Expr::List(fold_terms(items, &path, schema, paths)?)
                } else {
                    let mut held = Vec::new();
                    for one in items {
                        held.push(match one {
                            Expr::List(terms) if all_lists(items) => {
                                Expr::List(fold_terms(
                                    terms, &path, schema, paths,
                                )?)
                            }
                            Expr::Members(m) => {
                                Expr::Members(fold(m, &path, schema, paths)?)
                            }
                            // Terms beside an object are read by their
                            // places, and mean nothing to the matcher.
                            Expr::List(terms) => Expr::Members(
                                terms
                                    .iter()
                                    .enumerate()
                                    .map(|(at, e)| (at.to_string(), e.clone()))
                                    .collect(),
                            ),
                            other => other.clone(),
                        });
                    }
                    Expr::List(held)
                }
            }
            other => other.clone(),
        };
        out.insert(key.clone(), folded);
    }
    Ok(out)
}

fn fold_terms(
    terms: &[Expr],
    path: &[String],
    schema: &Schema,
    paths: &mut Vec<Vec<String>>,
) -> Result<Vec<Expr>, Thrown> {
    let lower = |at: usize| terms.get(at).and_then(|t| t.lower().ok());
    let negated = usize::from(lower(0).as_deref() == Some("not"));
    let comparator = lower(negated).unwrap_or_default();
    let dotted = path.join(".");
    let attribute = match schema.target(&dotted) {
        Ok(Target::Attribute(a)) => a,
        Ok(Target::Schema(_)) => return Ok(terms.to_vec()),
        Err(e) => {
            tracing::debug!("Caught in fold_terms(): {e}");
            return Ok(terms.to_vec());
        }
    };
    let orders = ["gt", "ge", "lt", "le"].contains(&comparator.as_str());
    if orders && matches!(attribute.kind, Kind::Boolean | Kind::Binary) {
        return Err(Thrown::Scim(
            crate::error::ScimError::new(
                400,
                Some(ScimType::InvalidFilter),
                format!(
                    "\"{comparator}\" orders values, and {dotted} is a {} \
                     attribute, which has no order: RFC 7644 section \
                     3.4.2.2 refuses such a comparison.",
                    attribute.kind.as_str()
                ),
            )
            .coded(sts_core::errors::codes::STS_SCIM_0082),
        ));
    }
    let mut out = terms.to_vec();
    let textual = matches!(attribute.kind, Kind::String | Kind::Reference);
    if textual && !attribute.case_exact {
        if let Some(Expr::Value(Value::String(s))) = out.get_mut(negated + 1) {
            *s = s.to_lowercase();
            let seen = dotted.to_lowercase();
            if !paths.iter().any(|p| p.join(".").to_lowercase() == seen) {
                paths.push(path.to_vec());
            }
        }
    }
    Ok(out)
}

fn fold_value(node: &mut Value, path: &[String]) {
    match node {
        Value::Array(items) => {
            for one in items {
                fold_value(one, path);
            }
        }
        Value::String(s) if path.is_empty() => *s = s.to_lowercase(),
        Value::Object(map) => {
            let Some((name, rest)) = path.split_first() else {
                return;
            };
            let lower = name.to_lowercase();
            let held = map.iter_mut().find(|(k, _)| k.to_lowercase() == lower);
            if let Some((_, held)) = held {
                fold_value(held, rest);
            }
        }
        _ => {}
    }
}

/// The names a filter asks `userName` to be, where that is all it asks
/// (`userNameLookups()`): a directory can answer it from its name index.
#[tracing::instrument(level = "debug", skip_all)]
pub fn user_names(filter: &Filter) -> Option<Vec<String>> {
    let all = &filter.alternatives;
    if all.is_empty() || all.len() > 16 {
        return None;
    }
    let mut out = Vec::new();
    for one in all {
        let (key, terms) = one.first().filter(|_| one.len() == 1)?;
        let [comparator, Expr::Value(Value::String(name))] = terms.list()?
        else {
            return None;
        };
        let asks = key.eq_ignore_ascii_case("username")
            && comparator.lower().is_ok_and(|c| c == "eq");
        if !asks {
            return None;
        }
        out.push(name.clone());
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// attributes and excludedAttributes (RFC 7644 section 3.9).
// ---------------------------------------------------------------------------

/// The filter an `attributes` parameter is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wanted(names: &str) -> Result<Filter, Thrown> {
    listed(names, "pr")
}

/// The filter an `excludedAttributes` parameter is.
#[tracing::instrument(level = "debug", skip_all)]
pub fn unwanted(names: &str) -> Result<Filter, Thrown> {
    listed(names, "np")
}

fn listed(names: &str, comparator: &str) -> Result<Filter, Thrown> {
    let terms: Vec<String> = names
        .split(',')
        .map(|n| format!("{n} {comparator}"))
        .collect();
    Filter::new(&terms.join(" and "))
}

// A hot path: once per resource or value, so no span.
/// Cuts a resource to what the filter asks for.
pub(crate) fn project(
    schema: &Schema,
    filter: &Filter,
    target: Object,
) -> Result<Object, Thrown> {
    let mut held = Value::Object(target);
    for one in &filter.alternatives {
        held = cut(schema, one, held, "")?;
    }
    match held {
        Value::Object(map) => Ok(map),
        _ => Ok(Object::new()),
    }
}

fn only_excludes(node: &Expr) -> bool {
    match node {
        Expr::List(items) => {
            items.first().is_some_and(|e| *e == Expr::text("np"))
        }
        Expr::Members(m) => m.values().all(only_excludes),
        _ => true,
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Object(m) => m.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::String(s) => s.is_empty(),
        _ => true,
    }
}

fn cut(
    schema: &Schema,
    filter: &IndexMap<String, Expr>,
    data: Value,
    prefix: &str,
) -> Result<Value, Thrown> {
    if filter.is_empty() {
        return Ok(data);
    }
    let data = match data {
        Value::Array(items) => {
            let mut out = Vec::new();
            for one in items {
                let one = cut(schema, filter, one, prefix)?;
                if !is_empty(&one) {
                    out.push(one);
                }
            }
            return Ok(Value::Array(out));
        }
        Value::Object(map) => map,
        _ => Object::new(),
    };
    let full = |key: &str| {
        if prefix.is_empty() {
            key.to_string()
        } else {
            format!("{prefix}.{key}")
        }
    };
    let mut inclusions: Vec<String> = Vec::new();
    let mut exclusions: Vec<String> = Vec::new();
    for (key, expression) in filter {
        let target = match schema.target(&full(key)) {
            Ok(t) => t,
            Err(e) => {
                tracing::debug!("Caught in cut(): {e}");
                continue;
            }
        };
        let Expr::List(items) = expression else {
            continue;
        };
        let name = match target {
            Target::Schema(s) => &s.id,
            Target::Attribute(_) if key.starts_with("urn:") => continue,
            Target::Attribute(a) => &a.name,
        };
        let says = |word: &str| {
            items.iter().any(|e| {
                let first = match e {
                    Expr::List(inner) => inner.first(),
                    other => Some(other),
                };
                first == Some(&Expr::text(word))
            })
        };
        if says("pr") {
            inclusions.push(name.clone());
        } else if says("np") {
            exclusions.push(name.clone());
        }
    }
    if inclusions.is_empty() && filter.values().all(only_excludes) {
        let every: Vec<&String> = if prefix.is_empty() {
            schema
                .attributes
                .iter()
                .map(|a| &a.name)
                .chain(schema.extensions.iter().map(|e| &e.schema.id))
                .collect()
        } else {
            match schema.target(prefix)? {
                Target::Attribute(a) => {
                    a.sub_attributes.iter().map(|s| &s.name).collect()
                }
                Target::Schema(_) => Vec::new(),
            }
        };
        inclusions.extend(
            every
                .into_iter()
                .filter(|n| !exclusions.contains(n))
                .cloned(),
        );
    } else if !inclusions.is_empty() {
        for extension in &schema.extensions {
            let id = &extension.schema.id;
            if !filter.keys().any(|k| k.starts_with(id.as_str())) {
                exclusions.push(id.clone());
            }
        }
    }
    let mut out = Object::new();
    for (key, value) in data {
        let asked = filter.get(&key);
        match schema.target(&full(&key))? {
            Target::Schema(_) => {
                let unasked = !exclusions.contains(&key)
                    && !is_empty(&value)
                    && !matches!(asked, Some(Expr::List(_)));
                if unasked || (asked.is_some() && inclusions.contains(&key)) {
                    out.insert(key, value);
                }
            }
            Target::Attribute(a) if a.returned == "always" => {
                out.insert(key, value);
            }
            Target::Attribute(a) => {
                if a.returned == "never" || exclusions.contains(&key) {
                    continue;
                }
                let kept = match asked.filter(|_| a.kind == Kind::Complex) {
                    Some(expression) => {
                        let held = part(schema, expression, value, &key)?;
                        let keep = !a.multi_valued || !is_empty(&held);
                        keep.then_some(held)
                    }
                    None => inclusions.contains(&a.name).then_some(value),
                };
                if let Some(value) = kept {
                    out.insert(key, value);
                }
            }
        }
    }
    Ok(Value::Object(out))
}

// A complex attribute the filter says something about.
fn part(
    schema: &Schema,
    expression: &Expr,
    value: Value,
    key: &str,
) -> Result<Value, Thrown> {
    let items = match expression {
        Expr::Members(m) => return cut(schema, m, value, key),
        Expr::List(items) => items,
        _ => return Err(unreadable()),
    };
    let nested = |e: &Expr| matches!(e, Expr::List(_) | Expr::Members(_));
    if !items.iter().any(nested) {
        return Ok(value);
    }
    let objects: Vec<IndexMap<String, Expr>> = items
        .iter()
        .filter_map(|e| match e {
            Expr::Members(m) => Some(m.clone()),
            _ => None,
        })
        .collect();
    let filter = Filter::of(objects)?;
    let Value::Array(values) = value else {
        return Err(unreadable());
    };
    let kept = filter.matches(&values)?;
    Ok(Value::Array(
        kept.into_iter().map(|at| values[at].clone()).collect(),
    ))
}
