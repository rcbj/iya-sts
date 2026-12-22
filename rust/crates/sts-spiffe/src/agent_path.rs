// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIRE'S AGENT PATH TEMPLATES (`spiffe/spiffe_agent_path.ts`, #40): the
//! subset of Go's `text/template` an agent path needs, evaluated over what
//! the attestor verified. What is outside the subset is REFUSED when the
//! template is parsed, because one that rendered something different from
//! what SPIRE renders would give an agent another identity.
//!
//! Node's readings are kept where they differ from Go's: a function given
//! too few arguments reads the missing one as `undefined`, and a character
//! the tokenizer cannot place is skipped when something readable follows.

use std::sync::LazyLock;

use base64::Engine;
use regex::Regex;
use serde_json::Value as Json;
use sts_crypto::content_hash::sha1;
use sts_crypto::raw_sig::Sha256Digester;

use crate::js;

/// The sprig functions a template may call, in the order a refusal lists
/// them. Each takes the piped value LAST, as sprig does.
pub const FUNCTIONS: [&str; 15] = [
    "lower",
    "upper",
    "trim",
    "trimAll",
    "trimPrefix",
    "trimSuffix",
    "replace",
    "trunc",
    "nospace",
    "sha1sum",
    "sha256sum",
    "b64enc",
    "b32enc",
    "quote",
    "base",
];

#[derive(Clone, Debug, PartialEq)]
enum Operand {
    /// A path into the data; empty is `.` itself.
    Field(Vec<String>),
    Literal(Json),
}

#[derive(Clone, Debug, PartialEq)]
struct Command {
    /// `None` for a bare operand.
    function: Option<&'static str>,
    args: Vec<Operand>,
}

#[derive(Clone, Debug, PartialEq)]
enum Node {
    Text(String),
    Action(Vec<Command>),
}

/// A parsed agent path template.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentPathTemplate {
    text: String,
    nodes: Vec<Node>,
}

// JavaScript's \s, spelt out: it has U+FEFF and not U+0085.
const SPACE: &str = concat!(
    r"\t\n\x0b\x0c\r \x{a0}\x{1680}\x{2000}-\x{200a}",
    r"\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}"
);
// A quoted string: JavaScript's `.` is no line terminator.
const QUOTED: &str = r#""(?:[^"\\]|\\[^\n\r\x{2028}\x{2029}])*""#;

static TOKEN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let pattern = format!(r#"[{SPACE}]*({QUOTED}|`[^`]*`|\||[^{SPACE}|"`]+)"#);
    Regex::new(&pattern).ok()
});

fn is_name(word: &str) -> bool {
    let mut chars = word.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_field(word: &str) -> bool {
    word.strip_prefix('.').is_some_and(|rest| {
        rest.split('.').all(|part| {
            is_name(&part.replace('-', "_")) && !part.starts_with('-')
        })
    })
}

fn is_whole_number(word: &str) -> bool {
    let digits = word.strip_prefix('-').unwrap_or(word);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

impl AgentPathTemplate {
    /// Parses a template, or says what it could not understand.
    #[tracing::instrument(level = "debug")]
    pub fn parse(text: &str) -> Result<AgentPathTemplate, String> {
        let mut nodes = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let Some((before, inner)) = rest.split_once("{{") else {
                nodes.push(Node::Text(rest.to_string()));
                break;
            };
            let Some((body, after)) = inner.split_once("}}") else {
                return Err(
                    "an action is opened with {{ and never closed".into()
                );
            };
            let (mut before, mut body) = (before, body);
            rest = after;
            if let Some(cut) = body.strip_prefix('-') {
                if cut.starts_with(js::is_space) {
                    before = before.trim_end_matches(js::is_space);
                    body = cut;
                }
            }
            if let Some(cut) = body.strip_suffix('-') {
                if cut.ends_with(js::is_space) {
                    rest = rest.trim_start_matches(js::is_space);
                    body = cut;
                }
            }
            if !before.is_empty() {
                nodes.push(Node::Text(before.to_string()));
            }
            nodes.push(Node::Action(pipeline(js::trim(body))?));
        }
        Ok(AgentPathTemplate {
            text: text.to_string(),
            nodes,
        })
    }

    /// The template as it was written.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Renders over what the attestor verified. A field that is not there is
    /// an error, as SPIRE's `missingkey=error` makes it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn execute(&self, data: &Json) -> Result<String, String> {
        let mut out = String::new();
        for node in &self.nodes {
            match node {
                Node::Text(text) => out.push_str(text),
                Node::Action(commands) => {
                    let mut value: Option<Json> = None;
                    for (i, command) in commands.iter().enumerate() {
                        let mut args = Vec::new();
                        for arg in &command.args {
                            args.push(Some(resolve(arg, data)?));
                        }
                        if i > 0 {
                            args.push(value.take());
                        }
                        value = match command.function {
                            Some(name) => Some(call(name, &args)?),
                            None => args.into_iter().next().flatten(),
                        };
                    }
                    out.push_str(&print(value.as_ref()));
                }
            }
        }
        Ok(out)
    }
}

/// Commands separated by `|`, outside quotes.
fn pipeline(body: &str) -> Result<Vec<Command>, String> {
    if body.is_empty() {
        return Err("an action {{ }} is empty".into());
    }
    let words = tokens(body)?;
    words
        .split(|word| *word == "|")
        .map(command)
        .collect::<Result<Vec<_>, _>>()
}

fn tokens(body: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut consumed = 0;
    if let Some(pattern) = TOKEN.as_ref() {
        for found in pattern.captures_iter(body) {
            if let (Some(all), Some(word)) = (found.get(0), found.get(1)) {
                out.push(word.as_str());
                consumed = all.end();
            }
        }
    }
    if !js::trim(&body[consumed..]).is_empty() {
        return Err(format!("could not read \"{}\"", &body[consumed..]));
    }
    Ok(out)
}

fn command(words: &[&str]) -> Result<Command, String> {
    let Some((head, rest)) = words.split_first() else {
        return Err("a pipeline has an empty command".into());
    };
    if is_name(head) {
        let Some(name) = FUNCTIONS.iter().find(|f| *f == head) else {
            return Err(format!(
                "\"{head}\" is not supported here — this server evaluates \
                 field references and the functions {}, and refuses the rest \
                 of Go's template language rather than rendering it \
                 differently from SPIRE",
                FUNCTIONS.join(", ")
            ));
        };
        return Ok(Command {
            function: Some(name),
            args: rest
                .iter()
                .map(|word| operand(word))
                .collect::<Result<_, _>>()?,
        });
    }
    if !rest.is_empty() {
        return Err(format!("\"{head}\" is a value and cannot take arguments"));
    }
    Ok(Command {
        function: None,
        args: vec![operand(head)?],
    })
}

fn operand(word: &str) -> Result<Operand, String> {
    if word == "." {
        return Ok(Operand::Field(Vec::new()));
    }
    if is_field(word) {
        return Ok(Operand::Field(
            word[1..].split('.').map(str::to_string).collect(),
        ));
    }
    if word.starts_with('"') {
        return serde_json::from_str::<String>(word)
            .map(|s| Operand::Literal(Json::String(s)))
            .map_err(|e| format!("could not read {word}: {e}"));
    }
    if word.len() > 1 && word.starts_with('`') {
        let raw = word[1..word.len() - 1].to_string();
        return Ok(Operand::Literal(Json::String(raw)));
    }
    if is_whole_number(word) {
        let n: f64 = word.parse().unwrap_or(f64::NAN);
        return Ok(Operand::Literal(Json::from(n)));
    }
    Err(format!(
        "\"{word}\" is not supported here (variables, method calls and \
         keywords are not)"
    ))
}

fn resolve(operand: &Operand, data: &Json) -> Result<Json, String> {
    let path = match operand {
        Operand::Literal(value) => return Ok(value.clone()),
        Operand::Field(path) => path,
    };
    let mut at = data.clone();
    for (i, key) in path.iter().enumerate() {
        let next = match &at {
            Json::Object(o) => o.get(key).cloned(),
            // `length` is an own property of a JavaScript array.
            Json::Array(a) if key == "length" => Some(Json::from(a.len())),
            _ => None,
        };
        at = next.ok_or_else(|| {
            format!(
                "map has no entry for key \"{key}\" (.{})",
                path[..=i].join(".")
            )
        })?;
    }
    Ok(at)
}

/// Go's default formatting of the kinds a field here can hold.
fn print(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null) => "<no value>".to_string(),
        Some(Json::Array(list)) => format!(
            "[{}]",
            list.iter()
                .map(|one| print(Some(one)))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        other => js::string(other),
    }
}

/// `Number(value)`, for `trunc`'s count.
fn number(value: Option<&Json>) -> f64 {
    match value {
        Some(Json::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Json::Null) => 0.0,
        Some(Json::Bool(b)) => f64::from(u8::from(*b)),
        None | Some(Json::Object(_)) => f64::NAN,
        other => {
            let text = js::string(other);
            match js::trim(&text) {
                "" => 0.0,
                some => some.parse().unwrap_or(f64::NAN),
            }
        }
    }
}

fn call(name: &str, args: &[Option<Json>]) -> Result<Json, String> {
    let raw = |i: usize| args.get(i).and_then(Option::as_ref);
    let arg = |i: usize| js::string(raw(i));
    let out = match name {
        "lower" => arg(0).to_lowercase(),
        "upper" => arg(0).to_uppercase(),
        "trim" => js::trim(&arg(0)).to_string(),
        "trimAll" => {
            let cut = arg(0);
            arg(1).trim_matches(|c| cut.contains(c)).to_string()
        }
        "trimPrefix" => {
            let (cut, text) = (arg(0), arg(1));
            text.strip_prefix(cut.as_str()).unwrap_or(&text).to_string()
        }
        "trimSuffix" => {
            let (cut, text) = (arg(0), arg(1));
            text.strip_suffix(cut.as_str()).unwrap_or(&text).to_string()
        }
        "replace" => {
            let (from, to, text) = (arg(0), arg(1), arg(2));
            if from.is_empty() {
                // `split('')` is every character, and not the two ends.
                let each: Vec<String> =
                    text.chars().map(String::from).collect();
                each.join(&to)
            } else {
                text.replace(&from, &to)
            }
        }
        "trunc" => {
            let (count, text) = (number(raw(0)), arg(1));
            let length = text.encode_utf16().count();
            if count.is_nan() {
                // `slice(NaN)` begins at the beginning.
                text
            } else if count >= 0.0 {
                js::slice(&text, 0, count as usize)
            } else {
                let from = length.saturating_sub((-count) as usize);
                js::slice(&text, from, length)
            }
        }
        "nospace" => arg(0).replace(js::is_space, ""),
        "sha1sum" => sts_pki::der::hex(&sha1(arg(0).as_bytes())),
        "sha256sum" => {
            let mut digest =
                Sha256Digester::new().map_err(|e| e.to_string())?;
            digest
                .update(arg(0).as_bytes())
                .map_err(|e| e.to_string())?;
            digest.hex().map_err(|e| e.to_string())?
        }
        "b64enc" => base64::engine::general_purpose::STANDARD.encode(arg(0)),
        "b32enc" => base32(arg(0).as_bytes()),
        "quote" => Json::String(arg(0)).to_string(),
        "base" => {
            let text = arg(0);
            let last = text.trim_end_matches('/').rsplit('/').next();
            match last {
                None | Some("") => "/".to_string(),
                Some(part) => part.to_string(),
            }
        }
        // `command()` admits only the names above.
        other => return Err(format!("\"{other}\" is not supported here")),
    };
    Ok(Json::String(out))
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    for chunk in bytes.chunks(5) {
        let mut five = [0u8; 5];
        five[..chunk.len()].copy_from_slice(chunk);
        let bits = five.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
        let used = (chunk.len() * 8).div_ceil(5);
        for i in 0..8 {
            if i < used {
                let at = (bits >> (35 - 5 * i)) & 31;
                out.push(ALPHABET[at as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
