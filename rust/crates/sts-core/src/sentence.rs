// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REFUSAL'S SENTENCE (`common/sentence.ts`, #2006): a message of the
//! `refusals` catalog with its values, which is English to every caller that
//! treats it as text (a log line, an audit row, `error_description`) and is
//! carried beside that English as `{ key, params }`, so the page draws it in
//! the reader's language.
//!
//! The English is the catalog's own, exported to `tables/refusals.json` by
//! `tests/tools/export-rust-tables.js`, so a sentence cannot drift from the
//! one Node says. TEXT THAT IS A MESSAGE WORD FOR WORD IS THAT MESSAGE
//! ([`Sentence::from`]), so a refusal with no values is written as its
//! English and one with values is said by its key. What the catalog does
//! not hold is only text, and an answer of plain sentences alone has no
//! `messages` member, as in Node.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde_json::{json, Map, Value as Json};

static ENGLISH: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../tables/refusals.json"))
        .unwrap_or_default()
});

/// The messages that take no value, by their English. Where two keys say
/// one sentence, the sign-in's (`authn.`) is the one.
static BY_ENGLISH: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
    let mut keys: Vec<&String> = ENGLISH.keys().collect();
    keys.sort_by_key(|key| (!key.starts_with("authn."), key.as_str()));
    let mut out = HashMap::new();
    for key in keys {
        if !ENGLISH[key].contains('{') {
            out.entry(ENGLISH[key].as_str()).or_insert(key.as_str());
        }
    }
    out
});

/// A value a sentence is said with: text, a number, or another sentence.
#[derive(Clone, Debug, PartialEq)]
pub enum Param {
    Text(String),
    Number(i64),
    Said(Sentence),
}

impl Param {
    fn text(&self) -> String {
        match self {
            Param::Text(t) => t.clone(),
            Param::Number(n) => n.to_string(),
            Param::Said(s) => s.text.clone(),
        }
    }
}

impl From<&str> for Param {
    fn from(t: &str) -> Param {
        Param::Text(t.to_string())
    }
}

impl From<String> for Param {
    fn from(t: String) -> Param {
        Param::Text(t)
    }
}

impl From<&String> for Param {
    fn from(t: &String) -> Param {
        Param::Text(t.clone())
    }
}

impl From<i64> for Param {
    fn from(n: i64) -> Param {
        Param::Number(n)
    }
}

impl From<Sentence> for Param {
    fn from(s: Sentence) -> Param {
        Param::Said(s)
    }
}

/// A sentence: its English, and the catalog message it is, where it is one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sentence {
    text: String,
    message: Option<Json>,
}

// Hot path (a sentence is made per refusal and read by every line that
// says it): no span on any of these.
impl Sentence {
    /// `Sentence.say(key, params)`. A key the catalog does not have is never
    /// sent as its name: the general refusal is said, and carries no key.
    // Hot path: no span.
    pub fn say(key: &str, params: &[(&str, Param)]) -> Sentence {
        let Some(english) = ENGLISH.get(short(key)) else {
            tracing::warn!(
                "{}sentence: the English catalog has no {}; its fallback is \
                 sent instead.",
                crate::log::tag(crate::errors::codes::STS_I18N_0016),
                key
            );
            return Sentence::plain(
                ENGLISH
                    .get("web.refusedGeneral")
                    .cloned()
                    .unwrap_or_default(),
            );
        };
        let mut message = json!({ "key": key });
        if !params.is_empty() {
            let carried: Map<String, Json> = params
                .iter()
                .map(|(name, value)| {
                    let value = match value {
                        Param::Text(t) => json!(t),
                        Param::Number(n) => json!(n),
                        Param::Said(s) => {
                            s.message.clone().unwrap_or(json!({ "key": "" }))
                        }
                    };
                    (name.to_string(), value)
                })
                .collect();
            message["params"] = Json::Object(carried);
        }
        Sentence {
            text: formatted(english, params),
            message: Some(message),
        }
    }

    /// A sentence that is only text.
    // Hot path: no span.
    pub fn plain(text: impl Into<String>) -> Sentence {
        Sentence {
            text: text.into(),
            message: None,
        }
    }

    /// A sentence read back from a record that kept its English and, where
    /// it was a catalog message, that beside it (`Sentence.stored()`).
    // Hot path: no span.
    pub fn stored(text: impl Into<String>, message: &Json) -> Sentence {
        Sentence {
            text: text.into(),
            message: message.is_object().then(|| message.clone()),
        }
    }

    /// The English.
    // Hot path: no span.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// `{ key, params }`, or null for one that is only text.
    // Hot path: no span.
    pub fn message(&self) -> Json {
        self.message.clone().unwrap_or(Json::Null)
    }

    // Hot path: no span.
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// `Sentence.messagesOf(list)`: one entry per sentence, null for one
    /// that is only text; `None` where every one is.
    // Hot path: no span.
    pub fn messages_of(list: &[Sentence]) -> Option<Json> {
        list.iter()
            .any(|s| s.message.is_some())
            .then(|| Json::Array(list.iter().map(Sentence::message).collect()))
    }

    /// A view's own refusal: `{ errors, messages }` where the catalog holds
    /// the sentence, null for text.
    // Hot path: no span.
    pub fn as_refusal(&self) -> Json {
        let mut out = Json::Null;
        if self.message.is_some() {
            Sentence::put(std::slice::from_ref(self), &mut out);
        }
        out
    }

    /// Puts `errors`, and `messages` where there are any, on an answer.
    // Hot path: no span.
    pub fn put(list: &[Sentence], answer: &mut Json) {
        answer["errors"] =
            Json::Array(list.iter().map(|s| json!(s.text)).collect());
        if let Some(messages) = Sentence::messages_of(list) {
            answer["messages"] = messages;
        }
    }
}

impl std::fmt::Display for Sentence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// In an answer or a record, its English.
impl serde::Serialize for Sentence {
    // Hot path: no span.
    fn serialize<S: serde::Serializer>(
        &self,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        to.serialize_str(&self.text)
    }
}

impl From<&str> for Sentence {
    fn from(t: &str) -> Sentence {
        Sentence {
            text: t.to_string(),
            message: BY_ENGLISH
                .get(t)
                .map(|key| json!({ "key": format!("refusals.{key}") })),
        }
    }
}

impl From<String> for Sentence {
    fn from(t: String) -> Sentence {
        Sentence::from(t.as_str())
    }
}

impl From<&String> for Sentence {
    fn from(t: &String) -> Sentence {
        Sentence::from(t.as_str())
    }
}

impl From<&Sentence> for Sentence {
    fn from(s: &Sentence) -> Sentence {
        s.clone()
    }
}

fn short(key: &str) -> &str {
    key.strip_prefix("refusals.").unwrap_or(key)
}

/// The end of the braced argument that starts at `open`.
fn closing(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (at, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + at);
                }
            }
            _ => {}
        }
    }
    None
}

/// The branch of a `select` or `plural` named, else `other`.
fn branch<'a>(options: &'a str, wanted: &str) -> &'a str {
    let mut rest = options;
    let mut other = "";
    while let Some(open) = rest.find('{') {
        let Some(close) = closing(rest, open) else {
            break;
        };
        let body = &rest[open + 1..close];
        match rest[..open].trim() {
            name if name == wanted => return body,
            "other" => other = body,
            _ => {}
        }
        rest = &rest[close + 1..];
    }
    other
}

/// The catalog's ICU subset (`common/i18n.ts`): `{name}`, `{name, select,
/// …}` and `{n, plural, one {…} other {…}}` in English's two categories.
fn formatted(pattern: &str, params: &[(&str, Param)]) -> String {
    let value = |name: &str| {
        params
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.text())
    };
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(open) = rest.find('{') {
        let Some(close) = closing(rest, open) else {
            break;
        };
        out.push_str(&rest[..open]);
        let mut parts = rest[open + 1..close].splitn(3, ',');
        let name = parts.next().unwrap_or("").trim();
        let held = value(name);
        match (parts.next().map(str::trim), parts.next()) {
            (Some("select"), Some(options)) => out.push_str(&formatted(
                branch(options, held.as_deref().unwrap_or("")),
                params,
            )),
            (Some("plural"), Some(options)) => {
                let count = held.unwrap_or_default();
                let category = if count == "1" { "one" } else { "other" };
                let said = branch(options, category).replace('#', &count);
                out.push_str(&formatted(&said, params));
            }
            // A value nobody gave is drawn as its name, as in Node.
            _ => match held {
                Some(v) => out.push_str(&v),
                None => out.push_str(&rest[open..=close]),
            },
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sentence_is_its_english_and_its_message() {
        let s = Sentence::say(
            "refusals.authn.failedFor",
            &[("username", "dora".into())],
        );
        assert!(s.text().contains("dora"), "{}", s);
        assert_eq!(
            s.message(),
            json!({ "key": "refusals.authn.failedFor",
                    "params": { "username": "dora" } })
        );
        assert_eq!(
            Sentence::messages_of(&["plain".into(), s.clone()]),
            Some(json!([null, s.message()]))
        );
        assert_eq!(Sentence::messages_of(&["plain".into()]), None);
    }

    #[test]
    fn text_the_catalog_holds_is_its_message() {
        let of = |text: &str| Sentence::from(text).message();
        assert_eq!(
            of("That password is not right."),
            json!({ "key": "refusals.authn.passwordWrong" })
        );
        // Two keys say this one.
        assert_eq!(
            of("This operation takes a JSON body (Content-Type: \
                application/json)."),
            json!({ "key": "refusals.authn.apiJsonOnly" })
        );
        assert_eq!(of("Authentication failed for dora."), Json::Null);
    }

    #[test]
    fn a_choice_and_a_plural_are_made_by_value() {
        let origin = |o: &str| {
            Sentence::say("refusals.authn.apiOrigin", &[("origin", o.into())])
                .to_string()
        };
        assert!(origin("none").ends_with("carried no Origin."));
        assert!(origin("elsewhere").ends_with("carried another origin."));
        let missing = |n: i64| {
            Sentence::say(
                "refusals.federation.notConfigured",
                &[("missing", "fedPeer".into()), ("count", n.into())],
            )
            .to_string()
        };
        assert!(missing(1).contains("fedPeer is still empty"));
        assert!(missing(2).contains("fedPeer are still empty"));
    }

    #[test]
    fn a_key_the_catalog_lacks_is_never_said_as_its_name() {
        let s = Sentence::say("refusals.authn.noSuchKey", &[]);
        assert!(!s.is_empty() && !s.text().contains("noSuchKey"));
        assert_eq!(s.message(), Json::Null);
    }

    /// Every message of the catalog is well formed: with every value given,
    /// nothing braced is left.
    #[test]
    fn every_message_is_read() {
        for (key, pattern) in ENGLISH.iter() {
            let mut names = Vec::new();
            let mut rest = pattern.as_str();
            while let Some(at) = rest.find('{') {
                rest = &rest[at + 1..];
                let end = rest.find([',', '}', '{']).unwrap_or(rest.len());
                names.push(rest[..end].trim().to_string());
            }
            let params: Vec<(&str, Param)> =
                names.iter().map(|n| (n.as_str(), "v".into())).collect();
            let said = formatted(pattern, &params);
            assert!(!said.contains(['{', '}']), "{}: {}", key, said);
        }
    }
}
