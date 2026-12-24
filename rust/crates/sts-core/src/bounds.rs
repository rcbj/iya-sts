// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `common/validation.js`'s `checkDocument()`: how deep a JSON document a
//! caller sent may go, how many members it may have, and the names none may
//! carry. Asked before anything walks the document by recursion.

use serde_json::Value as Json;

/// The members no document of a caller may name.
pub const POLLUTING: [&str; 3] = ["__proto__", "constructor", "prototype"];

struct Walk<'a> {
    what: &'a str,
    max_depth: usize,
    max_keys: usize,
    keys: usize,
}

impl Walk<'_> {
    fn node(
        &mut self,
        node: &Json,
        depth: usize,
        path: &str,
    ) -> Result<(), String> {
        if depth > self.max_depth {
            return Err(format!(
                "the {} is nested more than {} levels deep. Nothing this \
                 service accepts is, and what reads it next would recurse as \
                 far as the document says.",
                self.what, self.max_depth
            ));
        }
        match node {
            Json::Array(items) => items
                .iter()
                .try_for_each(|one| self.node(one, depth + 1, path)),
            Json::Object(map) => map.iter().try_for_each(|(name, value)| {
                self.member(name, path)?;
                let inner = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                self.node(value, depth + 1, &inner)
            }),
            _ => Ok(()),
        }
    }

    fn member(&mut self, name: &str, path: &str) -> Result<(), String> {
        self.keys += 1;
        if self.keys > self.max_keys {
            return Err(format!(
                "the {} carries more than {} members.",
                self.what, self.max_keys
            ));
        }
        if !POLLUTING.contains(&name) {
            return Ok(());
        }
        let under = if path.is_empty() {
            String::new()
        } else {
            format!(" under \"{path}\"")
        };
        Err(format!(
            "the {} carries a member named \"{name}\"{under}. It is a \
             property of every object in javascript, and a document that \
             sets it is not describing anything this service offers.",
            self.what
        ))
    }
}

/// `checkDocument(value, what, { maxDepth, maxKeys })`: why a document is
/// refused.
#[tracing::instrument(level = "debug", skip(value))]
pub fn check_document(
    value: &Json,
    what: &str,
    max_depth: usize,
    max_keys: usize,
) -> Result<(), String> {
    let mut walk = Walk {
        what,
        max_depth,
        max_keys,
        keys: 0,
    };
    walk.node(value, 0, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_document_is_held_to_its_depth_its_size_and_its_names() {
        let ask = |value: Json| check_document(&value, "note", 2, 3);
        assert_eq!(ask(json!({ "a": { "b": 1 } })), Ok(()));
        assert!(ask(json!([[[1]]])).unwrap_err().contains("2 levels deep"));
        let many = ask(json!({ "a": 1, "b": 2, "c": 3, "d": 4 }));
        assert_eq!(many.unwrap_err(), "the note carries more than 3 members.");
        let named = ask(json!({ "a": { "constructor": 1 } })).unwrap_err();
        assert!(named.contains("\"constructor\" under \"a\""), "{named}");
    }
}
