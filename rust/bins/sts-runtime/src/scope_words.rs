// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A SCOPE OR AN ACCESS TYPE IS SAID TO MEAN, in every language it is
//! said in (#1329): the consent screen and the portal's list of consents
//! draw the reader's own of these rows, each `{ tag, text }`.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_http::i18n::Catalogs;
use sts_oauth::consent::ConsentWords;
use sts_registers::applications::checks::uris::permission_operator_code_problem;
use sts_registers::applications::ApplicationRegistry;

/// The scopes the consent catalog describes (`LocalizedText.OIDC_SCOPES`).
const OIDC_SCOPES: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
];

fn text(value: &Json) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn texts(value: &Json) -> Vec<String> {
    match value {
        Json::Array(all) => all.iter().map(text).collect(),
        Json::String(one) => vec![one.clone()],
        _ => Vec::new(),
    }
}

/// `LocalizedText.descriptionRows()`: an application's own words for what
/// `kind` and `key` name.
fn described(fields: &Json, kind: &str, key: &str) -> Vec<Json> {
    texts(&fields["oauthLocalizedDescription"])
        .iter()
        .filter(|v| permission_operator_code_problem("", v).is_none())
        .filter_map(|value| described_as(value, kind, key))
        .collect()
}

/// `parseDescription()`: "kind key tag text", where it is this one's.
fn described_as(value: &str, kind: &str, key: &str) -> Option<Json> {
    let mut rest = value;
    let mut word = || {
        let (one, after) = rest.split_once(char::is_whitespace)?;
        rest = after.trim_start();
        Some(one)
    };
    let (its_kind, its_key, tag) = (word()?, word()?, word()?);
    let tag = sts_http::i18n::canonical(tag);
    let said = rest.trim();
    let mine = its_kind == kind && its_key == key;
    (mine && !tag.is_empty() && !said.is_empty())
        .then(|| json!({ "tag": tag, "text": said }))
}

pub(crate) struct ScopeWords {
    pub apps: Arc<ApplicationRegistry>,
    pub catalogs: Arc<Catalogs>,
}

impl ConsentWords for ScopeWords {
    /// `applications.scopeDescriptions()`: a permission's own words, or an
    /// administrator's for the scope with the catalog's after them.
    #[tracing::instrument(level = "debug", skip(self))]
    fn of_scope(&self, client: &str, scope: &str) -> Vec<Json> {
        if let Some(held) = self.apps.for_permission(scope) {
            let fields = &held["application"]["fields"];
            return described(fields, "permission", &text(&held["name"]));
        }
        let mut words = self
            .apps
            .for_client_id(client)
            .map(|app| described(&app["fields"], "scope", scope))
            .unwrap_or_default();
        if !OIDC_SCOPES.contains(&scope) {
            return words;
        }
        for info in self.catalogs.catalogs() {
            let tag = text(&info["tag"]);
            let held = self.catalogs.messages_of("consent", &tag);
            let said = held
                .get(&format!("scope.oidc.{scope}"))
                .map(text)
                .unwrap_or_default();
            let told = words.iter().any(|row| row["tag"] == json!(tag));
            if !said.is_empty() && !told {
                words.push(json!({ "tag": tag, "text": said }));
            }
        }
        words
    }

    /// `applications.typePresentation()`.
    #[tracing::instrument(level = "debug", skip(self))]
    fn of_type(&self, name: &str, preferred: &[String]) -> (String, Vec<Json>) {
        let Some(found) = self.apps.presenting_type(name, preferred) else {
            return Default::default();
        };
        (found.description, described(&found.fields, "type", name))
    }
}
