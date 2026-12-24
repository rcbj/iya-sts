// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE SIGN-IN AND CONSENT SCREENS SHOW ABOUT A CLIENT (#1300, #1329):
//! `clientDisplayOf()` of `common/applications.js`. Every address is held to
//! https again here, and one that fails is left out.

use serde_json::{json, Value};

use super::checks::{localized, uris};
use super::ApplicationRegistry;
use crate::js;

impl ApplicationRegistry {
    /// `clientDisplayOf(clientId)`: its name, logo and policies with their
    /// translations; `null` for a client nobody registered, and for one
    /// with none of them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn client_display(&self, client_id: &str) -> Value {
        let Some(entry) = self.for_client_id(client_id) else {
            return Value::Null;
        };
        let fields = &entry["fields"];
        let first = |attribute: &str| {
            let held = js::strings(fields.get(attribute));
            held.into_iter().next().unwrap_or_default()
        };
        let usable = |attribute: &str| {
            let text = first(attribute);
            let problem = uris::client_display_uri_problem(attribute, &text);
            if problem.is_none() {
                text
            } else {
                String::new()
            }
        };
        let logo = usable("oauthLogoUri");
        let policy = usable("oauthPolicyUri");
        let tos = usable("oauthTosUri");
        let rows = localized::metadata_rows(&js::strings(
            fields.get("oauthLocalizedClientMetadata"),
        ));
        if [&logo, &policy, &tos].iter().all(|v| v.is_empty())
            && rows.is_empty()
        {
            return Value::Null;
        }
        let name = [js::or_empty(entry.get("name")), first("appName")]
            .into_iter()
            .find(|name| !name.is_empty())
            .unwrap_or_else(|| js::trim(client_id).to_string());
        let mut shown = json!({
            "name": name,
            "logoOrigin": origin_of(&logo),
            "logo": logo,
            "policy": policy,
            "tos": tos,
        });
        for (list, member, value) in [
            ("names", "client_name", "text"),
            ("logos", "logo_uri", "uri"),
            ("policies", "policy_uri", "uri"),
            ("terms", "tos_uri", "uri"),
        ] {
            let of_it: Vec<Value> = rows
                .iter()
                .filter(|row| row.0 == member)
                .map(|row| json!({ "tag": row.1, value: row.2 }))
                .collect();
            if !of_it.is_empty() {
                shown[list] = Value::Array(of_it);
            }
        }
        shown
    }
}

fn origin_of(uri: &str) -> String {
    match url::Url::parse(uri) {
        Ok(parsed) => parsed.origin().ascii_serialization(),
        // No logo, or one that was left out.
        Err(e) => {
            tracing::debug!("Caught in origin_of(): {e}");
            String::new()
        }
    }
}
