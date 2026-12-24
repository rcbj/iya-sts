// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS TYPES A REALM'S APPLICATIONS DECLARE (RFC 9396,
//! `authorization_details.ts`'s `declaredTypes()`): each with the resource
//! server that answers for it. A type names ONE resource server, so the
//! first application by identifier keeps a name two of them declare, and a
//! definition that cannot be read declares nothing.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;

use super::checks::oauth::access_type_of;
use super::record::values_of;
use super::ApplicationRegistry;

fn once(list: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in list {
        if !one.is_empty() && !out.contains(&one) {
            out.push(one);
        }
    }
    out
}

/// `resourceDefinition()`: a definition with who declares it and what that
/// resource server answers to.
fn with_resource(mut definition: Map<String, Json>, row: &Json) -> Json {
    let fields = &row["fields"];
    let text = |value: &Json| value.as_str().unwrap_or_default().to_string();
    let base = crate::app_permissions::permission_base_of(
        fields.get("oauthPermissionBaseUri"),
    );
    let client_id = values_of(fields.get("oauthClientId"))
        .into_iter()
        .next()
        .unwrap_or_default();
    let identifier = text(&row["identifier"]);
    let audiences = once(
        [base]
            .into_iter()
            .chain(values_of(fields.get("oauthAudience"))),
    );
    let primary = audiences
        .first()
        .cloned()
        .or_else(|| (!client_id.is_empty()).then(|| client_id.clone()))
        .unwrap_or_else(|| identifier.clone());
    let locations = values_of(definition.get("locations"));
    let identifiers = once(
        [primary.clone()]
            .into_iter()
            .chain(audiences)
            .chain([client_id.clone()])
            .chain(values_of(fields.get("gnapResourceServerUri")))
            .chain(locations),
    );
    let name = match text(&row["name"]) {
        name if name.is_empty() => identifier.clone(),
        name => name,
    };
    let enforced = values_of(fields.get("appFgaEnforced"))
        .first()
        .is_some_and(|one| one.eq_ignore_ascii_case("TRUE"));
    for (member, value) in [
        ("identifier", json!(identifier)),
        ("name", json!(name)),
        ("clientId", json!(client_id)),
        ("primary", json!(primary)),
        ("identifiers", json!(identifiers)),
        ("fgaEnforced", json!(enforced)),
    ] {
        definition.insert(member.to_string(), value);
    }
    Json::Object(definition)
}

/// Who says what a type means, and what they say.
pub struct Presenting {
    pub description: String,
    /// The fields of the application its translations are read from.
    pub fields: Json,
}

impl ApplicationRegistry {
    /// `typePresentation()`'s choice (#1329): the first of `preferred` (the
    /// client, then where the right is used) that declares the type, else
    /// the first declaration by identifier, whose words also stand in for
    /// an empty description.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn presenting_type(
        &self,
        name: &str,
        preferred: &[String],
    ) -> Option<Presenting> {
        let mut found: Vec<(Json, Map<String, Json>)> = Vec::new();
        for item in self.having("oauthAuthorizationDetailsType") {
            let row = self.view(&item.record, Some(&item.entry));
            let all =
                values_of(row["fields"].get("oauthAuthorizationDetailsType"));
            // One that cannot be read is said by `access_types()`.
            let named = all
                .iter()
                .filter_map(|value| access_type_of(value).ok())
                .find(|one| one["type"] == name);
            if let Some(definition) = named {
                found.push((row, definition));
            }
        }
        let id = |row: &Json| {
            row["identifier"].as_str().unwrap_or_default().to_string()
        };
        found.sort_by_key(|(row, _)| id(row));
        let answers = |(row, stated): &&(Json, Map<String, Json>),
                       wanted: &String| {
            let fields = &row["fields"];
            let of = |name: &str| values_of(fields.get(name));
            id(row) == *wanted
                || ["oauthClientId", "oauthAudience", "gnapResourceServerUri"]
                    .iter()
                    .any(|name| of(name).contains(wanted))
                || crate::app_permissions::permission_base_of(
                    fields.get("oauthPermissionBaseUri"),
                ) == *wanted
                || values_of(stated.get("locations")).contains(wanted)
        };
        let (row, stated) = preferred
            .iter()
            .filter(|wanted| !wanted.is_empty())
            .find_map(|wanted| found.iter().find(|one| answers(one, wanted)))
            .or(found.first())?;
        let said = |stated: &Map<String, Json>| {
            let text = stated.get("description").and_then(Json::as_str);
            text.filter(|text| !text.is_empty()).map(str::to_string)
        };
        Some(Presenting {
            description: said(stated)
                .or_else(|| said(&found[0].1))
                .unwrap_or_default(),
            fields: row["fields"].clone(),
        })
    }

    /// `declaredTypes()`: the types by name.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn access_types(&self) -> Map<String, Json> {
        let mut rows: Vec<Json> = self
            .having("oauthAuthorizationDetailsType")
            .iter()
            .map(|i| self.view(&i.record, Some(&i.entry)))
            .collect();
        rows.sort_by_key(|row| {
            row["identifier"].as_str().unwrap_or_default().to_string()
        });
        let mut out: Map<String, Json> = Map::new();
        for row in rows {
            let declared =
                values_of(row["fields"].get("oauthAuthorizationDetailsType"));
            for value in declared {
                let definition = match access_type_of(&value) {
                    Ok(definition) => definition,
                    Err(problem) => {
                        tracing::warn!(
                            "{}authorization_details: application {} \
                             declares an unusable authorization_details \
                             type, which is ignored: {problem}.",
                            tag(codes::STS_OAUTH_0461),
                            row["identifier"]
                        );
                        continue;
                    }
                };
                let name = definition["type"].as_str().unwrap_or_default();
                if let Some(first) = out.get(name) {
                    tracing::warn!(
                        "{}authorization_details: the type \"{name}\" is \
                         declared by both {} and {}; the first answers for \
                         it. A type names one resource server.",
                        tag(codes::STS_OAUTH_0462),
                        first["identifier"],
                        row["identifier"]
                    );
                    continue;
                }
                let name = name.to_string();
                out.insert(name, with_resource(definition, &row));
            }
        }
        out
    }
}
