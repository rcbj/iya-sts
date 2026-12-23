// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS TYPES THE REALM'S APPLICATIONS DECLARE
//! (`oauth-oidc/authorization_details.ts`, as GNAP asks it): one definition
//! a type, whether a right is as its definition says, and what a resource
//! server introspecting a token is shown of it.
//!
//! A catalogue is built from the register once per request and dropped with
//! it, so it is never older than the request it judges.

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_gnap::application::Application;
use sts_gnap::js;
use sts_gnap::rights::Nonconformance;
use sts_registers::app_permissions::permission_base_of;
use sts_registers::applications::checks::oauth::authorization_details_attribute_problem;
use sts_registers::applications::ApplicationRegistry;

/// The attribute an application declares its types in.
pub const DECLARED: &str = "oauthAuthorizationDetailsType";
const LISTS: [&str; 3] = ["actions", "datatypes", "privileges"];

/// The declared types of one realm, by name.
#[derive(Default)]
pub struct Catalogue {
    types: IndexMap<String, Json>,
}

/// A value of the attribute as a definition: its JSON, or the bare name of a
/// type.
// A hot path (every declared type): no span.
pub fn definition_in(value: &str) -> Option<Json> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    if !text.starts_with('{') {
        return Some(json!({ "type": text }));
    }
    serde_json::from_str::<Json>(text)
        .ok()
        .filter(Json::is_object)
}

// `Array.prototype.slice()` of a string, in its characters.
fn cut(text: &str, most: usize) -> String {
    text.chars().take(most).collect()
}

fn strings(value: &Json) -> Vec<String> {
    let all = value.as_array().into_iter().flatten();
    all.filter_map(Json::as_str).map(String::from).collect()
}

fn quoted(names: &[String]) -> String {
    let all: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    all.join(", ")
}

/// `definition.validate(value)`: what does not fit, or why it could not be
/// asked. A schema that does not compile fits nothing.
fn unfit(schema: &Json, value: &Json, whole: &str) -> Option<String> {
    let read = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .build(schema);
    let validator = match read {
        Ok(validator) => validator,
        Err(e) => return Some(format!("{whole} cannot be checked: {e}")),
    };
    let first = validator.iter_errors(value).next()?;
    let at = first.instance_path().to_string();
    let at = if at.is_empty() { whole } else { &at };
    Some(format!("{at} {first}"))
}

/// `resourceDefinition(definition, row)`.
fn resource_definition(stated: &Json, app: &Application) -> Json {
    let base = app.value("oauthPermissionBaseUri").map(Json::String);
    let base = permission_base_of(base.as_ref());
    let client = app.value("oauthClientId").unwrap_or_default();
    let mut audiences = vec![base];
    audiences.extend(app.values("oauthAudience"));
    audiences.retain(|one| !one.is_empty());
    let primary = [audiences.first().cloned(), Some(client.clone())]
        .into_iter()
        .flatten()
        .find(|one| !one.is_empty())
        .unwrap_or_else(|| app.identifier.clone());
    let locations = strings(&stated["locations"]);
    let mut identifiers: Vec<String> = Vec::new();
    for one in std::iter::once(primary.clone())
        .chain(audiences)
        .chain([client.clone()])
        .chain(app.values("gnapResourceServerUri"))
        .chain(locations.iter().cloned())
    {
        if !one.is_empty() && !identifiers.contains(&one) {
            identifiers.push(one);
        }
    }
    let or = |name: &str, other: Json| match stated.get(name) {
        None => other,
        Some(value) => value.clone(),
    };
    let name = if app.name.is_empty() {
        &app.identifier
    } else {
        &app.name
    };
    json!({
        "type": stated["type"], "description": or("description", json!("")),
        "schema": or("schema", Json::Null),
        "identifier": app.identifier, "name": name, "clientId": client,
        "primary": primary, "identifiers": identifiers,
        "locations": locations,
        "actions": or("actions", Json::Null),
        "datatypes": or("datatypes", Json::Null),
        "privileges": or("privileges", Json::Null),
        "required": or("required", json!([])),
        "interaction": or("interaction", json!("default")),
        "consentActions": or("consentActions", json!([])),
        "bearer": or("bearer", Json::Null),
        "maxLifetimeS": or("maxLifetimeS", Json::Null),
        "acr": or("acr", json!("")),
        "derivableFrom": or("derivableFrom", json!([])),
        "introspectionClaims": or("introspectionClaims", json!([])),
        "limits": or("limits", Json::Null),
    })
}

impl Catalogue {
    /// `buildDeclaredTypes()`: the first application by identifier answers
    /// for a type two of them declare.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(
        registry: &ApplicationRegistry,
        applications: &[Application],
    ) -> Catalogue {
        let mut types: IndexMap<String, Json> = IndexMap::new();
        let mut rows: Vec<&Application> = applications.iter().collect();
        rows.sort_by(|a, b| a.identifier.cmp(&b.identifier));
        for app in rows {
            for value in app.values(DECLARED) {
                let problem = authorization_details_attribute_problem(
                    registry, DECLARED, &value,
                );
                let stated = definition_in(&value);
                let (None, Some(stated)) = (&problem, stated) else {
                    let why = problem.map(|p| p.message).unwrap_or_default();
                    tracing::warn!(
                        "{}authorization_details: application \"{}\" \
                         declares an unusable authorization_details type, \
                         which is ignored: {why}",
                        tag(codes::STS_OAUTH_0461),
                        app.identifier
                    );
                    continue;
                };
                let name = js::or_empty(stated.get("type"));
                if let Some(held) = types.get(&name) {
                    tracing::warn!(
                        "{}authorization_details: the type \"{name}\" is \
                         declared by both {} and \"{}\"; the first answers \
                         for it. A type names one resource server.",
                        tag(codes::STS_OAUTH_0462),
                        held["identifier"],
                        app.identifier
                    );
                    continue;
                }
                types.insert(name, resource_definition(&stated, app));
            }
        }
        Catalogue { types }
    }

    /// `typeOf()`.
    // A hot path (every right of every question): no span.
    pub fn type_of(&self, name: &str) -> Option<Json> {
        self.types.get(name).cloned()
    }

    /// The type a right of type `name` may be derived from.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn derivable_from(
        &self,
        name: &str,
        held: &[String],
    ) -> Option<String> {
        strings(&self.types.get(name)?["derivableFrom"])
            .into_iter()
            .find(|one| held.contains(one))
    }

    /// `introspectionView()`: the rights a resource server is shown, and
    /// the claims its own types ask to see of the person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn seen_by(
        &self,
        rights: &Json,
        caller: &str,
    ) -> (Vec<Json>, Vec<String>) {
        let mut wanted: Vec<String> = Vec::new();
        let mut kept = Vec::new();
        for right in rights.as_array().into_iter().flatten() {
            let named = right.get("type").and_then(Json::as_str);
            if let Some(of) = named.and_then(|name| self.types.get(name)) {
                let owns =
                    of["identifier"] == caller || of["clientId"] == caller;
                if !owns || caller.is_empty() {
                    continue;
                }
                for claim in strings(&of["introspectionClaims"]) {
                    if !wanted.contains(&claim) {
                        wanted.push(claim);
                    }
                }
            }
            kept.push(right.clone());
        }
        (kept, wanted)
    }
}

/// `conformance(right, definition, where)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn conformance(
    right: &Json,
    of: &Json,
    at: &str,
) -> Option<(Nonconformance, String)> {
    let asked = right.as_object()?;
    let name = js::or_empty(of.get("type"));
    let owner = js::or_empty(of.get("identifier"));
    let definition = |why: String| Some((Nonconformance::Definition, why));
    for list in LISTS {
        let (Some(allowed), Some(said)) = (
            of[list].as_array(),
            asked.get(list).and_then(Json::as_array),
        ) else {
            continue;
        };
        let strange: Vec<Json> = said
            .iter()
            .filter(|one| !allowed.contains(one))
            .cloned()
            .collect();
        if !strange.is_empty() {
            return definition(format!(
                "{at}.{list} names {}, and the type \"{name}\" (declared by \
                 \"{owner}\") allows only {}",
                cut(&Json::Array(strange).to_string(), 200),
                cut(&of[list].to_string(), 300)
            ));
        }
    }
    let missing: Vec<String> = strings(&of["required"])
        .into_iter()
        .filter(|one| asked.get(one).is_none_or(Json::is_null))
        .collect();
    if !missing.is_empty() {
        return definition(format!(
            "{at} carries no {}, which the type \"{name}\" (declared by \
             \"{owner}\") requires",
            missing.join(", ")
        ));
    }
    if !of["schema"].is_null() {
        if let Some(why) = unfit(&of["schema"], right, "(the detail)") {
            return definition(format!(
                "{at} does not conform to the definition of \"{name}\" that \
                 \"{owner}\" declares: {why}"
            ));
        }
    }
    if let Some(limits) = asked.get("limits") {
        if of["limits"].is_null() {
            return Some((
                Nonconformance::LimitsUndeclared,
                format!(
                    "{at} carries limits, and the type \"{name}\" declares \
                     no limits schema, so no limit on it means anything this \
                     authorization server could show or check"
                ),
            ));
        }
        if let Some(why) = unfit(&of["limits"], limits, "(the detail)") {
            return Some((
                Nonconformance::Limits,
                format!(
                    "{at}.limits does not meet the limits schema of \
                     \"{name}\": {why}"
                ),
            ));
        }
        if let Some(why) = sts_gnap::limits::problem(limits) {
            return Some((
                Nonconformance::LimitsValue,
                format!(
                    "{at}.limits is not a limit this service can read: {why}"
                ),
            ));
        }
    }
    let answers = strings(&of["identifiers"]);
    let strange: Vec<String> = asked
        .get("locations")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .map(js::string)
        .filter(|one| !answers.contains(one))
        .collect();
    if strange.is_empty() {
        return None;
    }
    let plural = if strange.len() == 1 { "" } else { "s" };
    Some((
        Nonconformance::Location,
        format!(
            "{at} names the location{plural} {}, and \"{owner}\", which \
             declares \"{name}\", answers to {}. A token is addressed to its \
             locations, so a location nobody declared would be an audience \
             nobody checks",
            quoted(&strange),
            quoted(&answers)
        ),
    ))
}

// One of an application's descriptions of a type in a language:
// `type <name> <tag> <text>` (`LocalizedText.parseDescription()`).
fn described(app: &Application, name: &str) -> Vec<Json> {
    app.values("oauthLocalizedDescription")
        .iter()
        .filter_map(|value| {
            let word = |text: &str| {
                let text = text.trim_start();
                let end = text.find(char::is_whitespace)?;
                Some((text[..end].to_string(), text[end..].to_string()))
            };
            let (kind, rest) = word(value)?;
            let (key, rest) = word(&rest)?;
            let (tag, rest) = word(&rest)?;
            let text = rest.trim();
            (kind == "type" && key == name && !text.is_empty())
                .then(|| json!({ "tag": tag, "text": text }))
        })
        .collect()
}

/// `applications.typePresentation(typeName, preferredIds)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn presentation(
    applications: &[Application],
    name: &str,
    preferred: &[String],
) -> Json {
    let mut found: Vec<(&Application, Json)> = applications
        .iter()
        .flat_map(|app| {
            let all = app.values(DECLARED).into_iter();
            all.filter_map(move |v| Some((app, definition_in(&v)?)))
        })
        .filter(|(_, stated)| !name.is_empty() && stated["type"] == name)
        .collect();
    found.sort_by(|a, b| a.0.identifier.cmp(&b.0.identifier));
    let answers = |(app, stated): &&(&Application, Json), id: &String| {
        let base = app.value("oauthPermissionBaseUri").map(Json::String);
        app.identifier == *id
            || ["oauthClientId", "oauthAudience", "gnapResourceServerUri"]
                .iter()
                .any(|of| app.values(of).contains(id))
            || permission_base_of(base.as_ref()) == *id
            || strings(&stated["locations"]).contains(id)
    };
    let chosen = preferred
        .iter()
        .filter(|id| !id.is_empty())
        .find_map(|id| found.iter().find(|row| answers(row, id)))
        .or(found.first());
    let Some((app, stated)) = chosen else {
        return json!({ "description": "", "descriptions": [] });
    };
    let said = |stated: &Json| js::or_empty(stated.get("description"));
    let description = [said(stated), said(&found[0].1)]
        .into_iter()
        .find(|text| !text.is_empty())
        .unwrap_or_default();
    json!({ "description": description,
            "descriptions": described(app, name) })
}
