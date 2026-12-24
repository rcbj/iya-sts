// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLAIM SETS' OPERATIONS: `GET /admin-api/claims` and
//! `/admin-api/userinfo-claims`, `/admin-api/saml-attributes` and
//! `/admin-api/kerberos/claims` (`admin_views.ts`'s `claimsJson()`,
//! `userinfoClaimsJson()`, `samlAttributesJson()` and
//! `kerberosClaimsJson()`), and the eight actions of each
//! (`admin_actions.ts`'s `claimsAction()`, #444). What they show and change
//! is `claim_sets.rs`'s, which the tokens are issued from.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_attribute_sources::Source;
use sts_authn::ports::People;
use sts_core::errors::codes;
use sts_core::settings::Settings;
use sts_mgmt_api::families::Asked;
use sts_oauth::requested_claims::{
    Answered as Requested, RequestedClaims, MAX_REQUESTED_CLAIMS, MEMBERS,
    PERSONA_CLAIMS,
};
use sts_registers::claim_rows::{self as rows, SETS};
use sts_registers::js;
use sts_registers::outcome::Outcome;

use super::views::text_of;
use crate::claim_sets::Resolver;

/// Whether the KDC writes claims at all.
const PAC_CLAIMS: &str = "krb5.pacClaims";
const MOST_USER_UNITS: usize = 64;
const MOST_REQUEST_UNITS: usize = 2048;

/// The claims' pages, over the registers the acts write.
pub struct ConsoleClaims {
    pub resolver: Arc<Resolver>,
    pub requested: RequestedClaims,
    pub people: Arc<dyn People>,
    pub settings: Arc<Settings>,
}

/// The sets a door carries.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Door {
    Tokens,
    UserInfo,
    Saml,
    Kerberos,
}

impl Door {
    fn sets(self) -> Vec<&'static str> {
        rows::ids_of(match self {
            Door::Tokens => &["jwt"],
            Door::UserInfo => &["userinfo"],
            Door::Saml => &["saml2", "saml11"],
            Door::Kerberos => &["kerberos"],
        })
    }
}

fn refused(code: sts_core::errors::ErrorCode, why: String) -> Outcome {
    Outcome::marked(code, json!({ "ok": false, "errors": [why] }))
}

fn label_of(id: &str) -> &'static str {
    SETS.iter()
        .find(|set| set.id == id)
        .map_or("", |set| set.label)
}

fn joined(names: &Json, none: &str) -> String {
    let names = js::strings(Some(names));
    if names.is_empty() {
        none.to_string()
    } else {
        names.join(", ")
    }
}

/// `attributeClaimChoices()`: the attributes an attribute source or a
/// relationship's map writes, and which write each.
fn choices(sources: &[Source], relationships: &[Json]) -> Json {
    let mut by =
        std::collections::BTreeMap::<String, (String, Vec<String>)>::new();
    let mut add = |name: &str, from: &str| {
        if name.is_empty() {
            return;
        }
        let (_, held) = by
            .entry(name.to_lowercase())
            .or_insert_with(|| (name.to_string(), Vec::new()));
        if !held.iter().any(|one| one == from) {
            held.push(from.to_string());
        }
    };
    for source in sources {
        let from = format!("attribute source {}", source.id());
        for (_, attribute) in source.columns() {
            add(js::trim(attribute), &from);
        }
    }
    for one in relationships {
        let from = format!("federation {}", js::unless_null(one.get("fedId")));
        for mapped in js::strings(one.get("fedAttributeMap")) {
            let Some((left, attribute)) = mapped.split_once('=') else {
                continue;
            };
            if !left.is_empty() {
                add(js::trim(attribute), &from);
            }
        }
    }
    by.into_values()
        .map(|(attribute, from)| {
            json!({ "attribute": attribute,
                                         "from": from })
        })
        .collect()
}

/// `withheldFor(claims, lists)`: the relationships that do not release each
/// typed claim.
fn withheld_from(claims: &[Json], lists: &[(String, Vec<String>)]) -> Json {
    let mut out = Map::new();
    for claim in claims {
        let name = js::unless_null(claim.get("name"));
        let from: Vec<&String> = lists
            .iter()
            .filter(|(_, names)| !names.contains(&name))
            .map(|(id, _)| id)
            .collect();
        if !from.is_empty() {
            out.insert(name, json!(from));
        }
    }
    Json::Object(out)
}

impl ConsoleClaims {
    /// `claimsJson()` and `userinfoClaimsJson()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, asked: &Asked<'_>, door: Door) -> Json {
        let user = self.preview_user(asked);
        if door == Door::Kerberos {
            return self.kerberos(&user);
        }
        // A SAML attribute has no reserved name: `exp` collides with nothing.
        let mut out = match door {
            Door::Saml => json!({ "defaultSaml11Namespace":
                rows::DEFAULT_SAML11_NAMESPACE }),
            _ => json!({ "reservedJwtClaims": rows::RESERVED_JWT_CLAIMS }),
        };
        if door == Door::UserInfo {
            let raw = text_of(asked.query, "request");
            let raw = js::slice_utf16(js::trim(&raw), MOST_REQUEST_UNITS);
            let person = self.people.user_for(&user);
            out["claimsRequest"] = self.claims_request(&user, &raw, &person);
            out["request"] = json!(raw);
            if let Some(email) = person.get("email") {
                out["inventedEmail"] = email.clone();
            }
        }
        self.sets_json(&mut out, door, &user);
        out
    }

    /// `kerberosClaimsJson(previewUser)`: no groups claim and no release
    /// list, for a ticket has neither, and the claims themselves as the KDC
    /// would write them.
    fn kerberos(&self, user: &str) -> Json {
        let r = &self.resolver;
        let sets: Vec<Json> = Door::Kerberos
            .sets()
            .into_iter()
            .map(|id| {
                let claims = r.sets.typed(id).into_iter().map(|mut row| {
                    let name = js::unless_null(row.get("name"));
                    row["claimId"] = json!(rows::pac_claim_id(&name));
                    row
                });
                json!({ "id": id, "label": label_of(id),
                        "claims": claims.collect::<Vec<_>>(),
                        "attributes": r.selected_names(id) })
            })
            .collect();
        let mut catalogue = r.catalogue();
        for row in catalogue.as_array_mut().into_iter().flatten() {
            let name = js::unless_null(row.get("ldap"));
            row["pacClaimId"] = json!(rows::pac_claim_id(&name));
        }
        let claims = r.pac_claims(user);
        let claims: Vec<Json> = claims.iter().map(|c| c.shown()).collect();
        let mut preview = r.pac_attribute_values(user);
        preview["user"] = json!(user);
        preview["claims"] = json!(claims);
        json!({
            "enabled": self.settings.value_of(PAC_CLAIMS).as_bool(),
            "setting": PAC_CLAIMS,
            "types": rows::PAC_CLAIM_TYPES,
            "placeholders": rows::PLACEHOLDERS,
            "idFormat": "ad://ext/<name>:<hex>, the hex the first 16 \
                hexadecimal digits (64 bits) of SHA-256 over the UTF-8 name; \
                a name that is already a whole ad://ext/<name>:<hex> id is \
                used as written.",
            "precedence": "The person's realm-wide roles are a string claim \
                under the rows (roles.claimName); a row of the same name \
                wins. A ticked directory attribute is a string claim with \
                every value on the person's entry, under both: a row or the \
                roles claim with the same claim id wins. A service ticket \
                carries what its TGT carried, with the application's own \
                rows (krb5ClaimsPac on the application of the service \
                principal name) added and winning by name.",
            "sets": sets,
            "attributeCatalogue": catalogue,
            "attributeChoices": choices(
                &r.attribute_sources(),
                &r.relationships(),
            ),
            "preview": preview,
        })
    }

    /// `claimsPreviewUser(query)`.
    fn preview_user(&self, asked: &Asked<'_>) -> String {
        let named = text_of(asked.query, "user");
        let named = js::slice_utf16(js::trim(&named), MOST_USER_UNITS);
        if named.is_empty() {
            "alice".to_string()
        } else {
            named
        }
    }

    /// `claimSetsJson(ids, previewUser)`.
    fn sets_json(&self, out: &mut Json, door: Door, user: &str) {
        let r = &self.resolver;
        let relationships = r.relationships();
        let lists: Vec<(String, Vec<String>)> = relationships
            .iter()
            .map(|one| {
                let id = js::unless_null(one.get("fedId"));
                (id, js::strings(one.get("fedRelease")))
            })
            .filter(|(_, names)| !names.is_empty())
            .collect();
        let sets: Vec<Json> = door
            .sets()
            .into_iter()
            .map(|id| {
                let preview = r.preview(id, user);
                let typed = r.sets.typed(id);
                json!({
                    "id": id, "label": label_of(id), "claims": typed,
                    "attributes": r.selected_names(id),
                    "attributeClaims": preview.claims,
                    "attributeReport": preview.report,
                    "attributeClaimPreview":
                        self.attribute_preview(id, user, &typed),
                    "withheldFrom": withheld_from(&typed, &lists) })
            })
            .collect();
        let mut preview = json!({ "user": user });
        let values = r.every_value(user);
        preview["byLdap"] = values["byLdap"].clone();
        preview["entryFound"] = values["entryFound"].clone();
        let mut groups = r.groups.state();
        groups["preview"] = r.groups.groups_of(user, "").answer;
        out["placeholders"] = json!(rows::PLACEHOLDERS);
        out["attributeCatalogue"] = r.catalogue();
        out["precedence"] = json!(
            "A typed claim wins over a directory attribute of the same name."
        );
        out["sets"] = json!(sets);
        out["attributeChoices"] =
            choices(&r.attribute_sources(), &relationships);
        out["preview"] = preview;
        out["groups"] = groups;
        out["withholding"] = lists
            .iter()
            .map(|(id, names)| json!({ "id": id, "names": names }))
            .collect();
    }

    /// `attributeClaimPreview(id, user)`: whether a token would carry each
    /// typed claim that names an attribute.
    fn attribute_preview(&self, id: &str, user: &str, typed: &[Json]) -> Json {
        let named: Vec<&Json> = typed
            .iter()
            .filter(|claim| !js::or_empty(claim.get("attribute")).is_empty())
            .collect();
        if named.is_empty() {
            return json!([]);
        }
        let now = chrono::Utc::now().timestamp_millis();
        if Door::Saml.sets().contains(&id) {
            let about = json!({ "subject": user });
            let issued = self.resolver.saml_attributes(id, &about, now);
            return named
                .into_iter()
                .map(|claim| {
                    let found =
                        issued.iter().find(|one| one["name"] == claim["name"]);
                    let values = found.map(|one| match one.get("values") {
                        Some(list) => list.clone(),
                        None => json!([one["value"]]),
                    });
                    let values = values.unwrap_or_else(|| json!([]));
                    let carried = values.as_array().map_or(0, Vec::len) > 0;
                    json!({ "name": claim["name"],
                            "attribute": claim["attribute"],
                            "carried": carried, "value": values })
                })
                .collect();
        }
        let issued =
            self.resolver
                .jwt_claims(id, &json!({ "username": user }), now);
        named
            .into_iter()
            .map(|claim| {
                let value = issued.get(&js::unless_null(claim.get("name")));
                json!({ "name": claim["name"],
                        "attribute": claim["attribute"],
                        "carried": value.is_some(), "value": value })
            })
            .collect()
    }

    /// `claimsRequestPreview(previewUser, raw)`.
    fn request_preview(&self, user: &str, raw: &str, person: &Json) -> Json {
        if raw.is_empty() {
            return json!({ "asked": false });
        }
        let parsed = match self.requested.parse_naming(Some(&json!(raw))) {
            Ok(parsed) => parsed,
            Err(why) => {
                return json!({ "asked": true, "ok": false, "error": why,
                               "request": raw });
            }
        };
        let request = parsed.request.as_ref();
        let answer: Requested =
            self.requested.answered(request, "userinfo", user, person);
        json!({ "asked": true, "ok": true, "request": raw,
                "parsed": parsed.request,
                "ignoredMembers": parsed.ignored,
                "idTokenNames": RequestedClaims::names(request, "id_token"),
                "claims": answer.claims, "report": answer.report,
                "unresolvable": answer.unknown,
                "essentialAndAbsent": answer.missing_essential,
                "valueMismatches": answer.mismatched,
                "entryFound": answer.entry_found })
    }

    /// `claimsRequestJson(previewUser, raw)`.
    fn claims_request(&self, user: &str, raw: &str, person: &Json) -> Json {
        json!({
            "supported": true,
            "members": MEMBERS,
            "maxClaims": MAX_REQUESTED_CLAIMS,
            "requestable": self.resolver.requestable(),
            "fromTheSignIn": PERSONA_CLAIMS,
            "precedence": [
                "the configured UserInfo set on this page (typed claims, \
                 ticked directory attributes, the groups claim)",
                "OIDC Core 5.4's scope-driven claims (profile, email)",
                "OIDC Core 5.5's individually requested claims, read off \
                 ou=users",
                "sub, which no layer may displace (OIDC Core 5.3.2)"
            ],
            "notEnforced": [
                "`essential` is carried and is a hint: section 5.5.1 says a \
                 server MUST NOT error because a requested claim is \
                 unavailable, so an essential claim this service cannot \
                 produce is simply absent and is logged.",
                "`value` and `values` are CHECKED and not honoured. This \
                 service could echo back whatever a client asked it to \
                 assert and deliberately does not — everything it says about \
                 a person comes from the directory or from the invented \
                 persona, and a service that agreed with the request could \
                 not be used to test anything. A mismatch is reported in the \
                 log and in the response's artifact.",
                "A claims request IS filtered by the federation release \
                 policy, exactly as a custom claim set is. The list is about \
                 what an audience may see rather than about which mechanism \
                 produced the value, so a partner released `email` alone \
                 cannot ASK for `birthdate` and be given it — which is \
                 precisely the hole a release list exists to close."
            ],
            "directParameter": {
                "note": "NON-SPEC. The UserInfo endpoint also accepts a \
                    claims request on the request itself, which section \
                    5.3.1 does not define — it takes an access token and \
                    nothing else. It exists because exercising section 5.5 \
                    through the specified route means a whole authorization \
                    flow per variation. It is a UNION with what the access \
                    token carries and can never take a claim away from it.",
                "spellings": [
                    "GET /oauth2/userinfo?claims=\
                     {\"userinfo\":{\"birthdate\":null}}",
                    "GET /oauth2/userinfo?claim=birthdate&claim=address",
                    "POST /oauth2/userinfo with the same two, form-encoded"
                ],
                "malformedIsRefused": "invalid_request, with the reason. \
                    Ignoring a debugging parameter that was typed wrong \
                    would produce the same response as one never sent."
            },
            "preview": self.request_preview(user, raw, person)
        })
    }

    // ---- the actions ------------------------------------------------------

    /// `claimsAction(body, names, allowed)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act(&self, body: &Json, door: Door) -> Outcome {
        let id = js::or_empty(body.get("set"));
        let sets = door.sets();
        if !sets.contains(&id.as_str()) {
            return refused(
                codes::STS_ADMIN_0551,
                format!(
                    "There is no claim set called \"{id}\" here. The ones \
                     this door carries are: {}.",
                    sets.join(", ")
                ),
            );
        }
        let action = js::or_empty(body.get("action"));
        match action.as_str() {
            "add" => self.add(&id, body, false),
            "add-attribute-claim" => self.add(&id, body, true),
            "remove" => self.remove(&id, body),
            "clear" => {
                let done = self.resolver.set_typed(&id, &[]);
                self.typed_answer(&id, done, |_, label| {
                    format!("The {label} claim set is empty again.")
                })
            }
            "replace" => self.replace(&id, body),
            "attributes" => {
                let names = named_of(body);
                let done =
                    self.resolver.set_ticked(&id, Some(&names), "select");
                self.ticked_answer(&id, done, |answer, label, count| {
                    format!(
                        "The {label} set now carries {count} directory \
                         attribute(s): {}. Every one of those issued from \
                         now on carries them, with the value on that \
                         person's entry; nothing already issued changes.",
                        joined(&answer["attributes"], "(none)")
                    )
                })
            }
            "attributes-all" => {
                let done = self.resolver.set_ticked(&id, None, "all");
                self.ticked_answer(&id, done, |_, label, count| {
                    format!(
                        "The {label} set now carries every attribute in the \
                         catalogue — {count} of them. That is a legitimate \
                         thing to test and it makes a large token; it is not \
                         a mistake this page will correct."
                    )
                })
            }
            "attributes-clear" => {
                let done = self.resolver.set_ticked(&id, Some(&[]), "clear");
                self.ticked_answer(&id, done, |answer, label, _| {
                    format!(
                        "The {label} set carries no directory attribute \
                         again. Removed: {}. The typed claims on this set, \
                         if any, are untouched.",
                        joined(
                            &answer["removed"],
                            "nothing — it was already empty"
                        )
                    )
                })
            }
            _ => refused(
                codes::STS_ADMIN_0500,
                format!(
                    "Unknown action \"{action}\". The eight are: add, \
                     add-attribute-claim, remove, clear, replace, \
                     attributes, attributes-all, attributes-clear."
                ),
            ),
        }
    }

    fn typed_answer(
        &self,
        id: &str,
        done: Outcome,
        message: impl FnOnce(usize, &str) -> String,
    ) -> Outcome {
        if !done.is_ok() {
            return refused_by(done);
        }
        let claims = done.answer["claims"].clone();
        let count = claims.as_array().map_or(0, Vec::len);
        Outcome::ok(json!({ "ok": true, "set": id, "claims": claims,
                            "message": message(count, label_of(id)) }))
    }

    fn ticked_answer(
        &self,
        id: &str,
        done: Outcome,
        message: impl FnOnce(&Json, &str, usize) -> String,
    ) -> Outcome {
        if !done.is_ok() {
            return refused_by(done);
        }
        let mut answer = done.answer;
        let count = answer["attributes"].as_array().map_or(0, Vec::len);
        let said = message(&answer, label_of(id), count);
        answer["message"] = json!(said);
        Outcome::ok(answer)
    }

    fn add(&self, id: &str, body: &Json, carries: bool) -> Outcome {
        let text =
            |name: &str| js::trim(&js::or_empty(body.get(name))).to_string();
        let mut entry = json!({ "name": text("name") });
        let attribute = text("attribute");
        let multi = body["multi"] == json!(true);
        if carries {
            if attribute.is_empty() {
                return refused(
                    codes::STS_ADMIN_0832,
                    "Give the directory attribute the claim carries, as \
                     `attribute`."
                        .to_string(),
                );
            }
            let kind = text("type");
            let kind = if kind.is_empty() { "string" } else { &kind };
            entry["attribute"] = json!(attribute);
            entry["multi"] = json!(multi);
            entry["type"] = json!(kind);
        } else {
            entry["value"] = json!(js::unless_null(body.get("value")));
        }
        let options = if carries {
            &["nameFormat", "namespace"][..]
        } else {
            &["type", "nameFormat", "namespace"][..]
        };
        for name in options {
            if body.get(*name).is_some_and(js::truthy) {
                entry[*name] = json!(text(name));
            }
        }
        let name = js::unless_null(entry.get("name"));
        let mut claims = self.resolver.sets.typed(id);
        claims.push(entry);
        let done = self.resolver.set_typed(id, &claims);
        self.typed_answer(id, done, |_, label| {
            if !carries {
                return format!(
                    "Added \"{name}\" to the {label} claim set. Every one of \
                     those issued from now on carries it; nothing already \
                     issued changes."
                );
            }
            format!(
                "Added \"{name}\" to the {label} claim set, carrying the \
                 directory attribute {attribute}{}. Every one of those \
                 issued from now on carries it for a person whose entry has \
                 it; nothing already issued changes.",
                if multi { " (every value)" } else { "" }
            )
        })
    }

    fn remove(&self, id: &str, body: &Json) -> Outcome {
        let name = js::or_empty(body.get("name"));
        let name = js::trim(&name);
        let held = self.resolver.sets.typed(id);
        let count = held.len();
        let left: Vec<Json> = held
            .into_iter()
            .filter(|claim| claim["name"] != json!(name))
            .collect();
        if left.len() == count {
            return refused(
                codes::STS_ADMIN_0553,
                format!(
                    "The {} claim set has no claim called \"{name}\".",
                    label_of(id)
                ),
            );
        }
        let done = self.resolver.set_typed(id, &left);
        self.typed_answer(id, done, |_, label| {
            format!("Removed \"{name}\" from the {label} claim set.")
        })
    }

    fn replace(&self, id: &str, body: &Json) -> Outcome {
        let entries = match body.get("claims") {
            Some(Json::String(text)) => {
                let text = if text.is_empty() { "[]" } else { text };
                match serde_json::from_str(text) {
                    Ok(entries) => entries,
                    Err(e) => {
                        return refused(
                            codes::STS_ADMIN_0554,
                            format!(
                                "That is not valid JSON: {}",
                                sts_oauth::js::json_parse_message(text, &e)
                            ),
                        );
                    }
                }
            }
            other => other.cloned().unwrap_or(Json::Null),
        };
        let Json::Array(entries) = entries else {
            return refused(
                codes::STS_ADMIN_0555,
                "Give a JSON ARRAY of {\"name\": ..., \"value\": ...} \
                 objects. An empty array clears the set."
                    .to_string(),
            );
        };
        let done = self.resolver.set_typed(id, &entries);
        self.typed_answer(id, done, |count, label| {
            format!("The {label} claim set now has {count} custom claim(s).")
        })
    }
}

/// `refusedBy('STS-ADMIN-0552', result)`: the register's own code wins.
fn refused_by(done: Outcome) -> Outcome {
    Outcome {
        code: Some(done.code.unwrap_or(codes::STS_ADMIN_0552)),
        answer: done.answer,
    }
}

/// `namesOf(req, body, 'attribute', 'attributes')`: both members, each one
/// name or a list of them.
fn named_of(body: &Json) -> Vec<String> {
    let mut out = Vec::new();
    for member in ["attribute", "attributes"] {
        for name in js::strings(body.get(member)) {
            let name = js::trim(&name).to_string();
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}
