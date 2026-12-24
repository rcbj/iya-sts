// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the console page draws and `GET /admin-api/oidfed` answers
//! (`oidfed/oidfed.ts`, `view()`; `oidfed/oidfed_admin.ts`): the realm as a
//! federation entity, never with a private key. The runtime pages the lists
//! [`LISTS`] names and cuts the histories with [`cut_history`].

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::entity::{paths, Entity, Subordinate};
use crate::entity_statement::{configuration_url_of, iso_of};
use crate::federation_keys::algorithm;
use crate::resolving::Resolution;
use crate::store::Kind;
use crate::subordinate_events::realm_of_key;
use crate::text::{as_object, count, field};

/// The view's growing lists: the member, the prefix of its paging
/// parameters, and what its rows are called.
pub const LISTS: [(&str, &str, &str); 7] = [
    ("keys", "keys", "keys"),
    ("subordinates", "subordinates", "subordinates"),
    ("formerSubordinates", "former", "revoked subordinates"),
    ("trustAnchors", "anchors", "Trust Anchors"),
    ("issuedMarks", "issued", "Trust Marks"),
    ("heldMarks", "held", "Trust Marks"),
    ("markPolicies", "policies", "policies"),
];
/// How many of a subordinate's latest events its row carries.
const HISTORY_SHOWN: usize = 25;

/// A subordinate's row with its latest events, and how many it has.
#[tracing::instrument(level = "debug", skip_all)]
pub fn cut_history(row: &mut Json) {
    let events = row.get("events").and_then(Json::as_array);
    let events = events.map_or(&[][..], Vec::as_slice);
    let total = events.len();
    let last = events[total.saturating_sub(HISTORY_SHOWN)..].to_vec();
    row["eventsTotal"] = json!(total);
    row["events"] = Json::Array(last);
}

fn kids_of(jwks: Option<&Json>) -> Vec<Json> {
    jwks.and_then(|set| set.get("keys"))
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .map(|key| key.get("kid").cloned().unwrap_or_default())
        .collect()
}

fn or_null(text: &str) -> Json {
    match text {
        "" => Json::Null,
        text => json!(text),
    }
}

impl Entity {
    fn subordinate_row(&self, one: &Subordinate) -> Json {
        let held = |name: &str| {
            let value = one.record.get(name).filter(|v| js::truthy(v));
            value.cloned().unwrap_or_default()
        };
        let suspended = one.suspended.as_ref().map(|why| {
            json!({ "at": iso_of(why.at_ms), "reason": or_null(&why.reason),
                    "informationUri": or_null(&why.information_uri) })
        });
        json!({
            "entityId": one.entity_id, "localRealm": one.local_realm,
            "implicit": one.local_realm.is_some(),
            "entityTypes":
                one.record.get("entityTypes").cloned().unwrap_or(json!([])),
            "intermediate": js::truthy_opt(one.record.get("intermediate")),
            "metadataPolicy": held("metadataPolicy"),
            "constraints": held("constraints"),
            "createdAt": iso_of(one.created_ms),
            "updatedAt": iso_of(one.updated_ms),
            "kids": kids_of(one.record.get("jwks")), "suspended": suspended,
            "events": self.events_of(&one.key, one.created_ms),
        })
    }

    /// The subordinates the realm no longer has, whose histories it keeps.
    fn former_subordinates(&self, held: &[Subordinate]) -> Vec<Json> {
        let live = self.host.realms();
        let register = self.register();
        let mut out = Vec::new();
        for entry in register.entries(Kind::Events) {
            let key = field(&entry.data, "key");
            let realm = realm_of_key(&key);
            let present = key.is_empty()
                || held.iter().any(|one| one.key == key)
                || realm.is_some_and(|id| live.iter().any(|r| r.id == id));
            if present {
                continue;
            }
            let id = match realm {
                Some(realm) => self.host.base_url(realm),
                None => key.clone(),
            };
            out.push(json!({
                "entityId": id, "localRealm": realm,
                "events": self.events_of(&key, 0.0),
            }));
        }
        out
    }

    fn mark_policies(&self) -> Vec<Json> {
        self.register()
            .entries(Kind::MarkPolicy)
            .map(|entry| {
                let policy = &entry.data;
                let owner = policy.get("owner").and_then(|o| o.get("sub"));
                json!({ "type": policy["type"], "issuers": policy["issuers"],
                        "owner": owner })
            })
            .collect()
    }

    /// The whole view; `resolutions` are those kept, `signing_alg` what the
    /// settings and the signature policy come to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn view(
        &self,
        resolutions: &[Arc<Resolution>],
        signing_alg: &str,
    ) -> Object {
        let made = self.configuration().await;
        let (id, base) = (self.entity_id(), self.base_url());
        let mut endpoints = Object::new();
        let own = configuration_url_of(&id);
        endpoints.insert("configuration".to_string(), json!(own));
        for (name, path) in paths::NAMED {
            endpoints.insert(name.to_string(), json!(format!("{base}{path}")));
        }
        let held = self.subordinates();
        let anchors: Vec<Json> = self
            .anchors()
            .iter()
            .map(|one| {
                json!({ "entityId": one.trusted.entity_id,
                        "localRealm": one.local_realm,
                        "kids": kids_of(Some(&one.trusted.jwks)) })
            })
            .collect();
        let when = |mark: &Json, name: &str| iso_of(count(mark, name) * 1000.0);
        let issued: Vec<Json> = self
            .issued_marks()
            .iter()
            .map(|(cn, mark)| {
                let status = self.mark_status(&field(mark, "jwt"));
                json!({
                    "id": cn, "type": mark["type"], "sub": mark["sub"],
                    "issuedAt": when(mark, "iat"),
                    "expiresAt": when(mark, "exp"),
                    "status": status.map_or("", |status| status.name()),
                    "revokedReason": or_null(&field(mark, "revokedReason")),
                })
            })
            .collect();
        let carried: Vec<Json> = self
            .held_marks()
            .iter()
            .map(|(cn, mark)| {
                let exp = mark.get("exp");
                json!({ "id": cn, "type": mark["type"], "iss": mark["iss"],
                        "expiresAt": exp.and(when(mark, "exp")) })
            })
            .collect();
        let rows: Vec<Json> =
            held.iter().map(|one| self.subordinate_row(one)).collect();
        let kept: Vec<Json> = resolutions.iter().map(|r| r.view()).collect();
        let (claims, problem) = match made {
            Ok(signed) => (Json::Object(signed.claims), Json::Null),
            Err(denied) => (Json::Null, json!(denied.why)),
        };
        as_object(json!({
            "entityId": id, "role": self.role(),
            "configurationUrl": own, "endpoints": endpoints,
            "authorityHints": self.authority_hints(),
            "realmsAreSubordinates": self.realms_are_subordinates(),
            "signingAlg": algorithm(signing_alg),
            "keys": self.keys().view(), "subordinates": rows,
            "formerSubordinates": self.former_subordinates(&held),
            "collection": self.collection_view(), "trustAnchors": anchors,
            "markTypes": self.mark_types(),
            "markPolicies": self.mark_policies(), "issuedMarks": issued,
            "heldMarks": carried, "resolutions": kept,
            "entityConfiguration": claims,
            "entityConfigurationProblem": problem,
            "statementLifetimeS": self.host.setting(
                &self.realm, "oidfed.statementLifetimeS"),
        }))
    }
}
