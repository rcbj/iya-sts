// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE EIGHTEEN ACTS behind `/admin/oidfed` and `/admin-api/oidfed`
//! (`oidfed/oidfed.ts`, `act()`), each in two steps.
//!
//! [`Entity::prepare`] is what may wait: a fetch, a walk, a signature. It
//! reads and changes nothing. [`Entity::decide`] waits for nothing: it reads
//! the register as it stands, and answers the changes to make, or why there
//! are none. The runtime runs it, and writes what it says, as one act on
//! the directory, again where another writer was quicker.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{self, Object};
use sts_crypto::error::CryptoError;

use crate::entity::{Entity, Subordinate};
use crate::entity_collection::Collected;
use crate::entity_statement::{
    decode, is_entity_id, iso_of, jwks_problem, metadata_problem, typ,
};
use crate::federation_keys::{KeyChange, ROTATE_NOW_JOB};
use crate::metadata_policy::{self, OPERATORS};
use crate::refused::Denied;
use crate::resolving::{Reach, Resolution};
use crate::store::{Change, Kind, Row, What};
use crate::subordinate_events::{
    information_uri_of, record, updates_between, Event, RealmEvent, Told,
};
use crate::text::{as_object, clip, count, field};

const LONGEST_REASON: usize = 1000;
const NO_URI: &str = "informationUri is an http or https URL.";

/// An audit row to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audit {
    pub action: String,
    pub target: String,
    pub summary: String,
}

fn audit(action: &str, target: &str, summary: impl Into<String>) -> Audit {
    Audit {
        action: action.to_string(),
        target: target.to_string(),
        summary: summary.into(),
    }
}

/// Why an act was not done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotDone {
    pub code: ErrorCode,
    pub message: String,
    pub audit: Option<Audit>,
}

impl NotDone {
    fn quietly(code: ErrorCode, message: impl Into<String>) -> NotDone {
        NotDone {
            code,
            message: message.into(),
            audit: None,
        }
    }

    fn of(denied: Denied) -> NotDone {
        NotDone::quietly(denied.code, denied.why)
    }

    fn told(
        code: ErrorCode,
        message: impl Into<String>,
        target: &str,
        why: impl Into<String>,
    ) -> NotDone {
        NotDone {
            code,
            message: message.into(),
            audit: Some(audit("oidfed.act-refused", target, why)),
        }
    }
}

impl From<CryptoError> for NotDone {
    /// A random value that could not be had.
    fn from(e: CryptoError) -> NotDone {
        NotDone::quietly(
            codes::STS_OIDFED_0050,
            format!("the act could not be recorded: {e}"),
        )
    }
}

/// An act that is to be done.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Done {
    /// The answer beside `ok`.
    pub answer: Object,
    pub changes: Vec<Change>,
    pub audit: Option<Audit>,
    /// Whether what was resolved so far no longer holds.
    pub forget: bool,
    pub key_change: Option<KeyChange>,
    /// A rotation to ask the scheduler for, and whether it is an emergency.
    pub rotate: Option<bool>,
}

fn done(message: impl Into<String>) -> Done {
    let mut answer = Object::new();
    answer.insert("message".to_string(), json!(message.into()));
    Done {
        answer,
        ..Done::default()
    }
}

impl Done {
    fn with(mut self, name: &str, value: Json) -> Done {
        self.answer.insert(name.to_string(), value);
        self
    }

    fn and(mut self, changes: impl IntoIterator<Item = Change>) -> Done {
        self.changes.extend(changes);
        self
    }

    fn told(mut self, action: &str, target: &str, summary: String) -> Done {
        self.audit = Some(audit(action, target, summary));
        self
    }

    fn forgetting(mut self) -> Done {
        self.forget = true;
        self
    }
}

/// What an act waited for before it was decided.
#[derive(Clone, Debug, PartialEq)]
pub enum Prepared {
    Nothing,
    /// A party's keys, and its configuration's claims where it was asked.
    Keys {
        jwks: Json,
        claims: Option<Json>,
    },
    Mark {
        jwt: String,
        claims: Object,
    },
    Resolved(Arc<Resolution>),
    Crawled(Collected),
}

/// An act's fields.
#[derive(Clone, Copy)]
struct Asked<'a>(&'a Object);

impl Asked<'_> {
    fn action(&self) -> String {
        js::string_or(self.0.get("action"), "")
    }

    fn text(&self, name: &str) -> String {
        let text = js::string_or(self.0.get(name), "");
        js::trim(&text).to_string()
    }

    fn entity_id(&self) -> String {
        let named = js::string_or(self.0.get("entityId"), "");
        if named.is_empty() {
            return self.text("sub");
        }
        js::trim(&named).to_string()
    }

    fn is_on(&self, name: &str) -> bool {
        match self.0.get(name) {
            Some(Json::Bool(on)) => *on,
            Some(Json::String(text)) => text == "true" || text == "on",
            _ => false,
        }
    }

    /// The parts of a list, given as one or as a text.
    fn list(&self, name: &str) -> Vec<String> {
        let parts: Vec<String> = match self.0.get(name) {
            Some(Json::Array(list)) => list.iter().map(js::string).collect(),
            other => js::string_or(other, "")
                .split(|c: char| c == ',' || js::is_space(c))
                .map(str::to_string)
                .collect(),
        };
        parts
            .iter()
            .map(|one| js::trim(one).to_string())
            .filter(|one| !one.is_empty())
            .collect()
    }

    /// A field that is JSON, or JSON written as a text.
    fn json(&self, name: &str) -> Result<Option<Json>, String> {
        match self.0.get(name) {
            None | Some(Json::Null) => Ok(None),
            Some(Json::String(text)) if text.is_empty() => Ok(None),
            Some(value @ (Json::Object(_) | Json::Array(_))) => {
                Ok(Some(value.clone()))
            }
            Some(other) => serde_json::from_str(&js::string(other))
                .map(Some)
                .map_err(|e| e.to_string()),
        }
    }

    fn bad(&self, why: impl Into<String>) -> NotDone {
        let why = why.into();
        NotDone::told(codes::STS_OIDFED_0045, why.clone(), &self.action(), why)
    }
}

/// The fields of an act that are JSON.
struct Fields {
    jwks: Option<Json>,
    metadata: Option<Json>,
    metadata_policy: Option<Json>,
    constraints: Option<Json>,
    owner_jwks: Option<Json>,
}

impl Fields {
    fn of(asked: Asked<'_>) -> Result<Fields, NotDone> {
        let read = |name: &str| {
            asked.json(name).map_err(|why| {
                asked.bad(format!("a JSON field could not be read: {why}"))
            })
        };
        Ok(Fields {
            jwks: read("jwks")?,
            metadata: read("metadata")?,
            metadata_policy: read("metadataPolicy")?,
            constraints: read("constraints")?,
            owner_jwks: read("ownerJwks")?,
        })
    }
}

fn unknown(action: &str) -> NotDone {
    NotDone::quietly(
        codes::STS_OIDFED_0046,
        format!(
            "Unknown action \"{action}\". The eighteen are: add-subordinate, \
             remove-subordinate, suspend-subordinate, reinstate-subordinate, \
             crawl-collection, add-trust-anchor, remove-trust-anchor, \
             add-mark-type, remove-mark-type, set-mark-policy, \
             remove-mark-policy, issue-trust-mark, revoke-trust-mark, \
             add-held-mark, remove-held-mark, resolve, rotate-key, \
             revoke-key."
        ),
    )
}

fn recorded(asked: Asked<'_>, reason: &str) -> Result<Told, NotDone> {
    let uri = information_uri_of(asked.0.get("informationUri"))
        .ok_or_else(|| asked.bad(NO_URI))?;
    Ok(Told {
        information_uri: uri,
        ..Told::saying(js::string_or(asked.0.get(reason), ""))
    })
}

impl Entity {
    /// What an act waits for. Nothing is changed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn prepare(&self, body: &Object) -> Result<Prepared, NotDone> {
        let asked = Asked(body);
        let fields = Fields::of(asked)?;
        let id = asked.entity_id();
        match asked.action().as_str() {
            "add-subordinate" | "add-trust-anchor" => {
                self.party_keys(asked, &id, fields.jwks).await
            }
            "issue-trust-mark" => self.made_mark(asked, &id).await,
            "resolve" => {
                if !is_entity_id(&id) {
                    return Err(asked.bad("sub is not an Entity Identifier."));
                }
                self.host.forget(&self.realm, &id);
                let anchors = asked.list("trustAnchor");
                match self.resolve(&id, &anchors, true).await {
                    Ok(got) => Ok(Prepared::Resolved(got)),
                    Err(denied) => Err(NotDone {
                        audit: Some(audit(
                            "oidfed.resolved",
                            &id,
                            format!("{id} did not resolve: {}", denied.why),
                        )),
                        ..NotDone::of(denied)
                    }),
                }
            }
            "crawl-collection" => match self.collect(true).await {
                Ok(got) => Ok(Prepared::Crawled(got)),
                Err(denied) => {
                    let why = format!("the crawl failed: {}", denied.why);
                    Err(NotDone {
                        code: codes::STS_OIDFED_0066,
                        audit: Some(audit(
                            "oidfed.collection-crawled",
                            &self.entity_id(),
                            format!(
                                "the Entity Collection could not be crawled: \
                                 {why}"
                            ),
                        )),
                        message: why,
                    })
                }
            },
            _ => Ok(Prepared::Nothing),
        }
    }

    async fn party_keys(
        &self,
        asked: Asked<'_>,
        id: &str,
        given: Option<Json>,
    ) -> Result<Prepared, NotDone> {
        if !is_entity_id(id) {
            return Err(asked.bad(format!(
                "\"{id}\" is not an Entity Identifier (an https URL with no \
                 query or fragment)."
            )));
        }
        if id == self.entity_id() {
            return Err(asked.bad(
                "an entity is neither its own subordinate nor its own anchor.",
            ));
        }
        let got = if asked.is_on("fetchJwks") {
            Reach::of(self, true)
                .configuration_of(id)
                .await
                .map(|found| {
                    (found.claims["jwks"].clone(), Some(found.claims.clone()))
                })
        } else {
            match jwks_problem(given.as_ref()).as_str() {
                "" => Ok((given.unwrap_or_default(), None)),
                problem => Err(format!("jwks {problem}.")),
            }
        };
        match got {
            Ok((jwks, claims)) => Ok(Prepared::Keys { jwks, claims }),
            Err(why) => Err(NotDone::told(
                codes::STS_OIDFED_0049,
                format!("the keys of {id}: {why}"),
                id,
                why,
            )),
        }
    }

    async fn made_mark(
        &self,
        asked: Asked<'_>,
        id: &str,
    ) -> Result<Prepared, NotDone> {
        let kind = asked.text("type");
        let issued = self.issues(&kind)?;
        if !is_entity_id(id) {
            return Err(asked.bad("sub is not an Entity Identifier."));
        }
        let signer = self.signer().await.map_err(NotDone::of)?;
        let iat = self.now_s();
        let mut claims = as_object(json!({
            "iss": self.entity_id(), "sub": id, "trust_mark_type": kind,
            "iat": js::num(iat),
            "exp": js::num(iat + count(&issued, "lifetimeS")),
        }));
        for (name, member) in [
            ("logo_uri", "logoUri"),
            ("ref", "ref"),
            ("delegation", "delegation"),
        ] {
            let text = field(&issued, member);
            if !text.is_empty() {
                claims.insert(name.to_string(), json!(text));
            }
        }
        let signed = self
            .signed(claims, typ::TRUST_MARK, &signer)
            .await
            .map_err(NotDone::of)?;
        Ok(Prepared::Mark {
            jwt: signed.jwt,
            claims: signed.claims,
        })
    }

    /// The mark type a realm issues.
    fn issues(&self, kind: &str) -> Result<Json, NotDone> {
        self.mark_types()
            .into_iter()
            .find(|one| field(one, "type") == kind)
            .ok_or_else(|| {
                NotDone::quietly(
                    codes::STS_OIDFED_0047,
                    format!(
                        "this realm does not issue Trust Marks of the type \
                         \"{kind}\"."
                    ),
                )
            })
    }

    /// The act, decided over the register as it stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide(
        &self,
        body: &Object,
        prepared: &Prepared,
    ) -> Result<Done, NotDone> {
        let asked = Asked(body);
        let fields = Fields::of(asked)?;
        let id = asked.entity_id();
        let action = asked.action();
        match (action.as_str(), prepared) {
            ("add-trust-anchor", Prepared::Keys { jwks, .. }) => {
                let record = json!({ "jwks": jwks });
                Ok(done(format!("{id} is a Trust Anchor of this realm."))
                    .with("jwks", jwks.clone())
                    .and([Change::put(Kind::Anchor, &id, &id, &record)])
                    .told(
                        "oidfed.anchor-set",
                        &id,
                        format!("Trust Anchor {id} configured"),
                    )
                    .forgetting())
            }
            ("add-subordinate", Prepared::Keys { jwks, claims }) => {
                self.add_subordinate(asked, fields, &id, jwks, claims.as_ref())
            }
            ("remove-subordinate", _) => self.remove_subordinate(asked, &id),
            ("remove-trust-anchor", _) => {
                if self.register().get(Kind::Anchor, &id).is_none() {
                    return Err(nothing(format!(
                        "this realm has no Trust Anchor {id}."
                    )));
                }
                Ok(done(format!("{id} was removed."))
                    .and([Change::remove(Kind::Anchor, &id)])
                    .told("oidfed.anchor-removed", &id, format!("{id} removed"))
                    .forgetting())
            }
            ("suspend-subordinate", _) => self.suspend(asked, &id, true),
            ("reinstate-subordinate", _) => self.suspend(asked, &id, false),
            ("crawl-collection", Prepared::Crawled(got)) => {
                Ok(self.crawled(got))
            }
            ("add-mark-type", _) => self.add_mark_type(asked),
            ("remove-mark-type", _) => {
                self.remove_by_type(asked, Kind::MarkType)
            }
            ("remove-mark-policy", _) => {
                self.remove_by_type(asked, Kind::MarkPolicy)
            }
            ("set-mark-policy", _) => {
                Entity::set_mark_policy(asked, fields.owner_jwks)
            }
            ("issue-trust-mark", Prepared::Mark { jwt, claims }) => {
                self.issue_mark(&id, jwt, claims)
            }
            ("revoke-trust-mark", _) => self.revoke_mark(asked),
            ("add-held-mark", _) => self.add_held_mark(asked),
            ("remove-held-mark", _) => self.remove_held_mark(asked),
            ("resolve", Prepared::Resolved(got)) => {
                let anchor = &got.chain.anchor;
                Ok(done(format!(
                    "{id} resolved to {anchor} through {} statements.",
                    got.chain.claims.len()
                ))
                .with("resolution", got.view())
                .told(
                    "oidfed.resolved",
                    &id,
                    format!("{id} resolved to {anchor}"),
                ))
            }
            ("rotate-key", _) => {
                let emergency = asked.is_on("emergency");
                if emergency && field_of(asked, "confirm") != "compromised" {
                    return Err(asked.bad(
                        "an emergency rotation revokes the current and next \
                         keys as compromised; confirm it by sending confirm: \
                         \"compromised\".",
                    ));
                }
                Ok(Done {
                    rotate: Some(emergency),
                    ..Done::default()
                })
            }
            ("revoke-key", _) => self.revoke_key(asked),
            _ => Err(unknown(&action)),
        }
    }

    fn add_subordinate(
        &self,
        asked: Asked<'_>,
        fields: Fields,
        id: &str,
        jwks: &Json,
        claims: Option<&Json>,
    ) -> Result<Done, NotDone> {
        let mut record = Object::new();
        let mut put = |name: &str, value: Json| {
            record.insert(name.to_string(), value);
        };
        put("jwks", jwks.clone());
        if let Some(metadata) = fields.metadata {
            let problem = metadata_problem(&metadata);
            if !problem.is_empty() {
                return Err(asked.bad(format!("{problem}.")));
            }
            put("metadata", metadata);
        }
        let critical = asked.list("metadataPolicyCrit");
        if let Some(policy) = fields.metadata_policy {
            metadata_policy::validate(&policy, &critical)
                .map_err(|e| asked.bad(e.why))?;
            put("metadataPolicy", policy);
        }
        if !critical.is_empty() {
            if critical.iter().any(|op| OPERATORS.contains(&op.as_str())) {
                return Err(asked.bad(
                    "metadata_policy_crit names additional operators, never \
                     the standard seven (3.1.3).",
                ));
            }
            put("metadataPolicyCrit", json!(critical));
        }
        if let Some(constraints) = fields.constraints {
            let problem = metadata_policy::constraints_problem(&constraints);
            if !problem.is_empty() {
                return Err(asked.bad(format!("{problem}.")));
            }
            put("constraints", constraints);
        }
        let mut types = asked.list("entityTypes");
        let published = claims
            .and_then(|claims| claims.get("metadata"))
            .and_then(Json::as_object);
        if let Some(published) = published.filter(|_| types.is_empty()) {
            types = published.keys().cloned().collect();
        }
        put("entityTypes", json!(types));
        put("intermediate", json!(asked.is_on("intermediate")));
        let told = recorded(asked, "eventDescription")?;
        let record_json = Json::Object(record.clone());
        let register = self.register();
        let events = match register.get(Kind::Subordinate, id) {
            None => vec![Event::Registration],
            Some(before) => updates_between(&before.data, &record_json),
        };
        let now = self.now_ms();
        let mut changes =
            vec![Change::put(Kind::Subordinate, id, id, &record_json)];
        for event in events {
            changes.push(record_event(id, id, event, &told, now)?);
        }
        let mut shown = Object::new();
        shown.insert("entityId".to_string(), json!(id));
        shown.extend(record);
        Ok(done(format!("{id} is a subordinate of this realm."))
            .with("subordinate", Json::Object(shown))
            .and(changes)
            .told(
                "oidfed.subordinate-set",
                id,
                format!("{id} registered as a subordinate"),
            )
            .forgetting())
    }

    fn remove_subordinate(
        &self,
        asked: Asked<'_>,
        id: &str,
    ) -> Result<Done, NotDone> {
        let told = recorded(asked, "reason")?;
        let register = self.register();
        if register.get(Kind::Subordinate, id).is_none() {
            return Err(nothing(format!(
                "this realm has no subordinate {id}."
            )));
        }
        let mut changes = vec![Change::remove(Kind::Subordinate, id)];
        if register.get(Kind::Suspension, id).is_some() {
            changes.push(Change::remove(Kind::Suspension, id));
        }
        let now = self.now_ms();
        changes.push(record_event(id, id, Event::Revocation, &told, now)?);
        Ok(done(format!("{id} was removed."))
            .and(changes)
            .told("oidfed.subordinate-removed", id, format!("{id} removed"))
            .forgetting())
    }

    fn suspend(
        &self,
        asked: Asked<'_>,
        id: &str,
        suspend: bool,
    ) -> Result<Done, NotDone> {
        let not = |message: String, why: &str| {
            NotDone::told(codes::STS_OIDFED_0058, message, id, why)
        };
        let held = self.subordinates();
        let Some(one) = held.iter().find(|one| one.entity_id == id) else {
            return Err(not(
                format!("this realm has no subordinate {id}."),
                "not a subordinate",
            ));
        };
        if suspend == one.suspended.is_some() {
            return Err(if suspend {
                not(format!("{id} is already suspended."), "already suspended")
            } else {
                not(format!("{id} is not suspended."), "not suspended")
            });
        }
        let mut told = recorded(asked, "reason")?;
        told.description = clip(js::trim(&told.description), LONGEST_REASON);
        let registered = registered_as(one);
        let (now, key) = (self.now_ms(), &one.key);
        let (change, event, action, summary, message) = if suspend {
            let record = json!({
                "key": key, "at": js::num(now), "reason": told.description,
                "informationUri": told.information_uri,
            });
            (
                Change::put(Kind::Suspension, key, registered, &record),
                Event::Suspension,
                "oidfed.subordinate-suspended",
                format!("{id} suspended"),
                format!(
                    "{id} is suspended: this realm issues no statement about \
                     it, and lists it nowhere, until it is reinstated."
                ),
            )
        } else {
            (
                Change::remove(Kind::Suspension, key),
                Event::Reinstatement,
                "oidfed.subordinate-reinstated",
                format!("{id} reinstated"),
                format!("{id} is reinstated."),
            )
        };
        let event = record_event(key, registered, event, &told, now)?;
        Ok(done(message)
            .and([change, event])
            .told(action, id, summary)
            .forgetting())
    }

    fn crawled(&self, got: &Collected) -> Done {
        let (kept, left_out) = (got.entities.len(), got.problems.len());
        let stored = got.stored();
        let tail = if left_out > 0 {
            format!("; {left_out} could not be verified and are left out.")
        } else {
            ".".to_string()
        };
        done(format!("The Entity Collection holds {kept} entities{tail}"))
            .with("collection", self.crawl_view(&stored))
            .and([Change::put(Kind::Collection, "", &got.entity_id, &stored)])
            .told(
                "oidfed.collection-crawled",
                &self.entity_id(),
                format!("the Entity Collection was crawled: {kept} entities"),
            )
    }

    fn add_mark_type(&self, asked: Asked<'_>) -> Result<Done, NotDone> {
        let kind = asked.text("type");
        if !kind.starts_with("https://") {
            return Err(asked.bad(
                "a Trust Mark type identifier is a URL naming the federation \
                 or framework (7.1): https://…",
            ));
        }
        let given = asked.0.get("lifetimeS").filter(|one| **one != json!(""));
        let lifetime = match given {
            None => self.number("oidfed.trustMarkLifetimeS", f64::MIN),
            Some(given) => js::number(given),
        };
        if lifetime.fract() != 0.0 || lifetime.is_nan() || lifetime < 60.0 {
            return Err(asked
                .bad("lifetimeS is a whole number of seconds, at least 60."));
        }
        let mut record = as_object(json!({
            "type": kind, "lifetimeS": js::num(lifetime),
        }));
        for name in ["logoUri", "ref"] {
            if js::truthy_opt(asked.0.get(name)) {
                record.insert(name.to_string(), json!(asked.text(name)));
            }
        }
        let delegation = asked.text("delegation");
        if js::truthy_opt(asked.0.get("delegation")) {
            let own = self.entity_id();
            let good = decode(&delegation).is_ok_and(|read| {
                read.header.get("typ")
                    == Some(&json!(typ::TRUST_MARK_DELEGATION))
                    && read.claims["trust_mark_type"] == json!(kind)
                    && read.claims["sub"] == json!(own)
            });
            if !good {
                return Err(asked.bad(
                    "the delegation must be a trust-mark-delegation+jwt for \
                     this type, delegating to this entity (7.2.1).",
                ));
            }
            record.insert("delegation".to_string(), json!(delegation));
        }
        let record = Json::Object(record);
        Ok(done(format!("This realm issues {kind}."))
            .and([Change::put(Kind::MarkType, &kind, "", &record)])
            .with("markType", record)
            .told(
                "oidfed.mark-type-set",
                &kind,
                format!("Trust Mark type {kind} registered"),
            ))
    }

    fn remove_by_type(
        &self,
        asked: Asked<'_>,
        of: Kind,
    ) -> Result<Done, NotDone> {
        let kind = asked.text("type");
        if self.register().get(of, &kind).is_none() {
            return Err(nothing(format!("nothing is registered for {kind}.")));
        }
        Ok(done(format!("{kind} was removed."))
            .and([Change::remove(of, &kind)])
            .told(
                &format!("oidfed.{}", asked.action()),
                &kind,
                format!("{kind} removed"),
            ))
    }

    fn set_mark_policy(
        asked: Asked<'_>,
        owner_jwks: Option<Json>,
    ) -> Result<Done, NotDone> {
        let kind = asked.text("type");
        if kind.is_empty() {
            return Err(asked.bad("type is required."));
        }
        let issuers = asked.list("issuers");
        if !issuers.iter().all(|one| is_entity_id(one)) {
            return Err(asked.bad("issuers are Entity Identifiers."));
        }
        let mut record = as_object(json!({
            "type": kind, "issuers": issuers,
        }));
        let owner = asked.text("ownerSub");
        if !owner.is_empty() || owner_jwks.is_some() {
            let problem = jwks_problem(owner_jwks.as_ref());
            if !is_entity_id(&owner) || !problem.is_empty() {
                let problem = match problem.as_str() {
                    "" => "the sub is not one",
                    problem => problem,
                };
                return Err(asked.bad(format!(
                    "an owner is an Entity Identifier with a JWK Set \
                     ({problem})."
                )));
            }
            record.insert(
                "owner".to_string(),
                json!({ "sub": owner, "jwks": owner_jwks }),
            );
        }
        let record = Json::Object(record);
        Ok(done(format!("The policy for {kind} is set."))
            .and([Change::put(Kind::MarkPolicy, &kind, "", &record)])
            .with("markPolicy", record)
            .told(
                "oidfed.mark-policy-set",
                &kind,
                format!("the policy for {kind} set"),
            )
            .forgetting())
    }

    /// The event a mark is for a subordinate of the realm; none for anybody
    /// else.
    fn mark_event(
        &self,
        sub: &str,
        event: Event,
        description: String,
    ) -> Result<Option<Change>, NotDone> {
        let held = self.subordinates();
        let Some(one) = held.iter().find(|one| one.entity_id == sub) else {
            return Ok(None);
        };
        let told = Told::saying(description);
        let now = self.now_ms();
        record_event(&one.key, registered_as(one), event, &told, now).map(Some)
    }

    fn issue_mark(
        &self,
        id: &str,
        jwt: &str,
        claims: &Object,
    ) -> Result<Done, NotDone> {
        let kind = js::string_or(claims.get("trust_mark_type"), "");
        self.issues(&kind)?;
        let (issuer, exp) = (&claims["iss"], &claims["exp"]);
        let issued = json!({
            "jwt": jwt, "type": kind, "sub": id, "iat": claims["iat"],
            "exp": exp, "revokedAt": 0, "revokedReason": "",
        });
        let mut changes = vec![Change::put(Kind::IssuedMark, jwt, id, &issued)];
        let local = self.local(id);
        if let Some(local) = &local {
            let held = json!({ "jwt": jwt, "type": kind, "sub": id,
                               "iss": issuer, "exp": exp });
            let issuer = js::string(issuer);
            let row = Row::record(Kind::HeldMark, jwt, &issuer, &held);
            changes.push(Change {
                realm: Some(local.realm().to_string()),
                what: What::Put(row),
            });
        }
        changes.extend(self.mark_event(
            id,
            Event::TrustMarkIssuance,
            format!("A Trust Mark of {kind} was issued."),
        )?);
        let tail = if local.is_some() {
            " and handed to its realm."
        } else {
            "."
        };
        Ok(
            done(format!("A Trust Mark of {kind} was issued to {id}{tail}"))
                .with("trustMark", json!(jwt))
                .with("id", json!(Kind::IssuedMark.cn_of(jwt)))
                .and(changes)
                .told(
                    "oidfed.mark-issued",
                    id,
                    format!("Trust Mark {kind} issued to {id}"),
                )
                .forgetting(),
        )
    }

    fn revoke_mark(&self, asked: Asked<'_>) -> Result<Done, NotDone> {
        let id = asked.text("id");
        let issued = self.issued_marks();
        let Some((_, held)) = issued.iter().find(|(cn, _)| *cn == id) else {
            return Err(nothing(format!(
                "this realm issued no Trust Mark \"{id}\"."
            )));
        };
        let reason = js::string_or(asked.0.get("reason"), "unspecified");
        let mut mark = as_object(held.clone());
        mark.insert("revokedAt".to_string(), js::num(self.now_s()));
        mark.insert("revokedReason".to_string(), json!(reason));
        let (jwt, sub) = (field(held, "jwt"), field(held, "sub"));
        let kind = field(held, "type");
        let mark = Json::Object(mark);
        let event = self.mark_event(
            &sub,
            Event::TrustMarkRevocation,
            format!("The Trust Mark of {kind} was revoked ({reason})."),
        )?;
        Ok(done(
            "The Trust Mark was revoked; its status is now \"revoked\" (8.4).",
        )
        .and([Change::put(Kind::IssuedMark, &jwt, &sub, &mark)])
        .and(event)
        .told(
            "oidfed.mark-revoked",
            &sub,
            format!("Trust Mark {kind} of {sub} revoked"),
        )
        .forgetting())
    }

    fn add_held_mark(&self, asked: Asked<'_>) -> Result<Done, NotDone> {
        let jwt = asked.text("trustMark");
        let own = self.entity_id();
        let claims = decode(&jwt)
            .ok()
            .filter(|read| {
                let claims = &read.claims;
                read.header.get("typ") == Some(&json!(typ::TRUST_MARK))
                    && claims["sub"] == json!(own)
                    && claims["trust_mark_type"].is_string()
                    && claims["iss"].as_str().is_some_and(is_entity_id)
                    && claims.get("exp").is_none_or(|exp| {
                        iso_of(js::number(exp) * 1000.0).is_some()
                    })
            })
            .map(|read| read.claims);
        let Some(claims) = claims else {
            return Err(NotDone {
                audit: Some(audit("oidfed.held-mark-added", "", "refused")),
                ..NotDone::quietly(
                    codes::STS_OIDFED_0048,
                    format!(
                        "a Trust Mark this realm carries is a trust-mark+jwt \
                         issued TO it (sub = {own}), and its exp, if it has \
                         one, is a time."
                    ),
                )
            });
        };
        let (kind, issuer) =
            (field(&claims, "trust_mark_type"), field(&claims, "iss"));
        let mut held = as_object(json!({
            "jwt": jwt, "type": kind, "sub": own, "iss": issuer,
        }));
        if let Some(exp) = claims.get("exp") {
            held.insert("exp".to_string(), exp.clone());
        }
        let held = Json::Object(held);
        Ok(done("This realm's Entity Configuration carries the mark.")
            .and([Change::put(Kind::HeldMark, &jwt, &issuer, &held)])
            .told(
                "oidfed.held-mark-added",
                &issuer,
                format!("a Trust Mark of {kind} from {issuer} carried"),
            ))
    }

    fn remove_held_mark(&self, asked: Asked<'_>) -> Result<Done, NotDone> {
        let id = asked.text("id");
        let held = self.held_marks();
        let Some((cn, mark)) = held.iter().find(|(cn, _)| *cn == id) else {
            return Err(nothing(format!(
                "this realm carries no Trust Mark \"{id}\"."
            )));
        };
        Ok(done("The mark is no longer carried.")
            .and([Change::here(What::Remove { cn: cn.clone() })])
            .told(
                "oidfed.held-mark-removed",
                &field(mark, "iss"),
                "a carried Trust Mark removed".to_string(),
            ))
    }

    fn revoke_key(&self, asked: Asked<'_>) -> Result<Done, NotDone> {
        let kid = field_of(asked, "kid");
        let mut table = self.keys();
        let reason = table
            .revoke(&kid, &field_of(asked, "reason"), self.now_ms())
            .map_err(NotDone::of)?;
        let change = KeyChange::revoked(&kid, reason);
        let event = self.key_event(&change)?;
        let mut out = done(format!("The key {kid} is revoked ({reason})."))
            .and([Change::here(What::Put(Row::keys(table.rows())))])
            .and(event)
            .told(
                "oidfed.key-revoked",
                &kid,
                format!("Federation Entity Key {kid} revoked: {reason}"),
            );
        out.key_change = Some(change);
        Ok(out)
    }

    /// What the realm's superior in this service records of a change of its
    /// keys.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn key_event(
        &self,
        change: &KeyChange,
    ) -> Result<Option<Change>, CryptoError> {
        match &change.event {
            Some(what) => self.realm_change(RealmEvent::KeysChanged { what }),
            None => Ok(None),
        }
    }
}

/// `String(value || '')`, untrimmed.
fn field_of(asked: Asked<'_>, name: &str) -> String {
    js::string_or(asked.0.get(name), "")
}

fn nothing(message: String) -> NotDone {
    NotDone::quietly(codes::STS_OIDFED_0046, message)
}

/// The Entity Identifier an entry about a subordinate carries: none for a
/// realm of this service, whose identifier depends on the request.
fn registered_as(one: &Subordinate) -> &str {
    match one.local_realm {
        Some(_) => "",
        None => &one.entity_id,
    }
}

fn record_event(
    key: &str,
    entity_id: &str,
    event: Event,
    told: &Told,
    now_ms: f64,
) -> Result<Change, NotDone> {
    Ok(record(key, entity_id, event, told, now_ms)?)
}

/// The answer to a rotation the scheduler took.
#[tracing::instrument(level = "debug")]
pub fn rotation_queued(run: &str) -> Object {
    as_object(json!({
        "message": format!(
            "The rotation is queued as run {run} of {ROTATE_NOW_JOB}."
        ),
        "runId": run,
    }))
}
