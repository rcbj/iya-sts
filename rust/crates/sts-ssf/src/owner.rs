// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHOSE STREAM IT IS, AND WHAT IT MAY THEREFORE CARRY: the application a
//! receiver is, the settings and event types on its entry, and which
//! subjects a stream reaches (`ssf_streams.ts`'s `ownerSetting()`,
//! `allowedEventsFor()` and `streamCoversSubject()`).
//!
//! The receiver is read ONCE for an operation ([`receiver`]), before the
//! stream is changed, and **a register that cannot be read is an error**: a
//! restriction nobody could read is not one that is absent.

use serde_json::{json, Value as Json};
use sts_credentials::js::{self, Object};

use crate::events;
use crate::ports::World;
use crate::register::StoreError;
use crate::subjects;
use crate::text::{field, items};

/// The principal of a caller nobody authenticated.
pub const NOBODY: &str = "(unauthenticated)";

/// What an application's entry says of it as a receiver
/// (`applications.ssfAllowedEventsFor()`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReceiverApp {
    pub identifier: String,
    /// `ssfAllowedEvents`; none is no restriction.
    pub allowed_events: Vec<String>,
    /// `ssfReceiverId`.
    pub receiver_ids: Vec<String>,
    /// Every identifier the entry is registered under.
    pub names: Vec<String>,
    /// The protocols it is registered for (`gnap-client`, …).
    pub kinds: Vec<String>,
    /// The settings the entry overrides, parsed, and in force: one that is
    /// not usable is not here (STS-REG-0025 is the register's to log).
    pub settings: Object,
}

/// The realm's application register, as a receiver is looked up in it.
pub trait Receivers: Send + Sync {
    /// The application whose identifier, or whose `ssfReceiverId`, this is.
    fn application(
        &self,
        principal: &str,
    ) -> Result<Option<ReceiverApp>, StoreError>;
}

/// A receiver, read once.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Receiver {
    pub principal: String,
    /// One of this service's own surfaces: no application's settings are
    /// asked for it.
    pub internal: bool,
    pub app: Option<ReceiverApp>,
}

/// The receiver a principal is.
#[tracing::instrument(level = "debug", skip(receivers))]
pub fn receiver(
    receivers: &dyn Receivers,
    principal: &str,
) -> Result<Receiver, StoreError> {
    let named = !principal.is_empty() && principal != NOBODY;
    Ok(Receiver {
        principal: principal.to_string(),
        internal: false,
        app: if named {
            receivers.application(principal)?
        } else {
            None
        },
    })
}

/// The receiver a stream belongs to.
#[tracing::instrument(level = "debug", skip_all)]
pub fn receiver_of(
    receivers: &dyn Receivers,
    record: &Object,
) -> Result<Receiver, StoreError> {
    let mut out = receiver(receivers, &field(record, "createdBy"))?;
    out.internal = is_internal(record);
    Ok(out)
}

/// `isInternal(record)`.
// A hot path of every stream listed: no span.
pub fn is_internal(record: &Object) -> bool {
    js::truthy_opt(record.get("internalSurface"))
}

/// `ownedBy(record, principal)`: a stream of this service's own is nobody's.
// A hot path of every stream listed: no span.
pub fn owned_by(record: &Object, principal: &str) -> bool {
    !principal.is_empty()
        && principal != NOBODY
        && !is_internal(record)
        && field(record, "createdBy") == principal
}

/// A setting, and whether the receiver's application is what decided it.
#[derive(Clone, Debug, PartialEq)]
pub struct Owned {
    pub value: Json,
    pub from_application: bool,
}

/// The event types an application's entry allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed {
    pub application: String,
    pub values: Vec<String>,
    uris: Vec<&'static str>,
}

impl Allowed {
    /// Whether the type is one of them.
    // A hot path of every event of every stream: no span.
    pub fn permits(&self, uri: &str) -> bool {
        self.uris.contains(&uri)
    }
}

impl Receiver {
    /// `ownerSetting(owner, key)`.
    // A hot path, several times to an event: no span.
    pub fn setting(&self, world: World<'_>, key: &str) -> Owned {
        let app = self.app.as_ref().filter(|_| !self.internal);
        match app.and_then(|app| app.settings.get(key)) {
            Some(value) => Owned {
                value: value.clone(),
                from_application: true,
            },
            None => Owned {
                value: world.settings.value(key),
                from_application: false,
            },
        }
    }

    /// `limit(key, fallback, owner)`.
    // A hot path, several times to an event: no span.
    pub fn limit(&self, world: World<'_>, key: &str, fallback: f64) -> f64 {
        let n = js::number(&self.setting(world, key).value);
        if n.is_finite() && n > 0.0 {
            n
        } else {
            fallback
        }
    }

    /// `allowedEventsFor(principal)`: `None` is no restriction. SSF's own
    /// events, and this service's that name no subject, are always allowed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn allowed(&self) -> Option<Allowed> {
        let app = self.app.as_ref()?;
        if app.allowed_events.is_empty() {
            return None;
        }
        let mut uris: Vec<&'static str> = events::family("ssf")
            .chain(events::family("sts").filter(|row| row.subject == "none"))
            .map(|row| row.uri)
            .collect();
        for value in &app.allowed_events {
            let word = js::trim(value);
            match word.to_lowercase().as_str() {
                family @ ("caep" | "risc") => {
                    uris.extend(events::family(family).map(|row| row.uri));
                }
                _ => uris.extend(events::by_uri(word).map(|row| row.uri)),
            }
        }
        Some(Allowed {
            application: app.identifier.clone(),
            values: app.allowed_events.clone(),
            uris,
        })
    }

    /// `effectiveDelivered(record)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn delivered(&self, record: &Object) -> Vec<String> {
        let allowed = self.allowed();
        items(record, "events_delivered")
            .iter()
            .filter_map(Json::as_str)
            .filter(|uri| allowed.as_ref().is_none_or(|a| a.permits(uri)))
            .map(str::to_string)
            .collect()
    }

    /// `audiencesFor(principal)`: the names this receiver may be addressed
    /// by, the first the one it authenticated as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn audiences(&self) -> Vec<String> {
        if self.principal.is_empty() || self.principal == NOBODY {
            return Vec::new();
        }
        let mut out = vec![self.principal.clone()];
        if let Some(app) = &self.app {
            for one in std::iter::once(&app.identifier).chain(&app.receiver_ids)
            {
                if !one.is_empty() && !out.contains(one) {
                    out.push(one.clone());
                }
            }
        }
        out
    }
}

// ---- a person's stream ---------------------------------------------------

/// Who a stream reaches, as the rest of the service answers it. An answer
/// that could not be had is '' or `None` or `false`, and covers nobody.
pub trait Reach: Send + Sync {
    /// The local subject behind a pairwise one, or ''.
    fn local_subject(&self, sub: &str) -> String;
    /// The subject a PAIRWISE client is told for a local one; `None` where
    /// the client is not one.
    fn told_subject(&self, client: &str, sub: &str) -> Option<String>;
    /// The subject this client is told for a local one, in this session:
    /// itself, unless the client is pairwise or ephemeral.
    fn subject_at(
        &self,
        client: &str,
        sub: &str,
        session: &str,
    ) -> Result<String, StoreError>;
    /// The device id this client is told for a person's device; '' where it
    /// is told none.
    fn device_at(
        &self,
        client: &str,
        device: &str,
    ) -> Result<String, StoreError>;
    /// `risc.accountIdOf(subject)`, or ''.
    fn account_of(&self, subject: &Json) -> String;
    /// `appSessions.scope(record, subject) !== false`: whether the people
    /// this application's stream is scoped to include the subject's
    /// ([`crate::application_sessions::scope`]).
    fn in_application_scope(&self, record: &Object, subject: &Json) -> bool;
}

/// Who authenticated to create a stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Principal {
    /// A person by an access token, through a client.
    Person { sub: String, client: String },
    /// A person by a password.
    Basic { name: String },
    /// A client or an application, for itself.
    #[default]
    Software,
}

/// The person whose stream it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerPerson {
    pub sub: String,
    pub client: String,
    pub username: String,
}

/// `ownerPersonOf(ctx)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn person_of(
    world: World<'_>,
    reach: &dyn Reach,
    who: &Principal,
) -> Option<OwnerPerson> {
    match who {
        Principal::Software => None,
        Principal::Basic { name } => {
            let sub = world.people.subject_for_name(name);
            (!name.is_empty() && !sub.is_empty()).then(|| OwnerPerson {
                sub,
                client: String::new(),
                username: name.clone(),
            })
        }
        Principal::Person { sub, .. } if sub.is_empty() => None,
        Principal::Person { sub, client } => {
            let mut username = world.people.name_for_subject(sub);
            if username.is_empty() {
                let local = reach.local_subject(sub);
                if !local.is_empty() {
                    username = world.people.name_for_subject(&local);
                }
            }
            Some(OwnerPerson {
                sub: sub.clone(),
                client: client.clone(),
                username,
            })
        }
    }
}

/// `ownerPersonOfRecord(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn person_of_record(
    world: World<'_>,
    record: &Object,
) -> Option<OwnerPerson> {
    if is_internal(record) {
        return None;
    }
    if let Some(Json::Object(held)) = record.get("ownerPerson") {
        if !field(held, "sub").is_empty() {
            return Some(OwnerPerson {
                sub: field(held, "sub"),
                client: field(held, "client"),
                username: field(held, "username"),
            });
        }
    }
    let by = field(record, "createdBy");
    let uuid = by
        .get(..9)
        .is_some_and(|head| head.eq_ignore_ascii_case("urn:uuid:"));
    let username = if uuid {
        world.people.name_for_subject(&by)
    } else {
        String::new()
    };
    (!username.is_empty()).then(|| OwnerPerson {
        sub: by,
        client: String::new(),
        username,
    })
}

impl OwnerPerson {
    // A hot path of a stream made: no span.
    pub(crate) fn to_json(&self) -> Json {
        json!({ "sub": self.sub, "client": self.client,
                "username": self.username })
    }

    fn named_by(&self, world: World<'_>, reach: &dyn Reach, sub: &str) -> bool {
        if sub.is_empty() {
            return false;
        }
        sub == self.sub
            || (!self.username.is_empty()
                && world.people.name_for_subject(sub) == self.username)
            || (!self.client.is_empty()
                && reach.told_subject(&self.client, sub).as_ref()
                    == Some(&self.sub))
    }

    fn covers(
        &self,
        world: World<'_>,
        reach: &dyn Reach,
        subject: &Json,
    ) -> bool {
        let one = if subjects::is_complex(subject) {
            &subject["user"]
        } else {
            subject
        };
        match one["format"].as_str() {
            _ if !one.is_object() => false,
            Some("aliases") => {
                one["identifiers"].as_array().is_some_and(|all| {
                    all.iter().any(|one| self.covers(world, reach, one))
                })
            }
            Some("iss_sub") => {
                let sub = js::string_or(one.get("sub"), "");
                self.named_by(world, reach, &sub)
            }
            _ => {
                !self.username.is_empty()
                    && reach.account_of(one) == self.username
            }
        }
    }
}

/// `ownerPersonCovers(record, subject)`: `None` where the stream is no
/// person's, or a person's is not held to them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn person_covers(
    world: World<'_>,
    reach: &dyn Reach,
    record: &Object,
    subject: &Json,
) -> Option<bool> {
    if world.settings.value("ssf.personStreamsSelfOnly") == Json::Bool(false) {
        return None;
    }
    let owner = person_of_record(world, record)?;
    Some(owner.covers(world, reach, subject))
}

/// `namesOwnApplication(record, subject)`.
fn names_own_application(
    world: World<'_>,
    owner: &Receiver,
    record: &Object,
    subject: &Json,
) -> bool {
    let by = field(record, "createdBy");
    if is_internal(record)
        || by.is_empty()
        || person_of_record(world, record).is_some()
    {
        return false;
    }
    let id = if subjects::is_complex(subject) {
        if js::truthy(&subject["user"]) {
            return false;
        }
        subjects::application_id_of(subject)
    } else if subject["format"].as_str() == Some("opaque") {
        js::string_or(subject.get("id"), "")
    } else {
        return false;
    };
    !id.is_empty()
        && (id == by
            || owner.app.as_ref().is_some_and(|app| {
                app.identifier == id || app.names.contains(&id)
            }))
}

/// `complexSubjectsMatch(added, sent)`: SSF 1.0 section 8.1.3.1's match, on
/// the members both have.
#[tracing::instrument(level = "debug", skip_all)]
pub fn complex_subjects_match(added: &Json, sent: &Json) -> bool {
    if !subjects::is_complex(added) || !subjects::is_complex(sent) {
        return false;
    }
    let mut shared = subjects::complex_members(added)
        .into_iter()
        .filter(|name| !sent[*name].is_null())
        .peekable();
    shared.peek().is_some()
        && shared.all(|name| {
            subjects::subject_key(&added[name])
                == subjects::subject_key(&sent[name])
        })
}

/// `streamCoversSubject(record, subject)`: whether the stream may carry an
/// event about this subject.
#[tracing::instrument(level = "debug", skip_all)]
pub fn covers(
    world: World<'_>,
    reach: &dyn Reach,
    owner: &Receiver,
    record: &Object,
    subject: Option<&Json>,
) -> bool {
    let Some(subject) = subject.filter(|s| js::truthy(s)) else {
        return true;
    };
    if person_covers(world, reach, record, subject) == Some(false)
        || !reach.in_application_scope(record, subject)
    {
        return false;
    }
    if names_own_application(world, owner, record, subject) {
        return true;
    }
    let named = items(record, "subjects");
    if named.is_empty() {
        return world.text("ssf.defaultSubjects", "ALL").to_uppercase()
            == "ALL";
    }
    let holds = |one: &Json| {
        let key = subjects::subject_key(one);
        named.iter().any(|held| held["key"].as_str() == Some(&key))
    };
    if holds(subject) {
        return true;
    }
    subjects::is_complex(subject)
        && (subjects::complex_members(subject)
            .into_iter()
            .any(|name| subject[name].is_object() && holds(&subject[name]))
            || named
                .iter()
                .any(|one| complex_subjects_match(&one["subject"], subject)))
}
