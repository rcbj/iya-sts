// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO AN APPLICATION'S STREAM IS ABOUT (`application_sessions.ts`): the
//! people with a session on it, a grant to it, or one that ended a moment
//! ago. An event about anybody else is not put on its stream
//! (`ssf.applicationStreamScope`).
//!
//! **What cannot be read is withheld** (`STS-SSF-0165`): an application is
//! told of a person only where it is known to have one of theirs.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::js::{self, Object};

use crate::owner::{is_internal, Receivers};
use crate::ports::World;
use crate::register::StoreError;
use crate::text::{as_object, count, field, items};

/// How long an ended session still counts.
pub const ENDED_GRACE_MS: i64 = 120 * 1000;
/// How many ended sessions a realm keeps.
pub const MAX_ENDED: usize = 5000;

/// The formats that name one person.
const PERSON_FORMATS: [&str; 4] =
    ["iss_sub", "email", "phone_number", "account"];

/// A sign-on session, as far as this asks: who it is of, and the members
/// that name the parties it signed in to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HeldSession {
    pub id: String,
    pub username: String,
    pub subject_id: String,
    /// The one of several accounts the browser is on (`chosen`).
    pub chosen: bool,
    /// Milliseconds; 0 for no end.
    pub expires_ms: f64,
    /// The session row, for its parties.
    pub row: Object,
}

/// What the realm knows of who is signed in where. Every method reads in
/// the operation this is called in.
pub trait SessionsHeld: Send + Sync {
    /// `authn.sessionsHeldUnder(username, subjectId)`.
    fn held_under(
        &self,
        username: &str,
        subject_id: &str,
    ) -> Result<Vec<HeldSession>, StoreError>;
    /// `authn.sessionById(id)`.
    fn by_id(&self, id: &str) -> Result<Option<HeldSession>, StoreError>;
    /// The client identifier of a GNAP grant, by its id or by the `jti` of
    /// a token of it.
    fn grant_client(
        &self,
        by: GrantBy<'_>,
    ) -> Result<Option<String>, StoreError>;
    /// Whether a live grant is approved to this client by this person.
    fn has_live_grant(
        &self,
        client: &str,
        username: &str,
    ) -> Result<bool, StoreError>;
    /// `risc.accountIdOf(subject)`, or ''.
    fn account_of(&self, subject: &Json) -> Result<String, StoreError>;
    /// The one person with this address, or ''.
    fn person_by_mail(&self, mail: &str) -> Result<String, StoreError>;

    /// `ssf_application_sessions.ended`, by session id.
    fn ended(&self, id: &str) -> Result<Option<Object>, StoreError>;
    /// The rows [`person_keys`] files a person under.
    fn ended_under(&self, key: &str) -> Result<Vec<Object>, StoreError>;
    /// One row, read and written as one atomic operation.
    fn change_ended(
        &self,
        id: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Result<(), StoreError>;
    /// The oldest rows beyond this many go.
    fn keep_ended(&self, keep: usize) -> Result<(), StoreError>;
}

/// How a session id names a GNAP grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantBy<'a> {
    Id(&'a str),
    TokenJti(&'a str),
}

/// Whether applications' streams are scoped to their sessions.
#[tracing::instrument(level = "debug", skip_all)]
pub fn enabled(world: World<'_>) -> bool {
    world.text("ssf.applicationStreamScope", "active-sessions") != "all"
}

/// `partiesOf(session)`: every application a session signed in to.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parties_of(row: &Object) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |name: String| {
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    };
    for member in [
        "oidcClients",
        "saml2ServiceProviders",
        "saml11RelyingParties",
        "wsfedRealms",
    ] {
        if let Some(Json::Object(list)) = row.get(member) {
            list.keys().cloned().for_each(&mut add);
        }
    }
    if let Some(Json::Object(list)) = row.get("saml11RelyingParties") {
        for one in list.values() {
            add(js::string_or(one.get("providerId"), ""));
        }
    }
    out
}

/// `personKeysOf(row)`: what an ended session is found again under.
// A hot path of every scoped event: no span.
pub fn person_keys(username: &str, subject_id: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !username.is_empty() {
        out.push(format!("u:{}", username.to_lowercase()));
    }
    if !subject_id.is_empty() {
        out.push(format!("s:{subject_id}"));
    }
    out
}

/// `noteEnded(session)`: remembers the parties of a session that ends, so
/// that the event saying so still reaches them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn note_ended(
    world: World<'_>,
    held: &dyn SessionsHeld,
    session: &HeldSession,
) -> Result<(), StoreError> {
    if session.id.is_empty() {
        return Ok(());
    }
    let now = world.clock.now_ms();
    let mut wrote = false;
    held.change_ended(&session.id, &mut |row| {
        let mut parties = parties_of(&session.row);
        wrote = !parties.is_empty() || row.is_some();
        if !wrote {
            return;
        }
        let before = row.as_ref().map(|row| items(row, "parties").to_vec());
        for one in before.unwrap_or_default().iter().map(js::string) {
            if !parties.contains(&one) {
                parties.push(one);
            }
        }
        *row = Some(as_object(json!({
            "username": session.username,
            "subjectId": session.subject_id,
            "parties": parties,
            "endedAt": now,
        })));
    })?;
    if wrote {
        held.keep_ended(MAX_ENDED)?;
    }
    Ok(())
}

/// The application a stream is scoped to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopedApp {
    pub identifier: String,
    pub names: Vec<String>,
    pub gnap_client: bool,
    pub resource_server: bool,
}

impl ScopedApp {
    fn is_among(&self, parties: &[String]) -> bool {
        parties.iter().any(|one| self.names.contains(one))
    }
}

/// `applicationOf(record)`: `None` for this service's own streams, a
/// person's, and one no registered application made.
#[tracing::instrument(level = "debug", skip_all)]
pub fn application_of(
    receivers: &dyn Receivers,
    record: &Object,
) -> Result<Option<ScopedApp>, StoreError> {
    let by = js::string_or(record.get("createdBy"), "");
    let persons = js::truthy_opt(record.get("ownerPerson")) || is_uuid(&by);
    if is_internal(record) || persons || by.is_empty() {
        return Ok(None);
    }
    let Some(owner) = receivers.application(&by)? else {
        return Ok(None);
    };
    let mut names = vec![by.clone()];
    for one in std::iter::once(&owner.identifier).chain(&owner.names) {
        if !one.is_empty() && !names.contains(one) {
            names.push(one.clone());
        }
    }
    let is = |kind: &str| owner.kinds.iter().any(|one| one == kind);
    Ok(Some(ScopedApp {
        gnap_client: is("gnap-client"),
        resource_server: is("gnap-resource-server"),
        identifier: if owner.identifier.is_empty() {
            by
        } else {
            owner.identifier.clone()
        },
        names,
    }))
}

fn is_uuid(text: &str) -> bool {
    text.get(..9)
        .is_some_and(|head| head.eq_ignore_ascii_case("urn:uuid:"))
}

/// The person a subject names; both '' for one nobody here is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Named {
    pub username: String,
    pub subject_id: String,
}

impl Named {
    fn is_nobody(&self) -> bool {
        self.username.is_empty() && self.subject_id.is_empty()
    }
}

/// `personOf(subject)`: `None` for a subject that is of no person's kind.
#[tracing::instrument(level = "debug", skip_all)]
pub fn person_of(
    world: World<'_>,
    held: &dyn SessionsHeld,
    subject: &Json,
) -> Result<Option<Named>, StoreError> {
    let Some(given) = subject.as_object() else {
        return Ok(None);
    };
    match given.get("format").and_then(Json::as_str) {
        Some("complex") => {
            let user = given.get("user").unwrap_or(&Json::Null);
            return person_of(world, held, user);
        }
        Some("aliases") => {
            let mut first = None;
            for one in items(given, "identifiers") {
                let found = person_of(world, held, one)?;
                if found.as_ref().is_some_and(|one| !one.is_nobody()) {
                    return Ok(found);
                }
                first = first.or(found);
            }
            return Ok(first);
        }
        _ => {}
    }
    let text = |name: &str| js::string_or(given.get(name), "");
    let format = match text("format") {
        one if one.is_empty() => text("subject_type"),
        one => one,
    };
    if !PERSON_FORMATS.contains(&format.as_str()) {
        return Ok(None);
    }
    let subject_of = |username: &str| match username {
        "" => String::new(),
        name => world.people.subject_for_name(name),
    };
    if format == "iss_sub" {
        let sub = text("sub");
        let username = match sub.as_str() {
            "" => String::new(),
            sub => world.people.name_for_subject(sub),
        };
        let subject_id = if is_uuid(&sub) {
            sub
        } else {
            subject_of(&username)
        };
        return Ok(Some(Named {
            username,
            subject_id,
        }));
    }
    let mut username = held.account_of(subject)?;
    if username.is_empty() && format == "email" && !text("email").is_empty() {
        username = held.person_by_mail(&text("email"))?;
    }
    Ok(Some(Named {
        subject_id: subject_of(&username),
        username,
    }))
}

/// Whether a stream may be told of a subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// This rule says nothing of it: scoping is off, the stream is no
    /// application's, or the subject is no person.
    NotScoped,
    In,
    Out,
}

/// `scope(record, subject)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn scope(
    world: World<'_>,
    receivers: &dyn Receivers,
    held: &dyn SessionsHeld,
    record: &Object,
    subject: Option<&Json>,
) -> Scope {
    let Some(subject) = subject.filter(|one| js::truthy(one)) else {
        return Scope::NotScoped;
    };
    if !enabled(world) {
        return Scope::NotScoped;
    }
    match decide(world, receivers, held, record, subject) {
        Ok(answer) => answer,
        Err(why) => {
            tracing::warn!(
                "{}ssf: whether a person has a session on {} could not be \
                 decided ({why}); the event is withheld from its stream.",
                tag(codes::STS_SSF_0165),
                field(record, "createdBy")
            );
            Scope::Out
        }
    }
}

fn decide(
    world: World<'_>,
    receivers: &dyn Receivers,
    held: &dyn SessionsHeld,
    record: &Object,
    subject: &Json,
) -> Result<Scope, StoreError> {
    let app = application_of(receivers, record)?;
    let Some(app) = app.filter(|app| !app.resource_server) else {
        return Ok(Scope::NotScoped);
    };
    let Some(person) = person_of(world, held, subject)? else {
        return Ok(Scope::NotScoped);
    };
    let now = world.clock.now_ms();
    let session = &subject["session"];
    let opaque = subject["format"].as_str() == Some("complex")
        && session["format"].as_str() == Some("opaque");
    let session_id = if opaque {
        js::string_or(session.get("id"), "")
    } else {
        String::new()
    };
    let told = (!session_id.is_empty()
        && names_application(held, &session_id, &app, now)?)
        || (!person.is_nobody() && has_one(held, &app, &person, now)?);
    Ok(if told { Scope::In } else { Scope::Out })
}

/// `sessionNamesApplication(sessionId, app)`.
fn names_application(
    held: &dyn SessionsHeld,
    id: &str,
    app: &ScopedApp,
    now: i64,
) -> Result<bool, StoreError> {
    let grant = match (id.strip_prefix("gnap-grant:"), id) {
        (Some(id), _) => Some(GrantBy::Id(id)),
        (None, id) => id.strip_prefix("gnap-token:").map(GrantBy::TokenJti),
    };
    let named = |by: &GrantBy<'_>| match by {
        GrantBy::Id(id) | GrantBy::TokenJti(id) => !id.is_empty(),
    };
    if let Some(by) = grant.filter(named) {
        let client = held.grant_client(by)?;
        return Ok(client.is_some_and(|one| app.names.contains(&one)));
    }
    let live = held.by_id(id)?.filter(|one| one.chosen);
    if live.is_some_and(|one| app.is_among(&parties_of(&one.row))) {
        return Ok(true);
    }
    Ok(held.ended(id)?.is_some_and(|row| {
        still_counts(&row, now) && app.is_among(&parties_in(&row))
    }))
}

/// A live session on it, a live grant to it, or one that just ended.
fn has_one(
    held: &dyn SessionsHeld,
    app: &ScopedApp,
    person: &Named,
    now: i64,
) -> Result<bool, StoreError> {
    let Named {
        username,
        subject_id,
    } = person;
    let live = held.held_under(username, subject_id)?;
    let on_it = live
        .iter()
        .filter(|one| one.chosen)
        .filter(|one| !(one.expires_ms > 0.0 && one.expires_ms <= now as f64))
        .any(|one| app.is_among(&parties_of(&one.row)));
    if on_it {
        return Ok(true);
    }
    if app.gnap_client
        && !username.is_empty()
        && held.has_live_grant(&app.identifier, username)?
    {
        return Ok(true);
    }
    for key in person_keys(username, subject_id) {
        let rows = held.ended_under(&key)?;
        let just = rows.iter().any(|row| {
            still_counts(row, now) && app.is_among(&parties_in(row))
        });
        if just {
            return Ok(true);
        }
    }
    Ok(false)
}

fn parties_in(row: &Object) -> Vec<String> {
    items(row, "parties").iter().map(js::string).collect()
}

fn still_counts(row: &Object, now: i64) -> bool {
    count(row, "endedAt") + ENDED_GRACE_MS as f64 > now as f64
}
