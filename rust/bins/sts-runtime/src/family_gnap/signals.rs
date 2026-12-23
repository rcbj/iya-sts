// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GNAP AND SHARED SIGNALS (`gnap/gnap_signals.ts`): a grant or a token that
//! ended is CAEP's `session-revoked`, a grant modified onto other access its
//! `token-claims-change`; and a stream a GNAP application owns hears only of
//! the people who approved it, or of the tokens it is the audience of.
//!
//! The session an event names is the grant's or the token's, prefixed, so it
//! is never taken for a sign-on session's. The two families hold each other
//! through [`super::Seam`]: this one says what happened, and the other
//! builds, signs and sends it once the operation is kept.

use serde_json::{json, Value as Json};
use sts_core::realm::{self, RealmRegistry};
use sts_gnap::js;
use sts_gnap::revocation;
use sts_gnap::service::{Service as _, Signal};
use sts_gnap::store::{grant_key, Table};
use tokio::runtime::Handle;

use super::service::World;
use super::Seam;

const GRANT: &str = "gnap-grant:";
const TOKEN: &str = "gnap-token:";

/// A CAEP event of a protocol's (`emitProtocolEvent()`).
#[derive(Clone, Debug)]
pub struct ProtocolEvent {
    /// The realm's address as the request reached it, for the issuer.
    pub base: Option<String>,
    /// Without CAEP's prefix.
    pub kind: &'static str,
    /// Whom it is about; empty for a client that acted for itself.
    pub username: String,
    pub session: String,
    pub values: Json,
    pub reason: String,
    pub entity: String,
}

/// Who sends one.
pub type Transmitter = Box<dyn Fn(&Handle, ProtocolEvent) + Send + Sync>;

fn owner_in(grant: &Json) -> String {
    js::or_empty(grant["ro"].get("username"))
}

/// The event a signal is, or `None` where it is sent to nobody.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn event_of(
    signal: &Signal<'_>,
    base: Option<String>,
) -> Option<ProtocolEvent> {
    let ended =
        |username: String, session: String, reason: String| ProtocolEvent {
            base: base.clone(),
            kind: "session-revoked",
            username,
            session,
            values: json!({}),
            reason,
            entity: "system".to_string(),
        };
    let of = |grant: &Json| format!("{GRANT}{}", js::or_empty(grant.get("id")));
    match signal {
        Signal::Approver { .. } => None,
        Signal::Revoked { grant, why, by } => {
            let mut event = ended(owner_in(grant), of(grant), why.clone());
            if let Some(by) = by.filter(|by| !by.is_empty()) {
                event.entity = by.to_string();
            }
            Some(event)
        }
        Signal::TokenRevoked { record, grant } => {
            let mut username = js::or_empty(record.get("username"));
            if username.is_empty() {
                username = grant.map(owner_in).unwrap_or_default();
            }
            let session = format!("{TOKEN}{}", js::or_empty(record.get("jti")));
            let why = "A GNAP access token was revoked by its client instance.";
            Some(ended(username, session, why.to_string()))
        }
        // What THEY granted: with nobody behind the grant there is nobody
        // to tell it of.
        Signal::Modified { grant, rights } => {
            let username = owner_in(grant);
            let why = "A GNAP grant was modified onto different access.";
            (!username.is_empty()).then(|| ProtocolEvent {
                kind: "token-claims-change",
                values: json!({ "claims": { "access": rights } }),
                ..ended(username, of(grant), why.to_string())
            })
        }
    }
}

// `namesOnlyItself()`: about this application, and about no person.
fn names_only_itself(subject: &Json, identifier: &str) -> bool {
    !identifier.is_empty()
        && !js::truthy(&subject["user"])
        && sts_ssf::subjects::application_id_of(subject) == identifier
}

fn audienced_to(record: &Json, identifier: &str, names: &[String]) -> bool {
    let has =
        |member: &str, wanted: &dyn Fn(&str) -> bool| match &record[member] {
            Json::Array(all) => all.iter().filter_map(Json::as_str).any(wanted),
            Json::String(one) => wanted(one),
            _ => false,
        };
    has("rsIdentifiers", &|one| one == identifier)
        || has("aud", &|one| names.iter().any(|name| name == one))
}

impl World {
    // `rsCovers()`: a token this resource server is an audience of, or a
    // grant with one.
    fn rs_covers(
        &self,
        app: &sts_gnap::application::Application,
        subject: &Json,
    ) -> bool {
        let id = match subject["format"].as_str() {
            Some("complex") => js::or_empty(subject["session"].get("id")),
            _ => return false,
        };
        let mut names = vec![app.identifier.clone()];
        names.extend(values(app.fields.get("gnapResourceServerUri")));
        let stores = &self.parts.stores;
        let covers = |jti: &str| {
            stores
                .row(Table::Tokens, jti)
                .is_some_and(|row| audienced_to(&row, &app.identifier, &names))
        };
        if let Some(jti) = id.strip_prefix(TOKEN) {
            return covers(jti);
        }
        let grant = id
            .strip_prefix(GRANT)
            .and_then(|id| stores.row(Table::Grants, id));
        grant.is_some_and(|grant| {
            let tokens = grant["tokens"].as_array().into_iter().flatten();
            tokens.filter_map(Json::as_str).any(covers)
        })
    }

    // `approvedBy()`: in this register, or by a consent that is remembered.
    fn approved_by(&self, identifier: &str, username: &str) -> bool {
        let name = username.to_lowercase();
        !name.is_empty()
            && (self.parts.stores.has_approver(identifier, &name)
                || self
                    .consents(username, identifier)
                    .iter()
                    .any(|scope| scope.starts_with("gnap:")))
    }

    /// `scope()`: whether a stream of this application's covers a subject;
    /// `None` where GNAP has nothing to say of the stream. `person` is the
    /// one the subject names, or ''.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn stream_covers(
        &self,
        owner: &str,
        subject: &Json,
        person: &str,
    ) -> Option<bool> {
        if !self.on("gnap.scopedSignals") || owner.is_empty() {
            return None;
        }
        let app = self.application(owner)?;
        let is = |kind: &str| app.kinds.iter().any(|one| one == kind);
        let (client, server) = (is("gnap-client"), is("gnap-resource-server"));
        let scoped = values(app.fields.get("gnapScopedSignals"));
        let off = scoped
            .first()
            .is_some_and(|one| one.eq_ignore_ascii_case("false"));
        if off || !(client || server) {
            return None;
        }
        if names_only_itself(subject, &app.identifier) {
            return Some(true);
        }
        // An entry that is both takes what either rule covers.
        let web = client && !values(app.fields.get("gnapFinishUri")).is_empty();
        let mut said = None;
        if web {
            said = Some(self.approved_by(&app.identifier, person));
        }
        if server {
            let covered = self.rs_covers(&app, subject);
            said = Some(covered || said == Some(true));
        }
        said
    }
}

// The values of an attribute, one or several.
fn values(held: Option<&Json>) -> Vec<String> {
    match held {
        Some(Json::Array(all)) => all.iter().map(js::string).collect(),
        Some(one) if js::truthy(one) => vec![js::string(one)],
        _ => Vec::new(),
    }
}

impl Seam {
    /// Shared Signals says how an event of this family's is sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn transmit_through(&self, send: Transmitter) {
        if self.transmitter.set(send).is_err() {
            tracing::debug!("gnap: a transmitter was named already.");
        }
    }

    /// [`World::stream_covers`], asked by Shared Signals.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stream_covers(
        &self,
        owner: &str,
        subject: &Json,
        person: &str,
    ) -> Option<bool> {
        self.family()?
            .apart(|world, _| world.stream_covers(owner, subject, person))?
    }

    /// The client of a grant, by its id or by the `jti` of a token of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn client_of(&self, grant: Option<&str>, jti: &str) -> Option<String> {
        self.family()?.apart(|world, _| {
            let stores = &world.parts.stores;
            let id = match grant {
                Some(id) => id.to_string(),
                None => {
                    js::or_empty(stores.row(Table::Tokens, jti)?.get("grantId"))
                }
            };
            let held = stores.row(Table::Grants, &id)?;
            let client = js::or_empty(held["client"].get("identifier"));
            (!client.is_empty()).then_some(client)
        })?
    }

    /// Whether a live grant to this client is this person's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn has_live_grant(&self, client: &str, username: &str) -> bool {
        let live = self.family().and_then(|family| {
            family.apart(|world, _| {
                let stores = &world.parts.stores;
                stores
                    .grants_approved(&grant_key(client, username))
                    .iter()
                    .filter_map(|id| stores.row(Table::Grants, id))
                    .any(|grant| revocation::is_live(&grant))
            })
        });
        live.unwrap_or(false)
    }

    /// `forgetApprover()`: a person who was deleted approved nothing, so
    /// that nobody made again under the name is taken for them.
    #[tracing::instrument(level = "debug", skip_all)]
    fn forget_approver(&self, username: &str) {
        let done = self.family().and_then(|family| {
            family.apart(|world, _| {
                world.parts.stores.forget_approver(&username.to_lowercase());
            })
        });
        if done.is_none() {
            tracing::debug!("gnap: no approver was held.");
        }
    }

    /// The same for everybody an act on the directory deleted, each in
    /// their realm, once the act is kept. Every door that deletes a person
    /// comes here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn forget_people(
        &self,
        realms: &RealmRegistry,
        gone: &[(String, String)],
    ) {
        for (id, name) in gone {
            // A realm that went took its register with it.
            if let Some(one) = realms.get(id) {
                realm::run_sync(one, || self.forget_approver(name));
            }
        }
    }
}
