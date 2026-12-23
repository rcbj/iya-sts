// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THIS SERVICE'S OWN RECEIVERS (`ssf/ssf_receivers.ts`): the console's, the
//! portal's and the reports application's streams, seeded in every realm;
//! what a push at one of their receive paths is answered; and the poll that
//! collects what waits on them.
//!
//! **THE COLLECTOR DOES NOT DIAL ITSELF.** Node's job polls `/ssf/poll` over
//! the loopback interface. Here it takes the same poll of the same stream in
//! this process, with the same batches and the same acknowledgements; the
//! endpoint is still the surfaces' alone (STS-SSF-0145).

use std::cell::RefCell;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_ssf::owner::Receiver;
use sts_ssf::received::ReceivedSet;
use sts_ssf::receivers::{
    self, ArrivalRefusal, Arrived, Delivery, Surface, SurfaceDesk,
    SurfaceRealm, SurfaceSession, SurfaceToken, Which, SURFACES,
};
use sts_ssf::register::StoreError;
use sts_ssf::risc::Risc;
use sts_ssf::streams::{self, Rules, StreamStore as _};
use sts_ssf::transmitters::Question;
use tokio::runtime::Handle;

use super::here::Here;
use super::stores::{make_room_when_kept, Object};

/// The shared secret the three surfaces' credentials are derived from.
const RECEIVER_SECRET: &str = "ssf-receiver";

/// `pollAll()`'s totals.
#[derive(Default)]
pub(super) struct Totals {
    pub streams: usize,
    pub requests: usize,
    pub received: usize,
    pub acknowledged: usize,
    pub refused: usize,
    pub failed: usize,
}

impl Totals {
    // A hot path, so it carries no span.
    pub fn add(&mut self, other: &Totals) {
        self.streams += other.streams;
        self.requests += other.requests;
        self.received += other.received;
        self.acknowledged += other.acknowledged;
        self.refused += other.refused;
        self.failed += other.failed;
    }
    // A hot path, so it carries no span.
    pub fn to_json(&self) -> Json {
        json!({
            "streams": self.streams, "requests": self.requests,
            "received": self.received, "acknowledged": self.acknowledged,
            "refused": self.refused, "failed": self.failed,
        })
    }
}

impl Here {
    // `endpointFor(surface)`.
    fn endpoint_of(&self, surface: &Surface) -> String {
        use sts_ssf::push::Network as _;
        format!(
            "{}{}{}",
            self.loopback_origin(),
            self.shared.deps.registry.current_prefix(),
            surface.receive_path
        )
    }

    /// `streamFor(surfaceId)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn stream_of(&self, surface: &Surface) -> Option<Object> {
        let here = realm::current_id();
        self.stream(&receivers::internal_stream_id(&here, surface))
    }

    /// The secrets a poll of an internal stream may be signed with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn receiver_secrets(&self) -> Vec<String> {
        let secrets = self.shared.deps.persistence.cluster_secrets();
        match secrets.text(RECEIVER_SECRET) {
            Ok(secret) => vec![secret],
            Err(e) => {
                tracing::error!("ssf: no receiver credential: {e}");
                Vec::new()
            }
        }
    }

    /// `seedStreams()`, in the ambient realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn seed_streams(&self) {
        let here = realm::current_id();
        if !receivers::enabled(self.world()) {
            tracing::info!(
                "ssf: the admin console, the user portal and the reports \
                 application were NOT registered as receivers in the \
                 \"{here}\" realm; {} is off.",
                if self.on("ssf.enabled") {
                    "ssf.internalReceivers"
                } else {
                    "ssf.enabled"
                }
            );
            return;
        }
        for surface in &SURFACES {
            self.sweep_strays(&here, surface);
            if self.stream_of(surface).is_some() {
                self.bring_up_to_date(surface);
            } else {
                self.seed(&here, surface);
            }
        }
    }

    // `sweepDuplicates(surface)`.
    fn sweep_strays(&self, here: &str, surface: &Surface) {
        let endpoint = self.endpoint_of(surface);
        let view = self.stores.streams.in_realm(here);
        let strays: Vec<String> = view
            .pick(|_, row| {
                row.as_object().is_some_and(|row| {
                    receivers::is_stray(here, surface, &endpoint, row)
                })
            })
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        if strays.is_empty() {
            return;
        }
        let keep = receivers::internal_stream_id(here, surface);
        for id in &strays {
            match self.remove_stream(id) {
                Ok(()) => tracing::warn!(
                    "ssf: removed {id} from the \"{here}\" realm: it is a \
                     copy of this service's own {} receiver that does not \
                     belong here. The surviving stream is {keep}.",
                    surface.label
                ),
                Err(e) => tracing::warn!("ssf: {id} was not removed: {e}"),
            }
        }
        self.audit(json!({
            "action": "ssf.stream.swept", "channel": "internal",
            "outcome": "success", "target": surface.id,
            "summary": format!(
                "Removed {} duplicate {} receiver stream(s) in the \"{here}\" \
                 realm", strays.len(), surface.label),
            "detail": { "kept": keep, "removed": strays },
        }));
    }

    fn seed(&self, here: &str, surface: &Surface) {
        let (asker, asked) = receivers::seed(here, surface);
        let owner = Receiver {
            principal: "internal".to_string(),
            internal: true,
            app: None,
        };
        let issuer = self.issuer(None);
        let endpoints = self.endpoints();
        let rules = Rules {
            world: self.world(),
            reach: self,
            endpoints: &endpoints,
            issuer: &issuer,
            owner: &owner,
        };
        let mut why = String::new();
        let kept = self.stores.create("internal", &mut |held| {
            match streams::create_stream(rules, &asker, &asked, held) {
                Ok(mut record) => {
                    let said = "This is one of this service's own two \
                                receivers. It was seeded at startup and is \
                                an ORDINARY stream: pause it, narrow it or \
                                delete it and it stays that way until a \
                                restart.";
                    streams::note(self.world(), &mut record, "created", said);
                    Some(record)
                }
                Err(no) => {
                    why = no.errors.join(" ");
                    None
                }
            }
        });
        if let Err(e) = kept {
            why = e.to_string();
        }
        if why.is_empty() {
            return;
        }
        tracing::warn!(
            "ssf: the {} was not registered as a receiver in the \"{here}\" \
             realm: {why} Nothing else is affected; that surface answers \
             exactly as it did, with an empty {}.",
            surface.label,
            surface.inbox_path
        );
        self.audit(json!({
            "action": "service.failure", "channel": "internal",
            "outcome": "error", "errorCode": codes::STS_SSF_0072.as_str(),
            "target": surface.id,
            "summary": format!(
                "The {} could not be registered as a Shared Signals receiver \
                 in the \"{here}\" realm", surface.label),
            "detail": { "why": why },
        }));
    }

    // `moveToPoll()` and `askForAnnouncements()`, of a stream a store
    // carried over.
    fn bring_up_to_date(&self, surface: &Surface) {
        let here = realm::current_id();
        let id = receivers::internal_stream_id(&here, surface);
        let endpoint = self.endpoint_of(surface);
        let world = self.world();
        let moved = streams::change(self.stores.as_ref(), &id, |unit| {
            let Some(record) = unit.record.as_mut() else {
                return false;
            };
            let moved =
                receivers::move_to_poll(world, surface, &endpoint, record);
            let asks = receivers::ask_for_announcements(world, surface, record);
            tracing::debug!(moved, asks, "ssf: a seeded stream looked at");
            moved
        });
        match moved {
            Ok(true) => self.audit(json!({
                "action": "ssf.stream.delivery", "channel": "internal",
                "outcome": "success", "target": id,
                "summary": format!(
                    "The {}'s receiver stream in the \"{here}\" realm moved \
                     from push to poll delivery", surface.label),
            })),
            Ok(false) => {}
            Err(e) => tracing::warn!("ssf: {id} was not changed: {e}"),
        }
    }

    /// `accept(surfaceId, req)`: a push at a surface's receive endpoint.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn accept_push(
        &self,
        runtime: &Handle,
        surface_id: &str,
        sent: &Pushed<'_>,
    ) -> Result<(), ArrivalRefusal> {
        let here = realm::current_id();
        let record = receivers::surface_of(surface_id)
            .and_then(|surface| self.stream_of(surface));
        let (surface, token) = receivers::admit_push(
            self.world(),
            &here,
            surface_id,
            record.as_ref(),
            sent.authorization,
            sent.body,
        )?;
        let how = Delivery {
            via: "push",
            content_type: sent.content_type.to_string(),
        };
        let taken = self.take(
            runtime,
            surface,
            &record.unwrap_or_default(),
            token,
            how,
        );
        match taken {
            Ok(Arrived { refusal, .. }) => refusal.map_or(Ok(()), Err),
            Err(why) => {
                tracing::error!("{}ssf: {why}", tag(codes::STS_SSF_0111));
                Err(ArrivalRefusal {
                    code: codes::STS_SSF_0111,
                    status: 500,
                    err: "invalid_request",
                    description: "It could not be recorded. Send it again."
                        .to_string(),
                })
            }
        }
    }

    // `take()`: a signature is checked, so on a crypto thread, once for each
    // SET wherever copies of it arrive.
    fn take(
        &self,
        runtime: &Handle,
        surface: &'static Surface,
        record: &Object,
        token: String,
        how: Delivery,
    ) -> Result<Arrived, String> {
        let jti = ReceivedSet::read(&token).jti();
        let turn = if jti.is_empty() {
            None
        } else {
            let key = format!("{}|{jti}", surface.id);
            self.claim_set(runtime, "ssf.own-set", &self.stores.inbox, &key)?
        };
        let (me, record) = (self.clone(), record.clone());
        let work = self.shared.deps.threads.crypto.run(move || {
            let desk = SurfaceDesk {
                world: me.world(),
                realm: &me,
                keys: &me,
                realm_id: &realm::current_id(),
                surface,
                mode: me.signal_mode(),
            };
            receivers::take(&desk, &record, &token, &how)
        });
        let taken = match runtime.block_on(work) {
            Ok(taken) => taken.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        let took = matches!(&taken, Ok(Arrived { refusal: None, .. }));
        self.turn_over(runtime, turn, took);
        taken
    }

    /// One realm of `pollAll()`: each surface's stream collected, acted on
    /// and acknowledged. A surface that failed is `Err` with why.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn poll_own(
        &self,
        runtime: &Handle,
    ) -> Vec<(&'static Surface, Result<Totals, String>)> {
        SURFACES
            .iter()
            .filter_map(|surface| {
                self.stream_of(surface)?;
                self.bring_up_to_date(surface);
                let record = self.stream_of(surface)?;
                if record["delivery"]["method"] != json!(streams::DELIVERY_POLL)
                {
                    return None;
                }
                let id = record["stream_id"].as_str().unwrap_or("");
                let waiting = self.stores.waiting_on(id);
                let done = if waiting == 0 {
                    Ok(Totals::default())
                } else {
                    self.poll_surface(runtime, surface, &record, waiting)
                };
                Some((surface, done))
            })
            .collect()
    }

    // `pollSurface()`: the last round only acknowledges.
    fn poll_surface(
        &self,
        runtime: &Handle,
        surface: &'static Surface,
        record: &Object,
        waiting: usize,
    ) -> Result<Totals, String> {
        let id = record["stream_id"].as_str().unwrap_or("").to_string();
        let owner = self.owner_of(record)?;
        let batch = self.number("ssf.pollMaxEvents").max(1);
        let rounds = waiting.div_ceil(usize::try_from(batch).unwrap_or(1)) + 1;
        let mut out = Totals {
            streams: 1,
            ..Totals::default()
        };
        let mut acks: Vec<String> = Vec::new();
        let mut errors = Object::new();
        for round in 0..=rounds {
            let last = round == rounds;
            let mut asked = json!({
                "returnImmediately": true, "stream_id": id,
                "maxEvents": if last { 0 } else { batch },
            });
            out.acknowledged += acks.len();
            if !acks.is_empty() {
                asked["ack"] = json!(std::mem::take(&mut acks));
            }
            if !errors.is_empty() {
                asked["setErrs"] = Json::Object(std::mem::take(&mut errors));
            }
            let answer = streams::change(self.stores.as_ref(), &id, |unit| {
                sts_ssf::queue::poll(self.world(), &owner, unit, &asked)
            })
            .map_err(|e| e.to_string())?;
            out.requests += 1;
            for (jti, token) in &answer.sets {
                out.received += 1;
                let how = Delivery {
                    via: "poll",
                    content_type: "application/json".to_string(),
                };
                let token = token.as_str().unwrap_or("").trim().to_string();
                let record = record.clone();
                let taken = self.item(
                    runtime,
                    "ssf.own-set",
                    Result::is_ok,
                    move |here, rt| here.take(rt, surface, &record, token, how),
                )??;
                match taken.refusal {
                    None => acks.push(jti.clone()),
                    Some(no) => {
                        out.refused += 1;
                        errors.insert(
                            jti.clone(),
                            json!({ "err": no.err,
                                    "description": no.description }),
                        );
                    }
                }
            }
            let settled = acks.is_empty() && errors.is_empty();
            if last || (!answer.more_available && settled) {
                break;
            }
        }
        Ok(out)
    }
}

/// A push as it arrived.
pub(super) struct Pushed<'a> {
    pub authorization: &'a str,
    pub content_type: &'a str,
    pub body: &'a str,
}

impl SurfaceRealm for Here {
    fn arrival(
        &self,
        key: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Result<(), StoreError> {
        self.stores.row(&self.stores.inbox, key, work);
        Ok(())
    }
    fn keep_arrivals(
        &self,
        surface: &str,
        keep: usize,
    ) -> Result<(), StoreError> {
        let under = format!("{surface}|");
        make_room_when_kept(&self.stores.inbox, move |view| {
            keep_newest(view, keep, |key| key.starts_with(&under));
        });
        Ok(())
    }
    fn put_announcement(
        &self,
        key: &str,
        row: Object,
    ) -> Result<(), StoreError> {
        self.stores.announcements.set(key, Json::Object(row));
        Ok(())
    }
    fn permitted(&self, asked: &Question) -> Result<Vec<String>, StoreError> {
        self.reactions_to(asked)
    }
    fn own_act(&self, subject: &Json, txn: &str) -> Result<bool, StoreError> {
        let mut rows = self.stores.risc_rows();
        Ok(Risc::new(self.world(), &mut rows).own_act(subject, txn))
    }
    fn is_disabled(&self, username: &str) -> Result<bool, StoreError> {
        Ok(self.shared.deps.credentials.account_disabled(username))
    }
    fn people_by_mail(&self, mail: &str) -> Result<Vec<String>, StoreError> {
        Ok(self.people_with_mail(mail))
    }
    // The three are static applications: each holds a token of its own
    // client and no relying-party session here, so there is none to end.
    fn end_sessions(
        &self,
        _: &Surface,
        _: &str,
        _: Which<'_, SurfaceSession>,
    ) -> Result<usize, StoreError> {
        Ok(0)
    }
    fn revoke_tokens(
        &self,
        surface: &Surface,
        keys: &[String],
        why: &str,
        which: Which<'_, SurfaceToken>,
    ) -> Result<usize, StoreError> {
        let register = &self.shared.deps.oauth.tokens.register;
        let which = RefCell::new(which);
        let failed = RefCell::new(None);
        let named = |row: &Json| {
            let text = |name: &str| row[name].as_str().unwrap_or("");
            if text("client_id") != surface.audience {
                return false;
            }
            // What the register would file it under (`tokenKeysOf()`).
            let (user, sub) = (text("username"), text("sub"));
            let filed = keys.iter().any(|key| {
                key.strip_prefix("u:")
                    .is_some_and(|k| !user.is_empty() && k == user)
                    || key
                        .strip_prefix("s:")
                        .is_some_and(|k| !sub.is_empty() && k == sub)
            });
            if !filed {
                return false;
            }
            let token = SurfaceToken {
                username: user.to_string(),
                sub: sub.to_string(),
                session_id: text("sessionId").to_string(),
                issued_at_ms: row["issuedAt"].as_f64().unwrap_or(0.0),
            };
            let mut which = which.borrow_mut();
            (*which)(&token).unwrap_or_else(|e| {
                *failed.borrow_mut() = Some(e);
                false
            })
        };
        let now = chrono::Utc::now().timestamp_millis();
        let act = sts_oauth::grant_signals::Act::by("policy");
        let gone =
            register.revoke_where(&realm::current_id(), &named, why, act, now);
        match failed.into_inner() {
            Some(e) => Err(e),
            None => Ok(gone),
        }
    }
}

impl Here {
    /// The signal-response policy, asked. A policy that cannot be asked
    /// permits nothing, which it says itself.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reactions_to(
        &self,
        asked: &Question,
    ) -> Result<Vec<String>, StoreError> {
        let event = json!({
            "event": asked.event, "family": asked.family,
            "surface": asked.surface, "level": asked.level,
            "kind": asked.kind,
        });
        let found = self
            .shared
            .access
            .on_signal(&event)
            .map_err(|fault| StoreError(fault.0))?;
        Ok(found.reactions.iter().map(|r| r.to_string()).collect())
    }
}

/// Deletes the oldest of the rows `mine` names beyond `keep`, by their `at`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn keep_newest(
    view: &sts_core::realm_store::RealmView<Json>,
    keep: usize,
    mine: impl Fn(&str) -> bool,
) {
    let mut all: Vec<(String, String)> = view
        .pick(|key, _| mine(key))
        .into_iter()
        .map(|(key, row)| (row["at"].as_str().unwrap_or("").to_string(), key))
        .collect();
    if all.len() <= keep {
        return;
    }
    all.sort();
    let over = all.len() - keep;
    for (_, key) in all.into_iter().take(over) {
        view.delete(&key);
    }
}
