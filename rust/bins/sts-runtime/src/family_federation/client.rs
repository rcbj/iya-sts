// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HOW THIS SERVICE FINDS A PARTNER AND BECOMES ITS CLIENT: the WebFinger
//! page, a sign-in the partner starts (`initiateLoginEndpoint()`), and the
//! registration (`ensureRegistered()`).
//!
//! **A CLIENT IS REGISTERED ONCE**: a row says that it is being done, and
//! another request that needs it waits for that one. Two nodes that did not
//! see each other's row are told apart by a claim when the client is
//! written, and the second's is deleted at the partner. The call is made
//! with nothing held, not even that claim (`remote_intents.rs`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_core::time::{iso_now, now_ms_f64};
use sts_core::unit;
use sts_federation::record::Record;
use sts_federation::register::How;
use sts_federation::relying::client::{self, Registered};
use sts_federation::relying::fapi::{self, Profile};
use sts_federation::relying::flow::Flow;
use sts_federation::relying::{Refused, Said};
use sts_federation::{register, rules, surface};
use sts_registers::js;
use sts_registers::people::encode_uri_component;
use tokio::runtime::Handle;

use super::dial::Dial;
use super::keys::NotDone;
use super::ports::{relationship, Rules};
use super::{failed, Federation, Step, Turn, Turns};
use crate::let_go::while_nothing_is_held;
use crate::remote_intents::{Act, NotSettled, Recovered, Told};

const FOUND: &str = "webfinger";
const CLAIM: &str = "federation_sp.registration";
/// `REGISTRATION_INTENT`.
const REGISTRATION: &str = "federation.registration";
/// What a registration is made from: a relationship that says something else
/// by the time the partner has answered does not take the client.
const RELIED_ON: [&str; 7] = [
    "fedRole",
    "fedProtocol",
    "fedPeer",
    "fedDiscovery",
    "fedRegister",
    "fedClientId",
    "fedRegisteredIssuer",
];

/// Why there is no client.
enum NotMade {
    /// Another request is at it.
    Busy,
    Done(NotDone),
}

fn said(key: &'static str) -> Said {
    Said::Message(key, Vec::new())
}

fn told(key: &'static str, params: &[(&'static str, &str)]) -> Said {
    let params = params.iter().map(|(name, value)| (*name, json!(value)));
    Said::Message(key, params.collect())
}

fn no(code: ErrorCode, why: impl Into<String>) -> NotDone {
    NotDone {
        code,
        why: why.into(),
    }
}

/// What a sign-in the partner started asked for.
#[derive(Default)]
pub(super) struct Initiated {
    pub return_to: String,
    pub login_hint: String,
}

impl Turn<'_> {
    // The relationship of an address only an OpenID Connect partner has.
    fn openid_partner(&mut self) -> Result<Record, Box<Response>> {
        self.surface = true;
        if !self.fed.enabled() {
            return Err(Box::new(self.not_here(json!({ "kind": "off" }))));
        }
        let id = self.arrived.last_segment();
        let found = relationship(&self.fed.shared, &id)
            .filter(|one| one.is_relying() && one.protocol() == "oidc");
        let Some(record) = found else {
            let view = json!({ "kind": "noRelationship", "id": id });
            return Err(Box::new(self.not_here(view)));
        };
        self.record = Some(record.clone());
        Ok(record)
    }

    /// `initiateLoginEndpoint()` (OpenID Connect Core 1.0 section 4).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn initiate_login(&mut self) -> Step<Response> {
        let record = match self.openid_partner() {
            Ok(record) => record,
            Err(page) => return Ok(*page),
        };
        if !record.on("fedInitiateLogin", false) {
            return Err(Refused::new(
                403,
                codes::STS_FED_0205,
                said("refusals.federation.what.mayNotStart"),
                told(
                    "refusals.federation.initiateLoginOff",
                    &[("id", record.id())],
                ),
            ));
        }
        self.once_each()?;
        let params = self.arrived.params();
        let given = |name: &str| js::or_empty(params.get(name));
        let (iss, peer) = (given("iss"), record.trimmed("fedPeer"));
        if iss.is_empty() || iss != peer {
            return Err(Refused::new(
                400,
                codes::STS_FED_0206,
                said("refusals.federation.what.notThisPartner"),
                match iss.as_str() {
                    "" => {
                        told("refusals.federation.noIssuer", &[("peer", peer)])
                    }
                    iss => told(
                        "refusals.federation.issuerNotPeer",
                        &[("iss", iss), ("peer", peer)],
                    ),
                },
            ));
        }
        let target = given("target_link_uri");
        let kept = client::kept_target(&target, &self.arrived.base);
        if kept.is_empty() && !target.is_empty() {
            tracing::warn!(
                "federation: {}: a target_link_uri off this service was \
                 dropped from a sign-in its partner started.",
                record.id()
            );
        }
        self.login_as(Some(Initiated {
            return_to: kept,
            login_hint: given("login_hint").chars().take(256).collect(),
        }))
    }

    /// `webfingerEndpoint()`: who the provider of an identifier is.
    ///
    /// The host asked is one the person typed. The issuer it names is taken
    /// only where it lies within the relationship's own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn webfinger(&mut self) -> Step<Response> {
        let record = match self.openid_partner() {
            Ok(record) => record,
            Err(page) => return Ok(*page),
        };
        if !record.web_fingers() || !rules::usable(&Rules(self.deps()), &record)
        {
            return Err(Refused::new(
                403,
                codes::STS_FED_0215,
                said("refusals.federation.what.notFoundByWebFinger"),
                said("refusals.federation.notFoundByWebFinger"),
            ));
        }
        self.once_each()?;
        let params = self.arrived.params();
        let typed = js::or_empty(params.get("resource"));
        let typed: String = js::trim(&typed).chars().take(512).collect();
        let id = record.id();
        let at = |name: &str| {
            format!("{}/{}", surface::path(name), encode_uri_component(id))
        };
        if typed.is_empty() {
            let view = json!({
                "kind": FOUND, "step": "ask", "relationship": id,
                "partner": record.label(), "action": at("webfinger"),
            });
            return Ok(self.pages().view(200, view, "", ""));
        }
        let Some(target) = client::webfinger_target(&typed) else {
            return Err(Refused::new(
                400,
                codes::STS_FED_0216,
                said("refusals.federation.what.notAnIdentifier"),
                said("refusals.federation.notAnIdentifier"),
            ));
        };
        let answer = self.dial().web_finger(&target.url);
        let issuer = answer.document().map(client::named_issuer).unwrap_or("");
        if issuer.is_empty() {
            let host = target.host.as_str();
            return Err(Refused::new(
                502,
                codes::STS_FED_0216,
                said("refusals.federation.what.noProviderFound"),
                if answer.ok {
                    told(
                        "refusals.federation.webFingerNoIssuer",
                        &[("host", host)],
                    )
                } else {
                    told(
                        "refusals.federation.webFingerNoAnswer",
                        &[("host", host), ("why", &answer.why)],
                    )
                },
            ));
        }
        let peer = record.trimmed("fedPeer");
        if !client::issuer_within(issuer, peer) {
            return Err(Refused::new(
                403,
                codes::STS_FED_0217,
                said("refusals.federation.what.providerNotThisPartner"),
                told(
                    "refusals.federation.providerNotThisPartner",
                    &[("issuer", issuer), ("peer", peer)],
                ),
            ));
        }
        self.dial()
            .discovered(&record, issuer)
            .map_err(|(code, why)| unusable(code, why))?;
        let kept = Flow {
            kind: FOUND.to_string(),
            id: id.to_string(),
            issuer: issuer.to_string(),
            ..Flow::default()
        };
        let kept = kept.start(false).map_err(failed)?;
        self.fed.stores.put(&kept).map_err(failed)?;
        let view = json!({
            "kind": FOUND, "step": "found", "relationship": id,
            "partner": record.label(), "identifier": typed,
            "issuer": issuer,
            "continueHref": format!("{}?found={}", at("login"), kept.handle),
        });
        Ok(self.pages().view(200, view, "", ""))
    }

    /// `foundIssuerOf()`: the issuer a person was shown and went on with,
    /// or ''. A handle that is of something else is left where it is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn found_issuer(&self, record: &Record) -> String {
        let handle = self.arrived.asked("found");
        if handle.is_empty() || !record.web_fingers() {
            return String::new();
        }
        let ours = |one: &Flow| {
            one.kind == FOUND
                && one.id == record.id()
                && client::issuer_within(&one.issuer, record.trimmed("fedPeer"))
        };
        let stores = &self.fed.stores;
        let held = stores.held(handle).filter(|one| ours(one));
        held.and_then(|_| stores.take(self.rt, handle).ok())
            .filter(ours)
            .map_or_else(String::new, |one| one.issuer)
    }
}

/// A partner whose discovery document cannot be used.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn unusable(code: ErrorCode, why: String) -> Box<Refused> {
    let what = "refusals.federation.what.opConfigurationUnusable";
    Refused::new(502, code, said(what), why)
}

/// One registration to be made.
#[derive(Clone)]
struct Asked {
    url: String,
    issuer: String,
    metadata: Json,
    signing: String,
    turns: Turns,
}

impl Federation {
    /// `requestObjectJwk(alg)`: the public half of the key this realm signs
    /// with under an algorithm.
    fn registered_key(&self, rt: &Handle, alg: &str) -> Result<Json, String> {
        let set = self.signing_keys(rt, alg)?;
        let curve = self.shared.deps.settings.value_of("oauth2.eddsaCurve");
        let (_, kid) = set.signer_for(alg, curve.as_str())?;
        let all = sts_store::key_sets::jwks_document(&set, None)?;
        let keys = all["keys"].as_array().into_iter().flatten();
        keys.into_iter()
            .find(|one| one["kid"] == kid.as_str())
            .map(|one| client::registered_key(one, alg))
            .ok_or_else(|| format!("the key {kid} is not published"))
    }

    // `registrationMetadata()`.
    fn metadata_of(
        self: &Arc<Self>,
        rt: &Handle,
        base: &str,
        record: &Record,
    ) -> Result<Json, NotDone> {
        let profile = Profile::of(record);
        let key =
            match client::registered_algorithm(record).as_str() {
                "" => None,
                alg => Some(self.registered_key(rt, alg).map_err(|why| {
                    match profile {
                        Some(_) => no(
                            codes::STS_FED_0245,
                            format!(
                            "This realm holds no {alg} key to authenticate \
                             to the partner with: {why}"
                        ),
                        ),
                        None => no(
                            codes::STS_FED_0214,
                            format!(
                                "This realm holds no key for {alg} to sign \
                             Request Objects with: {why}"
                            ),
                        ),
                    }
                })?),
            };
        let mut subject = String::new();
        if profile == Some(Profile::Advanced) && fapi::is_tls_client(record) {
            let (_, row) = self
                .client_identity(rt, record)
                .map_err(|why| no(codes::STS_FED_0252, why))?;
            subject = js::or_empty(row.get("subject"));
        }
        Ok(client::registration(base, record, key, &subject))
    }

    /// `ensureRegistered()`: the relationship with a client of this issuer,
    /// registered where it holds none, or where what its signing depends on
    /// is not what was registered. `forced` registers whatever it holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn ensure_registered(
        self: &Arc<Self>,
        rt: &Handle,
        base: &str,
        record: &Record,
        endpoints: &Json,
        forced: Option<Turns>,
    ) -> Result<Record, NotDone> {
        let id = record.id();
        let issuer = match endpoints["fedPeer"].as_str() {
            Some(found) if !found.is_empty() => found,
            _ => record.text("fedPeer"),
        }
        .to_string();
        let held = record.trimmed("fedClientId");
        let here = forced.is_none()
            && !held.is_empty()
            && record.text("fedRegisteredIssuer") == issuer;
        let signing_of = |metadata: &Json| {
            client::registered_signing(metadata)
                .map_err(|e| no(codes::STS_FED_0212, e.to_string()))
        };
        let built = self.metadata_of(rt, base, record);
        if here {
            let Ok(metadata) = &built else {
                return Ok(record.clone());
            };
            let signing = signing_of(metadata)?;
            match self.stores.registered(id) {
                Some(row) if row.is_of(record, &issuer) => {
                    if row.signing == signing {
                        return Ok(record.clone());
                    }
                    tracing::info!(
                        "federation: {id} registers again at {issuer}: what \
                         its signing depends on changed since {held} was \
                         registered."
                    );
                }
                _ => {
                    self.stores.note_registered(
                        id,
                        &Registered {
                            client_id: held.to_string(),
                            issuer,
                            signing,
                            at: iso_now(),
                            adopted: true,
                        },
                    );
                    return Ok(record.clone());
                }
            }
        }
        let url = js::or_empty(endpoints.get("fedRegistrationUrl"));
        if url.is_empty() {
            return Err(no(
                codes::STS_FED_0213,
                "The partner's discovery document names no \
                 registration_endpoint, so this service cannot register \
                 itself there (fedRegister). Register it by hand and set \
                 fedClientId, or turn fedRegister off.",
            ));
        }
        let metadata = built?;
        let signing = signing_of(&metadata)?;
        let asked = Asked {
            url,
            issuer,
            metadata,
            signing,
            turns: forced.unwrap_or(Turns::Taken),
        };
        // An administrator's replaces whatever client is held.
        let replaced = match forced {
            Some(_) => record.trimmed("fedClientId"),
            None if here => held,
            None => "",
        };
        match self.registers(rt, record, &asked, replaced) {
            Ok(made) => Ok(made),
            Err(NotMade::Done(why)) => Err(why),
            Err(NotMade::Busy) => {
                let made = self.awaited(rt, id, &asked, replaced);
                made.ok_or_else(|| {
                    no(
                        codes::STS_FED_0271,
                        format!(
                            "Another request is registering this \
                             relationship at {}, and its client did not \
                             appear. Try again.",
                            asked.issuer
                        ),
                    )
                })
            }
        }
    }

    // `awaitRegistration()`: the client another request is getting. One of
    // this process says when it has it; one of another node is looked for
    // until its time is over.
    fn awaited(
        &self,
        rt: &Handle,
        id: &str,
        asked: &Asked,
        replaced: &str,
    ) -> Option<Record> {
        let made = || {
            self.shared.door.refresh();
            let record = relationship(&self.shared, id)?;
            let row = self.stores.registered(id)?;
            let new = row.client_id != replaced
                && row.is_of(&record, &asked.issuer)
                && row.signing == asked.signing;
            new.then_some(record)
        };
        let ms = |name| Duration::from_millis(surface::number(name) as u64);
        let poll = ms("REGISTRATION_POLL_MS");
        rt.block_on(async {
            let until = Instant::now() + ms("REGISTRATION_WAIT_MS");
            loop {
                let said = self.registered.notified();
                tokio::pin!(said);
                // Heard from here on, so that one between the look and the
                // wait is not missed.
                said.as_mut().enable();
                let now = made();
                if now.is_some() || Instant::now() >= until {
                    return now;
                }
                if tokio::time::timeout(poll, said).await.is_err() {
                    tracing::trace!("federation: {id}: not registered yet.");
                }
            }
        })
    }

    // `registerAt()`. An administrator's request lets go of what it holds
    // itself; a sign-in's may still fail, and what is registered is kept
    // all the same, so that is done apart from it.
    fn registers(
        self: &Arc<Self>,
        rt: &Handle,
        record: &Record,
        asked: &Asked,
        replaced: &str,
    ) -> Result<Record, NotMade> {
        if asked.turns == Turns::Held {
            return self.registers_now(rt, record, asked, replaced);
        }
        let (me, own) = (self.clone(), rt.clone());
        let (record, asked) = (record.clone(), asked.clone());
        let replaced = replaced.to_string();
        let work = async move {
            tokio::task::block_in_place(|| {
                me.registers_now(&own, &record, &asked, &replaced)
            })
        };
        let _in = rt.enter();
        let one = realm::current();
        let task = unit::background(
            "a client registered at a partner, which no rollback undoes",
            realm::run(one, work),
        );
        rt.block_on(task).unwrap_or_else(|e| {
            let why = format!("it was not finished: {e}");
            Err(NotMade::Done(no(codes::STS_FED_0212, why)))
        })
    }

    fn registers_now(
        &self,
        rt: &Handle,
        record: &Record,
        asked: &Asked,
        replaced: &str,
    ) -> Result<Record, NotMade> {
        let deps = &self.shared.deps;
        let act = Act {
            kind: REGISTRATION,
            target: record.id(),
            data: json!({ "issuer": asked.issuer, "url": asked.url }),
            secret: "",
        };
        let done = self.shared.intents.perform(
            deps,
            rt,
            &act,
            |_| {
                let dial = Dial { deps, rt };
                let answer = dial.register(&asked.url, &asked.metadata);
                let text = |name: &str| js::or_empty(answer.json.get(name));
                if let Some(made) = answer.document().and_then(client::made) {
                    let told = Told::Done {
                        data: json!({
                            "clientId": made.0,
                            "uri": text("registration_client_uri") }),
                        secret: text("registration_access_token"),
                    };
                    return (told, Ok(made));
                }
                let told = match (answer.undone, answer.status) {
                    (true, _) => Told::Nothing,
                    (false, 0) => Told::failed(None),
                    (false, status) => Told::failed(Some(status)),
                };
                let what = match answer.ok {
                    true => "answered no client_id".to_string(),
                    false => format!("failed: {}", answer.why),
                };
                let why = format!("The registration at {} {what}", asked.url);
                (told, Err(no(codes::STS_FED_0212, why)))
            },
            |_, made| match made {
                Ok(made) => self.settled(rt, record, asked, replaced, &made),
                Err(why) => Ok(Err(why)),
            },
        );
        let made = match done {
            Ok(Ok(made)) => made,
            Ok(Err(why)) => return Err(NotMade::Done(why)),
            Err(NotSettled::Refused(why)) => return Err(why),
            Err(NotSettled::Busy(why)) => {
                tracing::debug!("federation: not registered now: {why}");
                return Err(NotMade::Busy);
            }
            Err(NotSettled::NotSent(why)) => {
                return Err(NotMade::Done(no(why.code, why.why)))
            }
            Err(NotSettled::NotStored(code, why)) => {
                let why = format!(
                    "The partner registered this service, and that could \
                     not be recorded, so it is undone there: {why}"
                );
                return Err(NotMade::Done(no(code, why)));
            }
        };
        self.registered.notify_waiters();
        tracing::info!(
            "federation: {} registered itself at {} as {}.",
            record.id(),
            asked.issuer,
            made.text("fedClientId")
        );
        Ok(made)
    }

    // `settleRegistration()`: the client on the relationship, all three
    // fields or none, where the relationship is still the one that was
    // registered and no other request's client is on it. A refusal has the
    // client deleted at the partner.
    fn settled(
        &self,
        rt: &Handle,
        record: &Record,
        asked: &Asked,
        replaced: &str,
        (name, secret): &(String, String),
    ) -> Result<Result<Record, NotDone>, NotMade> {
        let id = record.id();
        let once = [id, &asked.issuer, replaced, &asked.signing].join("\n");
        let claims = &self.shared.deps.claims;
        let here = realm::current_id();
        let ttl = surface::number("REGISTRATION_CLAIM_MS");
        // An administrator may register again and again; a sign-in's
        // registration is made once, whichever node it is made by.
        let claim = if asked.turns == Turns::Held {
            None
        } else {
            let claimed = rt.block_on(claims.claim(CLAIM, &once, &here, ttl));
            Some(claimed.map_err(|refused| match refused {
                // Another node was as quick, and its client is the one.
                ClaimRefused::Held => NotMade::Busy,
                ClaimRefused::Store(why) => {
                    let code = codes::STS_CLUSTER_0013;
                    tracing::error!(
                        "{}federation: whether another node registered {id} \
                         could not be asked: {why}",
                        sts_core::log::tag(code)
                    );
                    NotMade::Done(no(
                        code,
                        "Whether another request registered this \
                         relationship could not be asked just now. Try again.",
                    ))
                }
            })?)
        };
        let writes = [
            ("fedClientId", name.as_str()),
            ("fedClientSecret", secret.as_str()),
            ("fedRegisteredIssuer", asked.issuer.as_str()),
        ];
        let relied = |record: &Record| {
            RELIED_ON.map(|name| record.text(name).to_string())
        };
        let written = self.registered_in(asked.turns, |register| {
            let now = relationship(&self.shared, id);
            if now.as_ref().map(relied) != Some(relied(record)) {
                return Err(register::Refused {
                    code: codes::STS_FED_0271,
                    errors: vec![format!(
                        "The relationship {id} was changed while the \
                         partner registered this service, so its client was \
                         not kept. Try again."
                    )],
                });
            }
            let mut last = None;
            for (field, value) in writes {
                last = Some(register.update(id, field, value, How::Set)?);
            }
            Ok(last)
        });
        let record = match written {
            Ok(Some(done)) => done.record,
            Ok(None) => {
                let why = no(codes::STS_FED_0212, "nothing to do");
                return Err(NotMade::Done(why));
            }
            Err((code, why)) => {
                if let Some(claim) = claim {
                    rt.block_on(claims.release(&claim.handle));
                }
                let why = why.join(" ");
                if code == codes::STS_FED_0271 {
                    return Err(NotMade::Done(no(code, why)));
                }
                return Err(NotMade::Done(no(
                    codes::STS_FED_0212,
                    format!(
                        "The partner registered this service as \"{name}\", \
                         and it could not be written to the relationship: \
                         {why}"
                    ),
                )));
            }
        };
        self.stores.note_registered(
            id,
            &Registered {
                client_id: name.clone(),
                issuer: asked.issuer.clone(),
                signing: asked.signing.clone(),
                at: iso_now(),
                adopted: false,
            },
        );
        Ok(Ok(record))
    }

    /// What undoes a registration nobody recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn define_undoing(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        self.shared.intents.define(
            REGISTRATION,
            REGISTRATION,
            "The registration of a federation relationship at its partner",
            move |rt, row, token| match me.upgrade() {
                Some(fed) => fed.recover_registration(rt, row, token),
                None => Recovered::Retry("the service is stopping".into()),
            },
        );
    }

    // `recoverRegistration()`: the client deleted at the partner (RFC 7592
    // section 2.3), unless the relationship has it after all. A 404 says it
    // is gone, and so does a 401 to a token an earlier attempt used.
    fn recover_registration(
        &self,
        rt: &Handle,
        row: &Json,
        token: &str,
    ) -> Recovered {
        let data = &row["data"];
        let text = |name: &str| data[name].as_str().unwrap_or("");
        let (client, issuer) = (text("clientId"), text("issuer"));
        if client.is_empty() {
            return Recovered::Abandon(format!(
                "whether {issuer} registered this service is not known: the \
                 call was sent and no answer was recorded. A client it made, \
                 with no use here, is the partner's to remove"
            ));
        }
        self.shared.door.refresh();
        let id = row["target"].as_str().unwrap_or("");
        let held = relationship(&self.shared, id);
        if held.is_some_and(|one| one.text("fedClientId") == client) {
            return Recovered::Done(format!(
                "the relationship holds client {client}"
            ));
        }
        if text("uri").is_empty() || token.is_empty() {
            return Recovered::Abandon(format!(
                "{issuer} registered this service as {client}, which nothing \
                 here uses, and answered no RFC 7592 configuration endpoint \
                 and token to delete it with"
            ));
        }
        let deps = &self.shared.deps;
        let answer = Dial { deps, rt }.unregister(text("uri"), token);
        let again = row["attempts"].as_u64().unwrap_or(0) > 1;
        let status = answer.status;
        if answer.ok || status == 404 || (status == 401 && again) {
            return Recovered::Done(format!(
                "client {client} was deleted at {issuer}"
            ));
        }
        let why = format!(
            "client {client}, which nothing here uses, could not be deleted \
             at {issuer}: {}",
            answer.why
        );
        // The partner's refusal is final; an outage is not.
        if (400..500).contains(&status) && status != 429 {
            Recovered::Abandon(why)
        } else {
            Recovered::Retry(why)
        }
    }

    /// `registerPartner()`: an administrator's, whatever client is held.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn register_partner(
        self: &Arc<Self>,
        rt: &Handle,
        base: &str,
        record: &Record,
    ) -> Result<Json, NotDone> {
        if !record.registers() {
            return Err(no(
                codes::STS_FED_0213,
                "register-partner needs an OpenID Connect relationship with \
                 fedDiscovery and fedRegister on",
            ));
        }
        let deps = &self.shared.deps;
        let found = while_nothing_is_held(rt, || {
            Dial { deps, rt }.discovered(record, "")
        })
        .map_err(|why| no(why.code, why.why))?
        .map_err(|(code, why)| no(code, why))?;
        let held = Some(Turns::Held);
        let done = self.ensure_registered(rt, base, record, &found, held)?;
        Ok(json!({
            "ok": true, "errors": [],
            "clientId": done.text("fedClientId"),
            "issuer": done.text("fedRegisteredIssuer"),
        }))
    }

    /// `checkPartner()`: what the partner publishes, read and counted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn check_partner(
        &self,
        rt: &Handle,
        record: &Record,
    ) -> Result<Json, NotDone> {
        if !record.is_relying() || record.protocol() != "oidc" {
            return Err(no(
                codes::STS_FED_0209,
                "only a service-provider-side OpenID Connect relationship \
                 has a partner configuration to check",
            ));
        }
        let deps = &self.shared.deps;
        let dial = Dial { deps, rt };
        let mut whole = record.clone();
        if record.discovers() {
            let found = dial
                .discovered(record, "")
                .map_err(|(code, why)| no(code, why))?;
            super::start::overlay(&mut whole, &found);
        }
        let keys = dial.keys(&whole).map_err(|(code, why)| no(code, why))?;
        let readable = keys
            .keys
            .iter()
            .filter(|jwk| sts_crypto::keys::JwsKey::from_jwk(jwk).is_ok())
            .count();
        Ok(json!({
            "ok": true, "errors": [], "why": "",
            "issuer": record.text("fedPeer"),
            "endpoints": {
                "authorization_endpoint": whole.text("fedSsoUrl"),
                "token_endpoint": whole.text("fedTokenUrl"),
                "userinfo_endpoint": whole.text("fedUserinfoUrl"),
                "jwks_uri": whole.text("fedJwksUri"),
            },
            "discovered": record.discovers(),
            "keys": keys.keys.len(),
            "readable": readable,
        }))
    }

    /// A time from now, in milliseconds, for a row that is due then.
    // A hot path: no span.
    pub(super) fn due_after(seconds: f64) -> f64 {
        now_ms_f64() + seconds * 1000.0
    }
}
