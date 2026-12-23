// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! HOW THIS SERVICE FINDS A PARTNER AND BECOMES ITS CLIENT: the WebFinger
//! page, a sign-in the partner starts (`initiateLoginEndpoint()`), and the
//! registration (`ensureRegistered()`).
//!
//! **A CLIENT IS REGISTERED ONCE**, by one request of one node, under a
//! claim; another that needs it waits for that one. The call changes
//! something at the partner, so it is made in no unit of work, and what came
//! of it is written at once: the request it was made for may still fail.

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
use sts_federation::{rules, surface};
use sts_registers::js;
use sts_registers::people::encode_uri_component;
use tokio::runtime::Handle;

use super::dial::Dial;
use super::keys::NotDone;
use super::ports::{relationship, Rules};
use super::{failed, Federation, Step, Turn, Turns};

const FOUND: &str = "webfinger";
const CLAIM: &str = "federation_sp.registration";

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
        if forced.is_some() {
            return self.registers(rt, id, asked);
        }
        let replaced = if here { held } else { "" };
        let once =
            [id, asked.issuer.as_str(), replaced, asked.signing.as_str()]
                .join("\n");
        let claims = &self.shared.deps.claims;
        let here = realm::current_id();
        let ttl = surface::number("REGISTRATION_CLAIM_MS");
        let claim = match rt.block_on(claims.claim(CLAIM, &once, &here, ttl)) {
            Ok(claim) => claim,
            Err(ClaimRefused::Store(why)) => {
                return Err(no(
                    codes::STS_FED_0271,
                    format!(
                        "Whether another request is registering this \
                         relationship could not be asked: {why}"
                    ),
                ))
            }
            Err(ClaimRefused::Held) => {
                let made = self.awaited(rt, id, &asked, replaced);
                return made.ok_or_else(|| {
                    no(
                        codes::STS_FED_0271,
                        format!(
                            "Another request is registering this \
                             relationship at {}, and its client did not \
                             appear. Try again.",
                            asked.issuer
                        ),
                    )
                });
            }
        };
        let done = self.registers(rt, id, asked);
        if done.is_err() {
            rt.block_on(claims.release(&claim.handle));
        }
        done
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

    // `registerAt()`, in no unit of work.
    fn registers(
        self: &Arc<Self>,
        rt: &Handle,
        id: &str,
        asked: Asked,
    ) -> Result<Record, NotDone> {
        let (me, id, own) = (self.clone(), id.to_string(), rt.clone());
        let work = async move {
            tokio::task::block_in_place(|| me.registers_now(&own, &id, &asked))
        };
        let _in = rt.enter();
        let one = realm::current();
        let task = unit::background(
            "a client registered at a partner, which no rollback undoes",
            realm::run(one, work),
        );
        rt.block_on(task).unwrap_or_else(|e| {
            Err(no(codes::STS_FED_0212, format!("it was not finished: {e}")))
        })
    }

    fn registers_now(
        &self,
        rt: &Handle,
        id: &str,
        asked: &Asked,
    ) -> Result<Record, NotDone> {
        let deps = &self.shared.deps;
        let dial = Dial { deps, rt };
        let answer = dial.register(&asked.url, &asked.metadata);
        let made = answer.document().and_then(client::made);
        let Some((name, secret)) = made else {
            let what = match answer.ok {
                true => "answered no client_id".to_string(),
                false => format!("failed: {}", answer.why),
            };
            return Err(no(
                codes::STS_FED_0212,
                format!("The registration at {} {what}", asked.url),
            ));
        };
        let writes = [
            ("fedClientId", name.as_str()),
            ("fedClientSecret", secret.as_str()),
            ("fedRegisteredIssuer", asked.issuer.as_str()),
        ];
        // All three, or none: a client without its secret is no client.
        let written = self.registered_in(asked.turns, |register| {
            let mut last = None;
            for (field, value) in writes {
                last = Some(register.update(id, field, value, How::Set)?);
            }
            Ok(last)
        });
        let record = match written {
            Ok(Some(done)) => done.record,
            Ok(None) => return Err(no(codes::STS_FED_0212, "nothing to do")),
            Err((_, why)) => {
                tracing::error!(
                    "{}federation: {} registered this service as {name}, \
                     and nothing here uses that client: remove it there.",
                    sts_core::log::tag(codes::STS_FED_0212),
                    asked.issuer
                );
                return Err(no(
                    codes::STS_FED_0212,
                    format!(
                        "The partner registered this service as \"{name}\", \
                         and it could not be written to the relationship: {}",
                        why.join(" ")
                    ),
                ));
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
        self.registered.notify_waiters();
        tracing::info!(
            "federation: {id} registered itself at {} as {name}.",
            asked.issuer
        );
        Ok(record)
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
        let found = Dial { deps, rt }
            .discovered(record, "")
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
