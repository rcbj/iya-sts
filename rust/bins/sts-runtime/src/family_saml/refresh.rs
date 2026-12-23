// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SERVICE PROVIDER'S METADATA, FETCHED AND CONSUMED: the half of
//! `saml/sp_metadata.ts` that dials, writes and repeats. What a document
//! says, and whether it may be believed, is `sts_saml::sp_metadata`'s.
//!
//! The URL is always one an administrator registered, or the realm's
//! Metadata Query responder; none comes from a request.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::http::Method;
use serde_json::{json, Map, Value as Json};
use sts_cluster::schedule::{JobSpec, Schedule, Unit};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_core::unit::{self, Ended};
use sts_registers::applications::tables::Tables;
use sts_registers::applications::write::{
    How, OBSERVED_ADDRESS_ATTRIBUTE, OBSERVED_CERTIFICATE_ATTRIBUTE,
};
use sts_registers::applications::ApplicationRegistry;
use sts_saml::sp_metadata::{
    self, first_of, iso, values_of, Family, Freshness, Origin, Plan, Refused,
    Rules,
};
use sts_trust::outbound::policy::FEDERATION;

use crate::application_documents::DocumentConsumer;
use crate::family::Shared;
use crate::family_oid4vc::now_ms;
use crate::outbound::{Ask, Effect, How as Came};

const JOB: &str = "saml2.sp-metadata-refresh";
/// `SamlProperties.MDQ_REFUSALS_MAX`.
const REFUSALS_MAX: usize = 500;
const HOUR_MS: i64 = 3_600_000;
/// The entityIDs whose last lookup is remembered, over every realm. They
/// are named by requests nobody signed, so a request adds none past it.
const LOOKUPS_KEPT: usize = 500;
/// The lookups under way at once in this process, for the same reason: each
/// is a request to the responder and holds a blocking thread.
const LOOKUPS_AT_ONCE: usize = 4;
/// The service providers whose last background refresh is remembered.
const ATTEMPTS_KEPT: usize = 10_000;

/// A document that was asked for, or why it is not here.
type Fetched = Result<String, (ErrorCode, String)>;

/// A document, how it was come by and where from.
struct Document {
    xml: String,
    how: &'static str,
    url: String,
}

/// Who asked for a Metadata Query import.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asker {
    /// An administrator.
    Operator,
    /// A request that named an entityID nobody registered.
    Request,
}

#[derive(Clone, Default)]
struct Attempt {
    ok: bool,
    at: String,
    succeeded_at: String,
    failing_since: String,
    failures: u64,
    why: String,
}

/// What a lookup of an entityID a request named may do.
#[derive(Debug, PartialEq, Eq)]
enum Lookup {
    Starts,
    /// It was looked up within the interval, or is being.
    Known,
    /// As many run as may. Nothing is remembered, so a later request asks.
    Full,
}

#[derive(Default)]
struct Kept {
    /// The last lookup of an entityID, by realm: when, and whether it runs.
    lookups: HashMap<String, (i64, bool)>,
    attempts: HashMap<String, Attempt>,
    /// The realms already warned of.
    refusing: HashSet<String>,
    refused_since: u64,
    refusals_said_at: i64,
    failures_said_at: i64,
}

/// The metadata of the realm's service providers.
pub(crate) struct Metadata {
    shared: Arc<Shared>,
    /// `saml2.mdqRefusals`.
    refusals: RealmMap<Json>,
    kept: Mutex<Kept>,
}

impl Kept {
    // Whether a lookup starts now, and its mark if it does.
    fn begin_lookup(&mut self, key: &str, now: i64, interval: i64) -> Lookup {
        self.lookups
            .retain(|_, (at, runs)| *runs || now - *at < interval);
        if self.lookups.contains_key(key) {
            return Lookup::Known;
        }
        let running = self.lookups.values().filter(|(_, runs)| *runs).count();
        if running >= LOOKUPS_AT_ONCE {
            return Lookup::Full;
        }
        if self.lookups.len() >= LOOKUPS_KEPT {
            // The one that has waited longest may be asked about again.
            let oldest = self
                .lookups
                .iter()
                .filter(|(_, (_, runs))| !runs)
                .min_by_key(|(_, (at, _))| *at)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.lookups.remove(&oldest);
            }
        }
        self.lookups.insert(key.to_string(), (now, true));
        Lookup::Starts
    }

    // The attempts of this realm's service providers that are still there.
    fn keep_attempts(&mut self, there: &HashSet<String>) {
        let mine = key_of("");
        self.attempts
            .retain(|key, _| !key.starts_with(&mine) || there.contains(key));
    }

    // Those of the realms there still are.
    fn keep_realms(&mut self, realms: &HashSet<String>) {
        let there = |key: &str| {
            key.split_once('\0')
                .is_some_and(|(at, _)| realms.contains(at))
        };
        self.attempts.retain(|key, _| there(key));
        self.refusing.retain(|at| realms.contains(at));
    }

    fn put_attempt(&mut self, key: String, row: Attempt) {
        if !self.attempts.contains_key(&key)
            && self.attempts.len() >= ATTEMPTS_KEPT
        {
            let oldest = self
                .attempts
                .iter()
                .min_by(|a, b| a.1.at.cmp(&b.1.at))
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.attempts.remove(&oldest);
            }
        }
        self.attempts.insert(key, row);
    }
}

fn key_of(identifier: &str) -> String {
    format!("{}\0{identifier}", realm::current_id())
}

/// A document, whose it is and how it came.
struct Given<'a> {
    identifier: &'a str,
    xml: &'a str,
    how: &'a str,
    actor: &'a str,
    family: Option<Family>,
    origin: Origin,
}

impl Metadata {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn declare(shared: Arc<Shared>) -> Arc<Metadata> {
        let refusals = RealmMap::new(
            &shared.deps.lifecycle,
            &shared.deps.handles,
            StoreSpec {
                merge_row: Some(Arc::new(sp_metadata::merge_refusal)),
                ..StoreSpec::persisted("saml2.mdqRefusals")
            },
        );
        Arc::new(Metadata {
            shared,
            refusals,
            kept: Mutex::default(),
        })
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn whole(&self, key: &str) -> i64 {
        self.shared.deps.settings.value_of(key).as_int()
    }

    /// `mdqUrlFor(identifier)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn mdq_url(&self, identifier: &str) -> String {
        let base = self.shared.deps.settings.value_of("saml2.mdqBaseUrl");
        sp_metadata::mdq_url(base.as_str(), identifier)
    }

    fn interval_ms(&self) -> i64 {
        self.whole("saml2.spMetadataRefreshIntervalS") * 1000
    }

    /// `freshness(fields)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn freshness(&self, fields: &Map<String, Json>) -> Freshness {
        let base = self.shared.deps.settings.value_of("saml2.mdqBaseUrl");
        Freshness::of(fields, base.as_str(), now_ms())
    }

    // `realmAnchorValues()`. One that cannot be read is no empty list: an
    // unsigned document would pass.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn realm_anchors(&self) -> Result<Vec<String>, String> {
        const USE_CASE: &str = "saml-metadata-signer";
        let stores = &self.shared.deps.trust.truststores;
        let assigned = stores
            .names_for(USE_CASE, None)
            .map_err(|e| e.to_string())?
            .assigned;
        if assigned {
            return stores
                .configured_pems(USE_CASE, None)
                .map_err(|e| e.to_string());
        }
        let held = self
            .shared
            .deps
            .settings
            .value_of("saml2.metadataTrustAnchors");
        let listed = held.as_list();
        Ok(if listed.is_empty() {
            held.as_str().split(',').map(str::to_string).collect()
        } else {
            listed.to_vec()
        }
        .into_iter()
        .map(|one: String| one.trim().to_string())
        .filter(|one| !one.is_empty())
        .collect())
    }

    /// How many trust anchors a document for this entry is held to, and why
    /// any of the realm's is not one (`anchorProblems()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn anchors(
        &self,
        fields: &Map<String, Json>,
    ) -> (usize, Vec<String>) {
        let own = first_of(fields.get("samlSpMetadataSigningCertificate"));
        let read = self.ruled(|rules| {
            let used = sp_metadata::trust_anchors(
                &own,
                rules.realm_anchors,
                rules.policy,
            );
            let problems = rules.realm_anchors.iter().enumerate();
            let problems = problems.filter_map(|(i, one)| {
                let der = sts_saml::assertion::strip_pem(one);
                let why = sts_crypto::xmldsig::xml_signature_key_problem(
                    &der,
                    rules.policy,
                )?;
                Some(format!(
                    "saml2.metadataTrustAnchors entry {} is not used: {why}",
                    i + 1
                ))
            });
            (used.len(), problems.collect())
        });
        read.unwrap_or_else(|why| {
            (0, vec![format!("The trust anchors were not read: {why}")])
        })
    }

    /// `refresherRunning()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn running(&self) -> bool {
        self.whole("saml2.spMetadataRefreshIntervalS") > 0
    }

    // One act on the register. An administrator's request has its turn
    // already.
    fn act<T>(
        &self,
        origin: Origin,
        work: impl FnMut(&Arc<crate::admin_api::LiveDir>) -> Result<T, Refused>,
        contended: impl FnOnce() -> Refused,
    ) -> Result<T, Refused> {
        let door = &self.shared.door;
        match origin {
            Origin::Administrator => door.act_in_turn(work, contended),
            _ => door.act(work, contended),
        }
    }

    // Works something out under the realm's rules.
    fn ruled<T>(
        &self,
        work: impl FnOnce(&Rules<'_>) -> T,
    ) -> Result<T, String> {
        let deps = &self.shared.deps;
        let anchors = self.realm_anchors()?;
        let policy = crate::saml::xml_policy(&deps.settings, &deps.mode);
        let apps = &self.shared.registers.apps;
        let signer_problem = |der: &str| {
            let why = sts_registers::applications::checks::values::
                saml_certificate_problem(apps, der);
            (!why.is_empty()).then_some(why)
        };
        Ok(work(&Rules {
            realm_anchors: &anchors,
            paranoid: deps
                .trust
                .rules
                .applies("saml-signer", Some(&realm::current_id())),
            policy: &policy,
            signer_problem: &signer_problem,
            now_ms: now_ms(),
        }))
    }

    /// `fetchMetadata(url)`.
    #[tracing::instrument(level = "debug", skip(self))]
    fn fetch(&self, url: &str) -> Fetched {
        if url.is_empty() {
            return Err((
                codes::STS_SAML_0046,
                "there is no samlSpMetadataUrl on this application".into(),
            ));
        }
        let timeout = self.whole("federation.outboundTimeoutMs").max(1);
        let cap = self.whole("saml2.spMetadataMaxBytes").max(1);
        let asked = Ask {
            family: &FEDERATION,
            effect: Effect::Asks,
            url,
            method: Method::GET,
            headers: vec![(
                "accept",
                "application/samlmetadata+xml, application/xml, text/xml"
                    .to_string(),
            )],
            body: Vec::new(),
            agent: "saml-sp-metadata",
            timeout: Duration::from_millis(timeout.unsigned_abs()),
            cap: usize::try_from(cap).unwrap_or(usize::MAX),
            ca: Vec::new(),
            identity: None,
            exemption: sts_trust::outbound::hosts::Exemption::default(),
            signed_artifact: false,
        };
        let outbound = self.shared.deps.trust.outbound.clone();
        // Boxed: what a dial awaits is too large to be part of a future.
        let got = tokio::runtime::Handle::current()
            .block_on(Box::pin(outbound.send(asked)));
        match got {
            Ok(got) if got.status == 200 => {
                Ok(String::from_utf8_lossy(&got.body).into_owned())
            }
            Ok(got) if (300..400).contains(&got.status) => Err((
                codes::STS_SAML_0047,
                format!(
                    "it answered {} with a redirect to \"{}\". Redirects are \
                     not followed here — a redirect is how a vetted URL \
                     becomes an unvetted one. Put the final URL on the entry",
                    got.status,
                    match got.header("location") {
                        "" => "(no Location)",
                        to => to,
                    }
                ),
            )),
            Ok(got) => Err((
                codes::STS_SAML_0048,
                format!("it answered {} rather than 200", got.status),
            )),
            Err(e) => Err(match e.how {
                Came::Off => (
                    codes::STS_SAML_0045,
                    "federation.outbound is off, so this service makes no \
                     outbound request at all — a metadata document cannot be \
                     fetched. Paste the service provider's certificate into \
                     samlEncryptionCertificate instead"
                        .to_string(),
                ),
                Came::Url => (codes::STS_SAML_0046, e.why),
                Came::Host => (codes::STS_SAML_0079, e.why),
                Came::TimedOut => (
                    codes::STS_SAML_0050,
                    format!(
                        "it did not answer within {timeout}ms \
                         (federation.outboundTimeoutMs)"
                    ),
                ),
                Came::TooLarge => (
                    codes::STS_SAML_0049,
                    format!(
                        "the document is larger than {cap} bytes \
                         (saml2.spMetadataMaxBytes), which no service \
                         provider metadata is"
                    ),
                ),
                _ => (
                    e.code.unwrap_or(codes::STS_SAML_0051),
                    format!("the request failed: {}", e.why),
                ),
            }),
        }
    }

    // `refreshRefused()`.
    fn refused(
        &self,
        identifier: &str,
        family: Option<Family>,
        origin: Origin,
        no: Refused,
    ) -> Refused {
        if origin == Origin::Administrator {
            let family = family.unwrap_or_else(|| {
                let record = self.shared.registers.apps.load(identifier).record;
                Family::of(&record.fields)
            });
            self.shared.deps.audit.failure(
                no.code.as_str(),
                &json!({
                    "protocol": family.label(),
                    "channel": "internal",
                    "target": identifier,
                    "summary": no.summary(identifier),
                    "outcome": "refused",
                }),
            );
        }
        no
    }

    fn unknown(identifier: &str) -> Refused {
        Refused::new(
            codes::STS_SAML_0044,
            "there is no such application",
            format!(
                "There is no application \"{identifier}\" in this registry. \
                 Create it (or register the service provider) first."
            ),
        )
    }

    /// `consume(identifier, xml, how, actor, family)`: the document read
    /// and written in ONE act, over the entry as it is then, so two
    /// documents consumed at once leave one of them whole.
    #[tracing::instrument(level = "debug", skip(self, xml))]
    pub(crate) fn consume(
        &self,
        identifier: &str,
        xml: &str,
        how: &str,
        actor: &str,
        family: Option<Family>,
        origin: Origin,
    ) -> Result<Map<String, Json>, Refused> {
        let given = Given {
            identifier,
            xml,
            how,
            actor,
            family,
            origin,
        };
        let apps = &self.shared.registers.apps;
        let done = self.act(
            origin,
            |_| self.written(apps, &given),
            || {
                Refused::new(
                    codes::STS_SAML_0054,
                    "the directory never held still",
                    "The application entry was being changed by somebody \
                     else. Try again.",
                )
            },
        );
        self.said(&given, done)
    }

    // The document read and written over the entry as `apps`' act has it.
    fn written(
        &self,
        apps: &ApplicationRegistry,
        given: &Given<'_>,
    ) -> Result<(Plan, Family), Refused> {
        let identifier = given.identifier;
        let mut loaded = apps.load(identifier);
        if !loaded.known {
            return Err(Self::unknown(identifier));
        }
        let planned = self
            .ruled(|rules| {
                sp_metadata::plan(
                    identifier,
                    &loaded.record.fields,
                    given.xml,
                    given.how,
                    given.family,
                    given.origin,
                    rules,
                )
            })
            .map_err(|why| {
                Refused::new(
                    codes::STS_SAML_0065,
                    format!("the trust anchors were not read: {why}"),
                    "The trust anchors this document is held to \
                             could not be read, so it was not believed.",
                )
            })??;
        let declared = Family::of(&loaded.record.fields);
        apply(&mut loaded.record.fields, &planned);
        if loaded.record.last_at == 0 {
            loaded.record.last_at = now_ms();
        }
        if !apps.save(&mut loaded.record, &How::actor(given.actor)) {
            return Err(Refused::new(
                codes::STS_SAML_0054,
                "the application entry would not take the consumed \
                         metadata",
                "The application entry would not take the consumed \
                         metadata.",
            ));
        }
        Ok((planned, declared))
    }

    // What a document that was consumed, or was not, is said to have done.
    fn said(
        &self,
        given: &Given<'_>,
        done: Result<(Plan, Family), Refused>,
    ) -> Result<Map<String, Json>, Refused> {
        let Given {
            identifier,
            how,
            actor,
            family,
            origin,
            ..
        } = *given;
        let (planned, declared) =
            done.map_err(|no| self.refused(identifier, family, origin, no))?;
        self.shared.deps.audit.audit(&json!({
            "action": "application.update",
            "actor": actor,
            "protocol": family.unwrap_or(declared).label(),
            "channel": "internal",
            "target": identifier,
            "summary": format!("Application \"{identifier}\": its service \
                                provider metadata was consumed ({how})"),
            "detail": {
                "identifier": identifier,
                "attributes":
                    planned.replacements.keys().collect::<Vec<_>>(),
                "mode": "consume-metadata",
            },
        }));
        tracing::info!("saml: consumed the metadata for {identifier} ({how}).");
        Ok(planned.answer)
    }

    /// `upload(identifier, xml, actor, family)`.
    #[tracing::instrument(level = "debug", skip(self, xml))]
    pub(crate) fn upload(
        &self,
        identifier: &str,
        xml: &str,
        actor: &str,
        family: Option<Family>,
    ) -> Result<Map<String, Json>, Refused> {
        self.sized(identifier, xml, family)?;
        let origin = Origin::Administrator;
        self.consume(identifier, xml, "upload", actor, family, origin)
    }

    // A document an administrator gives is held to the realm's cap.
    fn sized(
        &self,
        identifier: &str,
        xml: &str,
        family: Option<Family>,
    ) -> Result<(), Refused> {
        let cap = self.whole("saml2.spMetadataMaxBytes");
        let origin = Origin::Administrator;
        if i64::try_from(xml.len()).unwrap_or(i64::MAX) > cap {
            let no = Refused::new(
                codes::STS_SAML_0067,
                format!("the uploaded document is larger than {cap} bytes"),
                format!(
                    "The document is larger than {cap} bytes \
                     (saml2.spMetadataMaxBytes), which no service provider \
                     metadata is."
                ),
            );
            return Err(self.refused(identifier, family, origin, no));
        }
        Ok(())
    }

    /// `refresh(identifier)`: from the entry's own URL, else the Metadata
    /// Query responder.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn refresh(
        &self,
        identifier: &str,
        actor: &str,
        origin: Origin,
    ) -> Result<Map<String, Json>, Refused> {
        let got = self.fetch_for(identifier, origin)?;
        let mut done =
            self.consume(identifier, &got.xml, got.how, actor, None, origin)?;
        done.insert("url".to_string(), json!(got.url));
        Ok(done)
    }

    // The first half: the document as it is published now. It writes nothing.
    fn fetch_for(
        &self,
        identifier: &str,
        origin: Origin,
    ) -> Result<Document, Refused> {
        let loaded = self.shared.registers.apps.load(identifier);
        if !loaded.known {
            let no = Refused {
                code: codes::STS_SAML_0044,
                why: "there is no such application to refresh".to_string(),
                sentence: format!(
                    "There is no application \"{identifier}\" in this \
                     registry. Create it first — a metadata URL is an \
                     attribute on an entry, and this action never takes a \
                     URL from the caller."
                ),
            };
            return Err(self.refused(identifier, None, origin, no));
        }
        let url = first_of(loaded.record.fields.get("samlSpMetadataUrl"));
        let mdq = if url.is_empty() {
            self.mdq_url(identifier)
        } else {
            String::new()
        };
        let how = if mdq.is_empty() { "refresh" } else { "mdq" };
        let wanted = if mdq.is_empty() { url } else { mdq };
        let xml = self.fetch(&wanted).map_err(|(code, why)| {
            let no = Refused {
                code,
                why: format!("the metadata could not be fetched: {why}"),
                sentence: format!(
                    "The metadata at \"{wanted}\" could not be read: {why}. \
                     Nothing on the entry was changed, so whatever it \
                     already had is still in force."
                ),
            };
            self.refused(identifier, None, origin, no)
        })?;
        Ok(Document {
            xml,
            how,
            url: wanted,
        })
    }

    /// `mdqImport(entityId, options)`.
    #[tracing::instrument(level = "debug", skip(self, asker))]
    pub(crate) fn import(
        &self,
        entity_id: &str,
        actor: &str,
        asker: Asker,
    ) -> Result<Map<String, Json>, Refused> {
        let deps = &self.shared.deps;
        let apps = &self.shared.registers.apps;
        let plain = |code, sentence: String| Refused {
            code,
            why: sentence.clone(),
            sentence,
        };
        let origin = match asker {
            Asker::Operator => Origin::Administrator,
            Asker::Request => Origin::Background,
        };
        let url = self.mdq_url(entity_id);
        if url.is_empty() {
            return Err(plain(
                codes::STS_SAML_0075,
                "saml2.mdqBaseUrl is not set in this realm, so there is no \
                 Metadata Query responder to ask."
                    .to_string(),
            ));
        }
        let anchored = self.has_anchors();
        let vouched = deps.mode.registers_from_metadata_query();
        let unchecked = deps
            .settings
            .value_of("saml2.mdqImportWithoutAnchors")
            .as_bool();
        if asker == Asker::Operator && !vouched && !anchored && !unchecked {
            let no = Refused {
                code: codes::STS_SAML_0084,
                why: "this realm is in product mode and has no metadata \
                      trust anchor to verify the answer with"
                    .to_string(),
                sentence: "This realm is in product mode and has no \
                           saml2.metadataTrustAnchors, so nothing could \
                           verify what the Metadata Query responder answers \
                           — and what it answers becomes the keys this \
                           service provider's requests are verified against \
                           and the addresses assertions are sent to. Set a \
                           trust anchor (the federation operator's metadata \
                           signing certificate), or turn on \
                           saml2.mdqImportWithoutAnchors after reading its \
                           warning. Nothing was fetched."
                    .to_string(),
            };
            return Err(self.refused(entity_id, None, origin, no));
        }
        let gated = asker == Asker::Request
            && !vouched
            && !self.was_registered(entity_id);
        if gated && !anchored {
            return Err(self.not_looked_up(entity_id));
        }
        let xml = self.fetch(&url).map_err(|(code, why)| {
            let no = Refused {
                code,
                why: format!("the MDQ responder did not answer: {why}"),
                sentence: format!(
                    "The Metadata Query responder did not answer for \
                     \"{entity_id}\": {why}."
                ),
            };
            self.refused(entity_id, None, origin, no)
        })?;
        let names = [entity_id.to_string()];
        let read = sp_metadata::parse(&xml, &names, Family::Saml2);
        let unusable = match &read {
            Err(why) => Some(why.clone()),
            Ok(parsed) if parsed.entity_id != entity_id => {
                Some(format!("it describes \"{}\"", parsed.entity_id))
            }
            Ok(_) => None,
        };
        if let Some(why) = unusable {
            let no = Refused {
                code: codes::STS_SAML_0052,
                why: format!("the MDQ answer is unusable: {why}"),
                sentence: format!(
                    "The Metadata Query responder's answer for \
                     \"{entity_id}\" is unusable: {why}."
                ),
            };
            return Err(self.refused(entity_id, None, origin, no));
        }
        if gated {
            let verdict = self
                .ruled(|rules| {
                    sp_metadata::vouched_by_realm(&xml, entity_id, rules)
                })
                .and_then(|verdict| verdict);
            if let Err(why) = verdict {
                self.note_refusal(
                    entity_id,
                    codes::STS_SAML_0081,
                    &format!(
                        "the answer did not verify against a realm trust \
                         anchor: {why}"
                    ),
                );
                return Err(plain(
                    codes::STS_SAML_0081,
                    format!(
                        "The Metadata Query responder's answer for \
                         \"{entity_id}\" was not registered: {why}."
                    ),
                ));
            }
        }
        let created = self.act(
            origin,
            |_| {
                if apps.load(entity_id).known {
                    return Ok(false);
                }
                let made = apps.create_application(&json!({
                    "identifier": entity_id,
                    "kind": "saml2-service-provider",
                    "protocol": "SAML 2.0",
                    "note": "imported from the Metadata Query responder",
                    "fields": { "samlEntityId": entity_id },
                }));
                match made.answer["ok"] == json!(true) {
                    true => Ok(true),
                    false => Err(plain(
                        made.code.unwrap_or(codes::STS_SAML_0054),
                        values_of(made.answer.get("errors")).join(" "),
                    )),
                }
            },
            || {
                plain(
                    codes::STS_SAML_0054,
                    "The directory was being changed by somebody else. Try \
                     again."
                        .to_string(),
                )
            },
        )?;
        let consumed =
            self.consume(entity_id, &xml, "mdq", actor, None, origin);
        let mut done = match consumed {
            Ok(done) => done,
            Err(no) => {
                if created {
                    self.take_back(entity_id, origin);
                }
                return Err(no);
            }
        };
        done.insert("url".to_string(), json!(url));
        done.insert("created".to_string(), json!(created));
        if !vouched && asker == Asker::Operator && !anchored {
            const WARNING: &str = "The document was consumed WITHOUT a \
                signature check (saml2.mdqImportWithoutAnchors is on and the \
                realm has no trust anchor). Its keys and endpoints are \
                whatever the responder answered.";
            let message =
                format!("{WARNING} {}", done["message"].as_str().unwrap_or(""));
            done.insert("warnings".to_string(), json!([WARNING]));
            done.insert("message".to_string(), json!(message));
            tracing::warn!(
                "saml2: imported \"{entity_id}\" from the Metadata Query \
                 responder with NO signature check \
                 (saml2.mdqImportWithoutAnchors)."
            );
        }
        Ok(done)
    }

    // An entry made for a document that was then not consumed.
    fn take_back(&self, entity_id: &str, origin: Origin) {
        let apps = &self.shared.registers.apps;
        let gone = self.act(
            origin,
            |_| {
                let out = apps.delete_application(
                    entity_id,
                    &json!({ "actor": "saml2 MDQ" }),
                );
                match out.answer["ok"] == json!(true) {
                    true => Ok(()),
                    false => {
                        let why = values_of(out.answer.get("errors")).join(" ");
                        Err(Refused::new(codes::STS_SAML_0054, why, ""))
                    }
                }
            },
            || {
                let why = "the directory never held still";
                Refused::new(codes::STS_SAML_0054, why, "")
            },
        );
        if let Err(why) = gone {
            tracing::warn!(
                "saml2: the entry made for \"{entity_id}\" could not be \
                 taken back: {}",
                why.why
            );
        }
    }

    // Usable ones. A list that cannot be read is none: nothing is fetched.
    fn has_anchors(&self) -> bool {
        self.ruled(|rules| {
            !sp_metadata::trust_anchors("", rules.realm_anchors, rules.policy)
                .is_empty()
        })
        .unwrap_or_else(|why| {
            tracing::warn!("saml2: the trust anchors were not read: {why}");
            false
        })
    }

    fn was_registered(&self, entity_id: &str) -> bool {
        let entry = self.shared.registers.apps.get(entity_id);
        entry.is_some_and(|e| {
            !e["registeredBy"].as_str().unwrap_or("").is_empty()
        })
    }

    fn not_looked_up(&self, entity_id: &str) -> Refused {
        self.note_refusal(
            entity_id,
            codes::STS_SAML_0080,
            "no saml2.metadataTrustAnchors in this realm; nothing was fetched",
        );
        let sentence = format!(
            "A lookup a request started may not register \"{entity_id}\" in \
             product mode without a trust anchor to verify the answer with. \
             Nothing was fetched."
        );
        Refused {
            code: codes::STS_SAML_0080,
            why: sentence.clone(),
            sentence,
        }
    }

    /// `queueMdqLookup(entityId)`: a lookup beside the request that named an
    /// unknown service provider, once in a refresh interval.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn queue_lookup(self: &Arc<Self>, entity_id: &str) {
        if entity_id.is_empty() || self.mdq_url(entity_id).is_empty() {
            return;
        }
        let mode = &self.shared.deps.mode;
        if !mode.registers_from_metadata_query()
            && !self.was_registered(entity_id)
            && !self.has_anchors()
        {
            self.not_looked_up(entity_id);
            return;
        }
        let (key, now) = (key_of(entity_id), now_ms());
        let interval = self.interval_ms();
        match self.kept().begin_lookup(&key, now, interval) {
            Lookup::Starts => {}
            Lookup::Known => return,
            Lookup::Full => {
                tracing::debug!(
                    "saml2: MDQ: {LOOKUPS_AT_ONCE} lookups are under way; \
                     \"{entity_id}\" is not looked up."
                );
                return;
            }
        }
        let (me, named) = (self.clone(), entity_id.to_string());
        let shared = self.shared.clone();
        let work = async move {
            let mine = me.clone();
            // Its own act, after the request's: no unit goes with it.
            let done = shared
                .waiting(String::new(), move || {
                    mine.import(&named, "", Asker::Request).map(|_| ())
                })
                .await;
            match done {
                Ok(Ok(())) => {}
                Ok(Err(no)) => tracing::debug!("saml2: MDQ: {}", no.why),
                Err(why) => tracing::warn!("saml2: MDQ lookup: {why}"),
            }
            me.kept().lookups.insert(key, (now_ms(), false));
        };
        // Nobody waits for it: a request the lookup is made for is refused.
        drop(unit::background(
            "an act of its own, after the request's",
            realm::run(realm::current(), work),
        ));
    }

    // `recordMdqRefusal()`.
    fn note_refusal(&self, entity_id: &str, code: ErrorCode, why: &str) {
        let now = iso(now_ms());
        let known = self.refusals.get(entity_id).is_some();
        if !known && self.refusals.len() >= REFUSALS_MAX {
            let oldest =
                self.refusals.entries().into_iter().min_by_key(|(_, row)| {
                    row["lastAt"].as_str().unwrap_or("").to_string()
                });
            if let Some((key, _)) = oldest {
                self.refusals.delete(&key);
            }
        }
        let before = self.refusals.get(entity_id);
        let at = realm::current_id();
        let first_at = before
            .as_ref()
            .map_or(json!(now), |row| row["firstAt"].clone());
        let count = before
            .as_ref()
            .and_then(|row| row["count"].as_u64())
            .unwrap_or(0);
        self.refusals.set(
            entity_id,
            json!({
                "realm": at,
                "entityId": entity_id,
                "errorCode": code.as_str(),
                "why": why,
                "firstAt": first_at,
                "lastAt": now,
                "count": count + 1,
            }),
        );
        if before.is_none() {
            self.shared.deps.audit.audit(&json!({
                "action": "saml2.metadata.mdq",
                "outcome": "refused",
                "errorCode": code.as_str(),
                "protocol": "SAML 2.0",
                "channel": "http",
                "target": entity_id,
                "summary": format!(
                    "A Metadata Query lookup a request started for \
                     \"{entity_id}\" registered nothing: {why}"),
                "detail": { "realm": at },
            }));
        }
        let first_here = {
            let mut kept = self.kept();
            kept.refused_since += 1;
            if kept.refusals_said_at == 0 {
                kept.refusals_said_at = now_ms();
            }
            kept.refusing.insert(at.clone())
        };
        if first_here {
            tracing::warn!(
                "{}saml2: realm \"{}\" is refusing Metadata Query lookups \
                 that requests start for unregistered entityIDs (product \
                 mode: {why}). Logged once; the entityIDs are listed on the \
                 SAML 2.0 page and summarised hourly.",
                tag(code),
                if at.is_empty() { "(default)" } else { &at }
            );
        }
        self.sum_up_refusals();
    }

    fn sum_up_refusals(&self) {
        let now = now_ms();
        let mut kept = self.kept();
        if kept.refused_since == 0 || now - kept.refusals_said_at < HOUR_MS {
            return;
        }
        tracing::warn!(
            "{}saml2: {} Metadata Query lookup(s) for unregistered entityIDs \
             refused since the last summary.",
            tag(codes::STS_SAML_0080),
            kept.refused_since
        );
        kept.refusals_said_at = now;
        kept.refused_since = 0;
    }

    /// `mdqRefusalList()`, the latest first.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn refusal_list(&self) -> Vec<Json> {
        let mut rows: Vec<Json> = self
            .refusals
            .entries()
            .into_iter()
            .map(|(_, row)| {
                json!({
                    "entityId": row["entityId"], "why": row["why"],
                    "firstAt": row["firstAt"], "lastAt": row["lastAt"],
                    "count": row["count"],
                })
            })
            .collect();
        rows.sort_by(|a, b| b["lastAt"].as_str().cmp(&a["lastAt"].as_str()));
        rows
    }

    /// `refreshStatus(identifier)`: the background refresh's last attempt.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn status(&self, identifier: &str) -> Json {
        match self.kept().attempts.get(&key_of(identifier)) {
            None => Json::Null,
            Some(a) => json!({
                "ok": a.ok,
                "lastAttemptAt": a.at,
                "lastSuccessAt": a.succeeded_at,
                "failingSince": a.failing_since,
                "failures": a.failures,
                "why": a.why,
            }),
        }
    }

    /// The refresher, as the scheduler's job.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn job(self: &Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            JOB,
            "SAML service provider metadata refresher",
            "Fetches again every service provider's metadata that is past \
             its cacheDuration, from its samlSpMetadataUrl or the MDQ \
             responder; a document past its validUntil is refused.",
            "saml/sp_metadata.ts",
            Schedule::EverySetting {
                key: "saml2.spMetadataRefreshIntervalS".to_string(),
                unit: Unit::S,
            },
        );
        let me = Arc::downgrade(self);
        job.run = Some(Arc::new(move |context| {
            let me = me.clone();
            Box::pin(async move {
                let me = me.upgrade().ok_or("the service is stopping")?;
                me.sweep(&*context.still_owner).await
            })
        }));
        job
    }

    // `sweepOnce()`: every realm, one after another.
    async fn sweep(
        self: &Arc<Self>,
        still_owner: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<Json, String> {
        self.shared.deps.oauth.reload_directory();
        let realms = self.shared.deps.registry.list();
        let there = realms.iter().map(|one| one.id.clone()).collect();
        self.kept().keep_realms(&there);
        let mut totals = Totals::default();
        for one in realms {
            realm::run(one, self.sweep_realm(still_owner, &mut totals)).await?;
        }
        self.sum_up();
        Ok(json!({
            "due": totals.due, "refreshed": totals.refreshed,
            "failed": totals.failed, "skipped": totals.skipped,
        }))
    }

    // `sweepRealm()`, in the ambient realm. Each service provider is worked
    // on by itself, so one that is refused, or a run that is taken away,
    // leaves those before it as they were written.
    async fn sweep_realm(
        self: &Arc<Self>,
        still_owner: &(dyn Fn() -> bool + Send + Sync),
        totals: &mut Totals,
    ) -> Result<(), String> {
        let me = self.clone();
        let due = self.shared.waiting(String::new(), move || me.due());
        for (identifier, consumed) in due.await? {
            owned(still_owner)?;
            totals.due += 1;
            self.refresh_due(&identifier, &consumed, still_owner, totals)
                .await?;
        }
        Ok(())
    }

    // The realm's service providers whose metadata is past its time, each
    // with when it was last consumed. What was kept of one that is gone goes.
    fn due(&self) -> Vec<(String, String)> {
        let all = self.shared.registers.apps.listing();
        let there = all.iter().map(|one| key_of(&one.record.identifier));
        self.kept().keep_attempts(&there.collect());
        let settings = &self.shared.deps.settings;
        if !settings.value_of("saml2.spMetadataRefresh").as_bool() {
            return Vec::new();
        }
        all.into_iter()
            .filter(|one| {
                let fresh = self.freshness(&one.record.fields);
                fresh.refreshable && matches!(fresh.state, "stale" | "expired")
            })
            .map(|one| {
                let at = one.record.fields.get("samlSpMetadataConsumedAt");
                (one.record.identifier.clone(), first_of(at))
            })
            .collect()
    }

    // One service provider: the claim, then the fetch with no turn and no
    // unit held, then the write as a unit of its own.
    async fn refresh_due(
        self: &Arc<Self>,
        identifier: &str,
        consumed: &str,
        still_owner: &(dyn Fn() -> bool + Send + Sync),
        totals: &mut Totals,
    ) -> Result<(), String> {
        const BACKGROUND: Origin = Origin::Background;
        let deps = &self.shared.deps;
        let at = realm::current_id();
        let value = format!("{at}\n{identifier}\n{consumed}");
        let ttl = self.interval_ms().max(1) as f64;
        if deps.claims.claim(JOB, &value, &at, ttl).await.is_err() {
            totals.skipped += 1;
            return Ok(());
        }
        let (me, named) = (self.clone(), identifier.to_string());
        let got = self
            .shared
            .waiting(String::new(), move || me.fetch_for(&named, BACKGROUND))
            .await?;
        // The responder may have taken its time.
        owned(still_owner)?;
        let done = match got {
            Err(no) => Err(no),
            Ok(got) => {
                let (me, named) = (self.clone(), identifier.to_string());
                let write = self.shared.waiting(String::new(), move || {
                    let by = "saml2 refresher";
                    me.consume(&named, &got.xml, got.how, by, None, BACKGROUND)
                        .map(|_| ())
                });
                let ended = deps.units.run("saml2 refresh", write, |out| {
                    matches!(out, Ok(Ok(())))
                });
                match ended.await {
                    Ended::Committed(out) | Ended::RolledBack(out) => out?,
                    Ended::Refused(_, no) => Err(Refused::new(
                        codes::STS_SAML_0054,
                        format!("the refreshed entry was not stored: {no}"),
                        "",
                    )),
                }
            }
        };
        match done {
            Ok(()) => totals.refreshed += 1,
            Err(_) => totals.failed += 1,
        }
        self.note_attempt(identifier, done.err());
        Ok(())
    }

    // `recordRefresh()`: said when it changes, not each time.
    fn note_attempt(&self, identifier: &str, failed: Option<Refused>) {
        let now = iso(now_ms());
        let key = key_of(identifier);
        let ok = failed.is_none();
        let why = failed.as_ref().map(|no| no.why.clone()).unwrap_or_default();
        let before = {
            let mut kept = self.kept();
            let before = kept.attempts.get(&key).cloned();
            let failing = before.as_ref().filter(|b| !b.ok);
            let row = Attempt {
                ok,
                at: now.clone(),
                succeeded_at: match (&before, ok) {
                    (_, true) => now.clone(),
                    (Some(b), false) => b.succeeded_at.clone(),
                    (None, false) => String::new(),
                },
                failing_since: match (ok, failing) {
                    (true, _) => String::new(),
                    (false, Some(b)) => b.failing_since.clone(),
                    (false, None) => now,
                },
                failures: match (ok, failing) {
                    (true, _) => 0,
                    (false, b) => b.map_or(0, |b| b.failures) + 1,
                },
                why: why.clone(),
            };
            kept.put_attempt(key, row);
            before
        };
        if before.as_ref().is_some_and(|b| b.ok == ok) {
            return;
        }
        let code = codes::STS_SAML_0076;
        self.shared.deps.audit.audit(&json!({
            "action": "saml2.metadata.refresh",
            "outcome": if ok { "success" } else { "failure" },
            "errorCode": if ok { "" } else { code.as_str() },
            "protocol": "SAML 2.0",
            "channel": "internal",
            "target": identifier,
            "summary": format!(
                "The background refresh of \"{identifier}\"'s metadata {}",
                match (ok, before.is_some()) {
                    (true, true) => "succeeded again".to_string(),
                    (true, false) => "succeeded".to_string(),
                    (false, _) => format!("started failing: {why}"),
                }
            ),
            "detail": {
                "realm": realm::current_id(),
                "cause": failed.map_or("", |no| no.code.as_str()),
            },
        }));
        if ok {
            tracing::info!(
                "saml2: the metadata of \"{identifier}\" was refreshed in \
                 the background."
            );
        } else {
            tracing::warn!(
                "{}saml2: the background refresh of \"{identifier}\"'s \
                 metadata is failing ({why}). The last good document stays \
                 in force until its validUntil; this is logged once, and \
                 again only when it recovers.",
                tag(code)
            );
        }
    }

    // `summarise()`: once an hour, what still fails.
    fn sum_up(&self) {
        let now = now_ms();
        {
            let mut kept = self.kept();
            let failing: Vec<String> = kept
                .attempts
                .iter()
                .filter(|(_, a)| !a.ok)
                .map(|(key, _)| key.replace('\0', "/"))
                .collect();
            let due = now - kept.failures_said_at >= HOUR_MS;
            if !failing.is_empty() && due {
                kept.failures_said_at = now;
                let shown: Vec<_> = failing.iter().take(10).cloned().collect();
                tracing::warn!(
                    "{}saml2: {} service provider metadata refresh(es) still \
                     failing: {}{}.",
                    tag(codes::STS_SAML_0076),
                    failing.len(),
                    shown.join(", "),
                    if failing.len() > 10 { ", …" } else { "" }
                );
            }
        }
        self.sum_up_refusals();
    }
}

/// What a run of the refresher did.
#[derive(Default)]
struct Totals {
    due: u64,
    refreshed: u64,
    failed: u64,
    skipped: u64,
}

fn owned(still_owner: &(dyn Fn() -> bool + Send + Sync)) -> Result<(), String> {
    still_owner()
        .then_some(())
        .ok_or_else(|| "this node no longer owns the run".to_string())
}

// `replaceSamlMetadataFields()`: the document's values onto the entry's.
// An address an operator declared stays; one the last document wrote goes,
// unless this one names it again.
fn apply(fields: &mut Map<String, Json>, plan: &Plan) {
    const ACS: &str = "samlAssertionConsumerService";
    const SLO: &str = "samlSingleLogoutService";
    for (name, value) in &plan.replacements {
        let list = values_of(Some(value));
        let retire = match name.as_str() {
            ACS => &plan.retire_acs,
            SLO => &plan.retire_slo,
            _ => {
                let many = Tables::get()
                    .attribute(name)
                    .is_some_and(|row| row.kind == "multi");
                match list.first() {
                    None => {
                        fields.remove(name);
                    }
                    Some(one) => {
                        let held = if many { json!(list) } else { json!(one) };
                        fields.insert(name.clone(), held);
                    }
                }
                continue;
            }
        };
        let gone = |one: &String| retire.contains(one) && !list.contains(one);
        let mut kept = values_of(fields.get(name));
        kept.retain(|one| !gone(one));
        for one in retire.iter().filter(|one| gone(one)).chain(&list) {
            unmark(fields, name, one);
        }
        for one in &list {
            if !kept.contains(one) {
                kept.push(one.clone());
            }
        }
        if kept.is_empty() {
            fields.remove(name);
        } else {
            fields.insert(name.clone(), json!(kept));
        }
    }
    let observed = first_of(fields.get(OBSERVED_CERTIFICATE_ATTRIBUTE));
    let registered = values_of(fields.get("samlSigningCertificate"));
    if registered.contains(&observed) {
        fields.remove(OBSERVED_CERTIFICATE_ATTRIBUTE);
    }
}

// `clearObservedMark()`: the address is registered, no longer only seen.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn unmark(fields: &mut Map<String, Json>, name: &str, value: &str) {
    let mark = format!("{name} {value}");
    let mut held = values_of(fields.get(OBSERVED_ADDRESS_ATTRIBUTE));
    held.retain(|one| *one != mark);
    if held.is_empty() {
        fields.remove(OBSERVED_ADDRESS_ATTRIBUTE);
    } else {
        fields.insert(OBSERVED_ADDRESS_ATTRIBUTE.to_string(), json!(held));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod job_tests;

/// A document written on an application's page, or given as it is created.
/// The act it is part of holds the register and has not been written back,
/// so the document joins that act, in that register: an act of its own would read the store
/// again and lose what the first had made.
impl DocumentConsumer for Metadata {
    fn consumed_in(
        &self,
        apps: &ApplicationRegistry,
        identifier: &str,
        text: &str,
        actor: &str,
        create: bool,
    ) -> Json {
        // Node's create consumes with no cap and no actor.
        let (actor, sized) = match create {
            true => ("", Ok(())),
            false => (actor, self.sized(identifier, text, None)),
        };
        let given = Given {
            identifier,
            xml: text,
            how: "upload",
            actor,
            family: None,
            origin: Origin::Administrator,
        };
        let done =
            sized.and_then(|()| self.said(&given, self.written(apps, &given)));
        match done {
            Ok(done) => Json::Object(done),
            Err(no) => json!({ "ok": false, "errors": [no.sentence] }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(value: Json) -> Map<String, Json> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn lookups_strangers_ask_for_are_bounded() {
        let mut kept = Kept::default();
        let n = LOOKUPS_AT_ONCE;
        for i in 0..n {
            let key = format!("\0sp-{i}");
            assert_eq!(kept.begin_lookup(&key, 0, 1000), Lookup::Starts);
        }
        assert_eq!(kept.begin_lookup("\0sp-0", 0, 1000), Lookup::Known);
        // One too many is not remembered, and may start once one ended.
        assert_eq!(kept.begin_lookup("\0late", 0, 1000), Lookup::Full);
        assert_eq!(kept.lookups.len(), n);
        for (_, runs) in kept.lookups.values_mut() {
            *runs = false;
        }
        assert_eq!(kept.begin_lookup("\0late", 0, 1000), Lookup::Starts);
        // However many names are made up, so many are kept.
        for i in 0..3 * LOOKUPS_KEPT {
            let key = format!("\0made-up-{i}");
            assert_eq!(kept.begin_lookup(&key, 1, 1000), Lookup::Starts);
            kept.lookups.insert(key, (1, false));
        }
        assert_eq!(kept.lookups.len(), LOOKUPS_KEPT);
        // The one that runs was never the one to go.
        assert!(kept.lookups["\0late"].1);
        kept.begin_lookup("\0later", 5000, 1000);
        assert_eq!(kept.lookups.len(), 2);
    }

    #[test]
    fn attempts_go_with_their_application_and_their_realm() {
        let mut kept = Kept::default();
        let mine = |name: &str| key_of(name);
        for key in [mine("a"), mine("b"), "gone\0a".to_string()] {
            kept.put_attempt(key, Attempt::default());
        }
        kept.keep_attempts(&HashSet::from([mine("a")]));
        assert!(!kept.attempts.contains_key(&mine("b")));
        assert_eq!(kept.attempts.len(), 2);
        kept.keep_realms(&HashSet::from([realm::current_id()]));
        assert_eq!(kept.attempts.len(), 1);
        for i in 0..=ATTEMPTS_KEPT {
            kept.put_attempt(format!("r\0{i}"), Attempt::default());
        }
        assert_eq!(kept.attempts.len(), ATTEMPTS_KEPT);
    }

    #[test]
    fn a_new_document_replaces_only_what_the_last_one_wrote() {
        let mut fields = map(json!({
            "samlAssertionConsumerService":
                ["https://sp/mine", "https://sp/old", "https://sp/both"],
            "appReturnAddressObserved": [
                "samlAssertionConsumerService https://sp/new",
                "samlAssertionConsumerService https://sp/seen",
            ],
            "samlObservedSigningCertificate": "AAAA",
            "samlSpNameIdFormat": ["urn:one"],
        }));
        let plan = Plan {
            replacements: map(json!({
                "samlAssertionConsumerService":
                    ["https://sp/both", "https://sp/new"],
                "samlSigningCertificate": ["AAAA", "BBBB"],
                "samlSpNameIdFormat": [],
            })),
            retire_acs: vec![
                "https://sp/old".to_string(),
                "https://sp/both".to_string(),
            ],
            ..Plan::default()
        };
        apply(&mut fields, &plan);
        assert_eq!(
            Json::Object(fields),
            json!({
                "samlAssertionConsumerService":
                    ["https://sp/mine", "https://sp/both", "https://sp/new"],
                "appReturnAddressObserved":
                    ["samlAssertionConsumerService https://sp/seen"],
                "samlSigningCertificate": ["AAAA", "BBBB"],
            })
        );
    }
}
