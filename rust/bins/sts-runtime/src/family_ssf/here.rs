// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `sts-ssf`'s ports over the runtime: what the library reads of the
//! settings, the clock, the directory, the registers, the sessions and the
//! realm's keys, in the ambient realm.
//!
//! One [`Here`] is made for one operation and carries what an audit row says
//! of it: the channel it came by.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::settings::{SettingValue, Source};
use sts_crypto::algorithms::{Registry, Surface as Spelled};
use sts_crypto::keys::JwsKey;
use sts_crypto::signature_policy;
use sts_directory::{Directory as Tree, EntryExt};
use sts_registers::applications::checks;
use sts_registers::applications::record::values_of;
use sts_registers::applications::tables::Tables;
use sts_registers::port::Settings as _;
use sts_ssf::application_sessions::{
    self as app_sessions, GrantBy, HeldSession, Scope, SessionsHeld,
};
use sts_ssf::owner::{Reach, ReceiverApp, Receivers};
use sts_ssf::ports::{Audit, AuditRow, Clock, People, Random, Settings, World};
use sts_ssf::push::{Network, PushPolicy};
use sts_ssf::register::StoreError;
use sts_ssf::risc::Risc;
use sts_ssf::set::{OwnKeys, SetSigner, Signing, SET_TYPE};

use super::changes::Lines;
use super::dial::Partners;
use super::once::Taking;
use super::send::Pushes;
use super::stores::{object, Object, Stores};
use crate::admin_api::RegSettings;
use crate::family::Shared;
use crate::family_oid4vc::keys::{HeaderUse, Keys};

/// `DEVICE_LABEL` of `oauth-oidc/pairwise_subjects.ts`.
const DEVICE_LABEL: &str = "oidc-pairwise-device-id";

const SET_CERTIFICATE: HeaderUse =
    HeaderUse::new("ssf.setCertificateHeader", "none", false);

/// How a kid that is a thumbprint URI begins (`keys.kidFormat`).
const THUMBPRINT_KID: &str = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";

/// One operation, in the ambient realm.
#[derive(Clone)]
pub(super) struct Here {
    pub shared: Arc<Shared>,
    pub keys: Arc<Keys>,
    pub stores: Arc<Stores>,
    pub pushes: Arc<Pushes>,
    pub partners: Arc<Partners>,
    pub taking: Arc<Taking>,
    pub lines: Arc<Lines>,
    /// `http`, `poll` or `internal`.
    pub channel: &'static str,
}

fn json_of(value: SettingValue) -> Json {
    match value {
        SettingValue::Text(t) => json!(t),
        SettingValue::Int(n) => json!(n),
        SettingValue::Bool(b) => json!(b),
        SettingValue::List(l) => json!(l),
    }
}

impl Here {
    // A hot path, so it carries no span.
    pub fn world(&self) -> World<'_> {
        World {
            settings: self,
            clock: self,
            random: self,
            people: self,
            audit: self,
        }
    }

    // A hot path, so it carries no span.
    pub fn endpoints(&self) -> PushPolicy<'_> {
        PushPolicy {
            world: self.world(),
            network: self,
        }
    }

    // A hot path, so it carries no span.
    pub fn on(&self, key: &str) -> bool {
        self.shared.deps.settings.value_of(key).as_bool()
    }

    // A hot path, so it carries no span.
    pub fn number(&self, key: &str) -> i64 {
        self.shared.deps.settings.value_of(key).as_int()
    }

    // A hot path, so it carries no span.
    pub fn text(&self, key: &str) -> String {
        let value = self.shared.deps.settings.value_of(key);
        value.as_str().to_string()
    }

    /// A question of the mode; `product`'s answer where it cannot be told.
    /// A hot path, so it carries no span.
    pub fn mode(&self, name: &str, product: bool) -> bool {
        self.shared.deps.mode.predicate(name).unwrap_or(product)
    }

    // A hot path, so it carries no span.
    pub fn signal_mode(&self) -> sts_ssf::transmitters::SignalMode {
        let mode = &self.shared.deps.mode;
        sts_ssf::transmitters::SignalMode {
            refuses_unverified: mode.refuses_unverified_signals(),
            observes_only: mode.observes_signals_only(),
        }
    }

    // A hot path, so it carries no span.
    pub fn read<R: Default>(&self, f: impl FnOnce(&Tree, usize) -> R) -> R {
        self.shared.door.read(f).unwrap_or_default()
    }

    /// `transmitterIssuer(req)`: `base` is the request's, and with no
    /// request `ownBaseUrl()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issuer(&self, base: Option<&str>) -> String {
        let d = &self.shared.deps;
        let base = match base {
            Some(base) => base.to_string(),
            None => self.own_base_url(),
        };
        sts_ssf::push::transmitter_issuer(
            &self.text("ssf.issuer"),
            d.settings.source_named("ssf.issuer") == Source::Realm,
            &d.registry.current_prefix(),
            &base,
        )
    }

    /// `ownBaseUrl()`: with the realm's prefix.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn own_base_url(&self) -> String {
        let pinned = self.text("global.publicBaseUrl");
        let pinned = pinned.trim().trim_end_matches('/');
        let origin = if pinned.is_empty() {
            self.loopback_origin()
        } else {
            pinned.to_string()
        };
        format!("{origin}{}", self.shared.deps.registry.current_prefix())
    }

    /// The audit row of a route or a job, in this operation's channel.
    /// A hot path, so it carries no span.
    pub fn audit(&self, row: Json) {
        let mut row = object(row);
        for (name, value) in [
            ("category", "signals"),
            ("protocol", "SSF"),
            ("channel", self.channel),
        ] {
            row.entry(name).or_insert_with(|| json!(value));
        }
        if self.shared.deps.audit.audit(&Json::Object(row)).is_none() {
            tracing::debug!("ssf: an audit row was not kept.");
        }
    }

    /// The people whose entry holds this address. Node reads an index; the
    /// directory here has none, so the realm's people are looked through.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn people_with_mail(&self, mail: &str) -> Vec<String> {
        let wanted = mail.trim().to_lowercase();
        if wanted.is_empty() {
            return Vec::new();
        }
        self.read(|t, r| {
            t.realms()[r]
                .entries
                .values()
                .filter(|e| t.is_person_dn(r, &e.dn))
                .filter(|e| {
                    e.values("mail")
                        .iter()
                        .any(|one| one.trim().to_lowercase() == wanted)
                })
                .map(Tree::person_name_of)
                .collect()
        })
    }

    fn held(id: &str, row: Json) -> HeldSession {
        let text = |value: &Json| value.as_str().unwrap_or("").to_string();
        let user = &row["user"];
        let subject = text(&row["subjectId"]);
        HeldSession {
            id: id.to_string(),
            username: text(&user["username"]),
            subject_id: if subject.is_empty() {
                text(&user["sub"])
            } else {
                subject
            },
            chosen: row["chosen"] != json!(false),
            expires_ms: row["expires"].as_f64().unwrap_or(0.0),
            row: object(row),
        }
    }

    /// A session as [`app_sessions`] reads it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held_session(session: &Json) -> HeldSession {
        let id = session["id"].as_str().unwrap_or("").to_string();
        Self::held(&id, session.clone())
    }

    /// The realm's key set, where it has one.
    fn key_set(&self) -> Option<sts_store::key_sets::KeySet> {
        self.shared
            .deps
            .persistence
            .key_sets()?
            .open(&realm::current_id())
    }

    // `SignaturePolicy.defaultJoseAlg()`.
    fn default_algorithm(&self) -> String {
        let policy = signature_policy::installed();
        let listed =
            self.shared.deps.settings.value_of("keys.signingAlgorithms");
        let registry = Registry::get();
        let names: Vec<String> = if listed.as_list().is_empty() {
            let mut all = vec!["RS256".to_string()];
            all.extend(registry.jose_names(|_| true));
            all
        } else {
            listed.as_list().to_vec()
        };
        names
            .into_iter()
            .find(|alg| {
                registry
                    .by_spelling(Spelled::Jose, alg)
                    .is_some_and(|row| row.family != "hmac")
                    && policy.sign_cause(Spelled::Jose, alg).is_none()
            })
            .unwrap_or_else(|| "RS256".to_string())
    }
}

impl Here {
    /// `events.signingAlgorithm()`: what a SET is signed with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn signing_algorithm(&self) -> String {
        self.usable_algorithm(&self.text("ssf.signingAlgorithm"))
    }
}

impl Settings for Here {
    fn value(&self, key: &str) -> Json {
        RegSettings(self.shared.deps.settings.clone()).value(key)
    }
    fn in_force(&self, key: &str) -> Json {
        json_of(self.shared.deps.mode.value_in_force(key))
    }
    fn invents_claim_values(&self) -> bool {
        self.mode("inventsClaimValues", false)
    }
}

impl Clock for Here {
    fn now_ms(&self) -> i64 {
        chrono::Utc::now().timestamp_millis()
    }
}

impl Random for Here {
    // `helpers.randomId(n)`.
    fn id(&self, bytes: usize) -> String {
        let drawn = sts_crypto::random::random_bytes(bytes);
        sts_crypto::b64::encode(&sts_crypto::random::or_stop(drawn))
    }
}

impl People for Here {
    fn subject_for_name(&self, name: &str) -> String {
        self.read(|t, _| t.subject_for_name(&realm::current_id(), name))
    }
    fn name_for_subject(&self, sub: &str) -> String {
        self.read(|t, _| t.name_for_subject(&realm::current_id(), sub))
    }
    fn invented_mail_of(&self, name: &str) -> String {
        self.shared.deps.registry.invented_mail_of(name)
    }
}

impl Audit for Here {
    fn record(&self, row: AuditRow) {
        let mut out = json!({
            "action": row.action,
            "protocol": row.protocol,
            "target": row.target,
            "summary": row.summary,
            "detail": row.detail,
        });
        // The library's rows that are no answer to a request.
        if matches!(row.action, "ssf.event.act") {
            out["channel"] = json!("internal");
        }
        if let Some(code) = row.code {
            out["errorCode"] = json!(code.as_str());
            out["outcome"] = json!(match (row.action, code) {
                ("protocol.failure", codes::STS_SSF_0031) => "error",
                ("protocol.failure", _) => "refused",
                _ => "failure",
            });
        }
        self.audit(out);
    }
}

impl Network for Here {
    fn loopback_origin(&self) -> String {
        let bound = self.text("global.host");
        let host = match bound.as_str() {
            "" | "0.0.0.0" => "127.0.0.1".to_string(),
            "::" | "[::]" => "[::1]".to_string(),
            other if other.contains(':') && !other.starts_with('[') => {
                format!("[{other}]")
            }
            other => other.to_string(),
        };
        let scheme = if self.on("global.https") {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{host}:{}", self.number("global.port"))
    }
    fn dials_plain_http(&self) -> bool {
        self.mode("dialsPlainHttpOutbound", false)
    }
    fn skips_tls_verification(&self) -> bool {
        self.mode("skipsOutboundTlsVerification", false)
    }
}

impl Receivers for Here {
    // `applications.ssfAllowedEventsFor()` and `ssfSettingFor()`
    // (`findSsfOwner()`).
    fn application(
        &self,
        principal: &str,
    ) -> Result<Option<ReceiverApp>, StoreError> {
        let apps = &self.shared.registers.apps;
        let lower = |attributes: &Object| -> Object {
            attributes
                .iter()
                .map(|(k, v)| (k.to_lowercase(), v.clone()))
                .collect()
        };
        let entry = match apps.read_application(principal) {
            Some(direct) => Some(lower(&direct.attributes)),
            None => apps
                .all_applications()
                .into_iter()
                .map(|one| lower(&one.attributes))
                .find(|one| {
                    values_of(one.get("ssfreceiverid"))
                        .iter()
                        .any(|id| id == principal)
                }),
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        let all = |name: &str| values_of(entry.get(&name.to_lowercase()));
        let first =
            |name: &str| all(name).into_iter().next().filter(|v| !v.is_empty());
        let identifier = first("appIdentifier")
            .or_else(|| first("cn"))
            .unwrap_or_else(|| principal.to_string());
        let mut names: Vec<String> = Vec::new();
        for (attribute, _) in checks::uris::identifier_attributes() {
            for one in all(&attribute) {
                if !one.is_empty() && !names.contains(&one) {
                    names.push(one);
                }
            }
        }
        let mut settings = Object::new();
        for row in &Tables::get().schema.attributes {
            if !row.strict_override || row.overrides.is_empty() {
                continue;
            }
            let Some(raw) = first(&row.name)
                .map(|raw| raw.trim().to_string())
                .filter(|raw| !raw.is_empty())
            else {
                continue;
            };
            let key = row.overrides.as_str();
            match apps.env().parse_as(key, &raw) {
                Ok(value) => {
                    let value = apps.env().in_force(key, &value);
                    settings.insert(key.to_string(), value);
                }
                Err(problem) => tracing::warn!(
                    "{}applications: {identifier} overrides {key} with \
                     \"{raw}\", which is not usable \u{2014} {problem}. The \
                     service-wide value is used.",
                    tag(codes::STS_REG_0025)
                ),
            }
        }
        Ok(Some(ReceiverApp {
            identifier,
            allowed_events: all("ssfAllowedEvents"),
            receiver_ids: all("ssfReceiverId"),
            names,
            kinds: all("appKind"),
            settings,
        }))
    }
}

impl Reach for Here {
    fn local_subject(&self, sub: &str) -> String {
        match &self.shared.deps.oauth.userinfo.pairwise {
            Some(pairwise) => pairwise.local_for(sub),
            None => String::new(),
        }
    }
    fn told_subject(&self, client: &str, sub: &str) -> Option<String> {
        let pairwise = self.shared.deps.oauth.userinfo.pairwise.as_ref()?;
        let config = pairwise.clients.client_config_of(client);
        if config["subject_type"] != json!("pairwise") {
            return None;
        }
        pairwise
            .subject_for(client, sub, "")
            .inspect_err(|why| tracing::warn!("ssf: {why}"))
            .ok()
    }
    fn subject_at(
        &self,
        client: &str,
        sub: &str,
        session: &str,
    ) -> Result<String, StoreError> {
        match &self.shared.deps.oauth.userinfo.pairwise {
            Some(pairwise) => pairwise
                .subject_for(client, sub, session)
                .map_err(StoreError),
            None => Ok(sub.to_string()),
        }
    }
    // `pairwiseSubjects.deviceIdFor(client, device, true)`.
    fn device_at(
        &self,
        client: &str,
        device: &str,
    ) -> Result<String, StoreError> {
        let Some(pairwise) = &self.shared.deps.oauth.userinfo.pairwise else {
            return Ok(device.to_string());
        };
        if device.is_empty() || client.is_empty() {
            return Ok(device.to_string());
        }
        let config = pairwise.clients.client_config_of(client);
        match config["subject_type"].as_str() {
            Some("ephemeral") => Ok(String::new()),
            Some("pairwise") => {
                let sector =
                    sts_oauth::pairwise::PairwiseSubjects::sector_of(&config);
                if sector.is_empty() {
                    return Ok(String::new());
                }
                sts_crypto::secrets::derive_shared_credential(
                    &(pairwise.secret)(),
                    DEVICE_LABEL,
                    &[&realm::current_id(), &sector, device],
                )
                .map_err(|e| StoreError(e.to_string()))
            }
            _ => Ok(device.to_string()),
        }
    }
    fn account_of(&self, subject: &Json) -> String {
        let mut rows = self.stores.risc_rows();
        Risc::new(self.world(), &mut rows).account_id_of(subject)
    }
    fn in_application_scope(&self, record: &Object, subject: &Json) -> bool {
        let scope = app_sessions::scope(
            self.world(),
            self,
            self,
            record,
            Some(subject),
        );
        scope != Scope::Out && !self.gnap_refuses(record, subject)
    }
}

impl Here {
    // GNAP's subject scope, of a stream one of its applications owns: the
    // person is found as this family finds the person of any subject.
    fn gnap_refuses(&self, record: &Object, subject: &Json) -> bool {
        let one = match subject["format"].as_str() {
            Some("complex") => &subject["user"],
            _ => subject,
        };
        let sub = one["sub"].as_str().or_else(|| one["uri"].as_str());
        let mut person = People::name_for_subject(self, sub.unwrap_or(""));
        if person.is_empty() && one.is_object() {
            person = Reach::account_of(self, one);
        }
        let owner = record["createdBy"].as_str().unwrap_or("");
        let gnap = &self.shared.deps.oauth.gnap;
        gnap.stream_covers(owner, subject, &person) == Some(false)
    }
}

impl SessionsHeld for Here {
    fn held_under(
        &self,
        username: &str,
        subject_id: &str,
    ) -> Result<Vec<HeldSession>, StoreError> {
        let store = self.shared.deps.sessions.store();
        let view = store.in_realm(&realm::current_id());
        Ok(view
            .pick(|_, row| {
                let is = |wanted: &str, held: &Json| {
                    !wanted.is_empty() && held.as_str() == Some(wanted)
                };
                is(username, &row["user"]["username"])
                    || is(subject_id, &row["subjectId"])
            })
            .into_iter()
            .map(|(id, row)| Self::held(&id, row))
            .collect())
    }
    fn by_id(&self, id: &str) -> Result<Option<HeldSession>, StoreError> {
        let found = self.shared.deps.sessions.session_by_id(id);
        Ok(found.map(|row| Self::held(id, row)))
    }
    fn grant_client(
        &self,
        by: GrantBy<'_>,
    ) -> Result<Option<String>, StoreError> {
        let gnap = &self.shared.deps.oauth.gnap;
        Ok(match by {
            GrantBy::Id(id) => gnap.client_of(Some(id), ""),
            GrantBy::TokenJti(jti) => gnap.client_of(None, jti),
        })
    }
    fn has_live_grant(
        &self,
        client: &str,
        username: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.shared.deps.oauth.gnap.has_live_grant(client, username))
    }
    fn account_of(&self, subject: &Json) -> Result<String, StoreError> {
        Ok(Reach::account_of(self, subject))
    }
    fn person_by_mail(&self, mail: &str) -> Result<String, StoreError> {
        let mut found = self.people_with_mail(mail);
        // An address of two people names neither.
        Ok(match found.len() {
            1 => found.remove(0),
            _ => String::new(),
        })
    }
    fn ended(&self, id: &str) -> Result<Option<Object>, StoreError> {
        Ok(self.stores.ended.get(id).map(object))
    }
    fn ended_under(&self, key: &str) -> Result<Vec<Object>, StoreError> {
        let view = self.stores.ended.in_realm(&realm::current_id());
        Ok(view
            .pick(|_, row| {
                let text = |name: &str| row[name].as_str().unwrap_or("");
                app_sessions::person_keys(text("username"), text("subjectId"))
                    .iter()
                    .any(|one| one == key)
            })
            .into_iter()
            .map(|(id, row)| {
                let mut row = object(row);
                row.entry("id").or_insert_with(|| json!(id));
                row
            })
            .collect())
    }
    fn change_ended(
        &self,
        id: &str,
        work: &mut dyn FnMut(&mut Option<Object>),
    ) -> Result<(), StoreError> {
        self.stores.row(&self.stores.ended, id, work);
        Ok(())
    }
    fn keep_ended(&self, keep: usize) -> Result<(), StoreError> {
        let view = self.stores.ended.in_realm(&realm::current_id());
        if view.len() <= keep {
            return Ok(());
        }
        let mut all: Vec<(f64, String)> = Vec::new();
        view.retain(|id, row| {
            let at = row["endedAt"].as_f64().unwrap_or(0.0);
            all.push((at, id.to_string()));
            true
        });
        all.sort_by(|a, b| a.0.total_cmp(&b.0));
        let over = all.len().saturating_sub(keep);
        for (_, id) in all.into_iter().take(over) {
            view.delete(&id);
        }
        Ok(())
    }
}

impl SetSigner for Here {
    fn usable_algorithm(&self, asked: &str) -> String {
        let policy = signature_policy::installed();
        match policy.sign_cause(Spelled::Jose, asked) {
            None => asked.to_string(),
            Some(cause) => {
                let instead = self.default_algorithm();
                tracing::warn!(
                    "{}helpers: the \"{}\" realm signs with {instead} where a \
                     setting names {asked}: {}",
                    tag(codes::STS_KEYS_0178),
                    realm::current_id(),
                    cause.message
                );
                instead
            }
        }
    }
    // `signSet()`: with the certificate members the realm chose for a SET.
    fn sign<'a>(&'a self, claims: &'a Object, alg: &'a str) -> Signing<'a> {
        Box::pin(async move {
            // Certified first, so the realm's first SET names its chain.
            let quantum = sts_store::key_sets::is_pq_alg(alg);
            let certifier = &self.shared.deps.certifier;
            certifier.set(&realm::current_id(), quantum).await?;
            let key = self.keys.realm_key(alg).await;
            let key = key.map_err(|e| e.to_string())?;
            // The chain is one address, whichever realm signed.
            let base = self.own_base_url();
            let prefix = self.shared.deps.registry.current_prefix();
            let origin = base.strip_suffix(&prefix).unwrap_or(&base);
            let mut header = Object::new();
            header.insert("typ".into(), json!(SET_TYPE));
            header.extend(self.keys.certificate_header(
                SET_CERTIFICATE,
                &key,
                origin,
            ));
            let payload = Json::Object(claims.clone());
            key.jws(header, &payload).await.map_err(|e| e.to_string())
        })
    }
}

impl OwnKeys for Here {
    // `kidNamesKey()`: by the kid a key is published under, or by its own.
    fn key_for(&self, kid: &str, alg: &str) -> Option<JwsKey> {
        let now = Clock::now_ms(self) as f64;
        let curve = self.text("oauth2.eddsaCurve");
        let set = self.key_set()?;
        let Some(print) = kid.strip_prefix(THUMBPRINT_KID) else {
            return set.own_key_for(kid, alg, &curve, now);
        };
        let named = |key: &JwsKey| {
            let jwk = key.public_jwk().ok().flatten();
            let own = jwk.as_ref().and_then(sts_oauth::dpop::thumbprint);
            own.is_some_and(|own| own == print)
        };
        let held = set.own_candidates_for(alg, &curve, now);
        held.into_iter()
            .map(|(_, key)| key)
            .find(named)
            .or_else(|| {
                let (key, _) = set.signer_for(alg, &curve).ok()?;
                named(&key).then_some(key)
            })
    }
}
