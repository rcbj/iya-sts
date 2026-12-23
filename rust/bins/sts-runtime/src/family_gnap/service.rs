// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A GRANT IS DECIDED WITH: `sts-gnap`'s ports over the runtime's own
//! stores, registers, sessions, consent, policy and trust.
//!
//! A [`World`] is one request's. Its work runs on the blocking pool
//! (`Shared::waiting`), where it may wait for a write of the directory.
//!
//! A PORT WITH NOTHING BEHIND IT REFUSES. They are: a SAML assertion, either
//! way; an issuance whose risk has to be decided on; and mail to a resource
//! owner. Each says so where it is.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde_json::{json, Map, Value as Json};
use sts_authn::ports::{Accounts as _, People as _};
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::settings::SettingValue;
use sts_core::unit;
use sts_crypto::algorithms::SignaturePolicy;
use sts_crypto::secrets::derive_shared_credential;
use sts_directory::funnel::LEGACY_SUBJECT_PREFIX;
use sts_gnap::application::Application;
use sts_gnap::approval::{ApprovalPorts, ApprovalSettings, Screen};
use sts_gnap::delegation::{
    ActRow, ActorNames, Asked, Decision, DelegationPorts,
};
use sts_gnap::js;
use sts_gnap::keys::{CertificateRules, Held, PresentedKey};
use sts_gnap::ownership::{
    DirectoryFacts, Fetched, OwnershipPorts, MAX_CACHED_OWNERS,
};
use sts_gnap::proof::{Claimed, MtlsTrust, ProofHistory};
use sts_gnap::push::{url_verdict, PushRefusal, PushSettings};
use sts_gnap::rights::{
    Interaction, LeftOut, Nonconformance, Question, Ruling, Verdict,
};
use sts_gnap::service::{
    Event, Finish, IssuanceRefused, Issued, Outcome, RightsPolicy, Seen,
    Service, Settings, Signal,
};
use sts_gnap::store::{Claim, Claiming, StorePorts, Table};
use sts_gnap::subject::{Person, Release, SamlRead, SubjectPorts};
use sts_oauth::client_auth::CertificateDoor as _;
use sts_oauth::delegation_policy;
use sts_trust::checks::Ask;
use sts_trust::material::Cert;
use sts_trust::ports::Outbound as _;

use super::catalogue::{self, Catalogue};
use super::stores::Stores;
use super::PROTOCOL;
use crate::family::Shared;
use crate::family_kerberos::policy::Policies;

/// The formats this runtime has an engine for. A biscuit and a zcap are not
/// offered, chosen or verified here.
pub const TOKEN_FORMATS: [&str; 3] =
    ["jwt-signed", "jwt-encrypted", "macaroon"];
/// `GNAP_OPAQUE_LABEL` (`oauth-oidc/pairwise_subjects.ts`).
const OPAQUE_LABEL: &str = "gnap-opaque-sub";
const INSTANCE_LABEL: &str = "gnap-instance-id";
const SHARED_KEY_LABEL: &str = "gnap-shared-key";
/// RFC 2104: a key shorter than the hash's output is a weak one.
const MIN_SHARED_KEY: usize = 32;
/// `certificate_subject.js`'s members, by the attribute each is held in.
const SUBJECTS: [(&str, &str); 5] = [
    ("tls_client_auth_subject_dn", "oauthTlsClientAuthSubjectDn"),
    ("tls_client_auth_san_dns", "oauthTlsClientAuthSanDns"),
    ("tls_client_auth_san_uri", "oauthTlsClientAuthSanUri"),
    ("tls_client_auth_san_ip", "oauthTlsClientAuthSanIp"),
    ("tls_client_auth_san_email", "oauthTlsClientAuthSanEmail"),
];

/// What every request of the family shares.
pub struct Parts {
    pub shared: Arc<Shared>,
    pub stores: Stores,
    pub policies: Policies,
    pub people: DirectoryPorts,
    pub rules: Certificates,
    pub owners: Owners,
}

/// The owners looked up at the resource servers, for as long as
/// `gnap.ownerLookupCacheS`: checked where one is read, and bounded where
/// one is kept.
#[derive(Default)]
pub struct Owners(pub Mutex<HashMap<OwnerKey, (i64, String)>>);

/// The realm, the resource server and the resource's id there.
type OwnerKey = (String, String, String);

/// The pushes an operation owes its clients once it is stored.
type Outbox = Arc<dyn Fn(Finish) + Send + Sync>;

/// One request, or one act of the console, of a job or of the portal.
pub struct World {
    pub parts: Arc<Parts>,
    /// The realm's base addresses as the request reached it.
    bases: Vec<String>,
    outbox: Outbox,
    // The register as this request reads it, and forgets when it writes.
    listed: Mutex<Option<Arc<Vec<Application>>>>,
    types: OnceLock<Catalogue>,
    signatures: Arc<dyn SignaturePolicy>,
}

// What a setting holds. A hot path (every setting a request reads): no span.
fn json_of(value: SettingValue) -> Json {
    crate::family_kerberos::basics::setting_json(value)
}

fn application_of(world: &World, row: &Json) -> Application {
    let text = |name: &str| js::or_empty(row.get(name));
    let list = |name: &str| -> Vec<String> {
        let all = row[name].as_array().into_iter().flatten();
        all.map(js::string).filter(|t| !t.is_empty()).collect()
    };
    let fields = row["fields"].as_object().cloned().unwrap_or_default();
    let apps = &world.parts.shared.registers.apps;
    let finish = apps.return_addresses_of(&fields, "gnapFinishUri");
    Application {
        identifier: text("identifier"),
        name: text("name"),
        kinds: list("kinds"),
        allowed_protocols: list("allowedProtocols"),
        registered_by: text("registeredBy"),
        finish_uris: finish["registered"]
            .as_array()
            .into_iter()
            .flatten()
            .map(js::string)
            .collect(),
        fields,
    }
}

impl World {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(parts: Arc<Parts>, bases: Vec<String>, push: Outbox) -> World {
        World {
            parts,
            bases,
            outbox: push,
            listed: Mutex::new(None),
            types: OnceLock::new(),
            signatures: sts_crypto::signature_policy::installed(),
        }
    }

    // A hot path (every setting a request reads): no span.
    fn value(&self, key: &str) -> Json {
        json_of(self.parts.shared.deps.settings.value_of(key))
    }

    // A hot path, as `value()` is: no span.
    pub fn on(&self, key: &str) -> bool {
        self.value(key) == json!(true)
    }

    // A hot path, as `value()` is: no span.
    pub fn number(&self, key: &str) -> i64 {
        self.value(key).as_i64().unwrap_or(0)
    }

    // A hot path, as `value()` is: no span.
    pub fn text(&self, key: &str) -> String {
        js::or_empty(Some(&self.value(key)))
    }

    // As above.
    fn list(&self, key: &str) -> Vec<String> {
        match self.value(key) {
            Json::Array(all) => all.iter().map(js::string).collect(),
            other => js::or_empty(Some(&other))
                .split([',', ' '])
                .map(|one| one.trim().to_string())
                .filter(|one| !one.is_empty())
                .collect(),
        }
    }

    // The cluster's secret both kinds of derived identifier come from. An
    // identifier nobody can derive is never made up: it would be a guessable
    // one.
    fn derived(&self, label: &str, parts: &[&str]) -> Option<String> {
        let secrets = self.parts.shared.deps.persistence.cluster_secrets();
        let secret = secrets.text("oidc-pairwise").unwrap_or_default();
        if secret.is_empty() {
            return None;
        }
        derive_shared_credential(&secret, label, parts).ok()
    }

    fn types(&self) -> &Catalogue {
        self.types.get_or_init(|| {
            let apps = &self.parts.shared.registers.apps;
            Catalogue::of(apps, &self.applications_now())
        })
    }

    fn applications_now(&self) -> Arc<Vec<Application>> {
        let mut held =
            self.listed.lock().unwrap_or_else(PoisonError::into_inner);
        held.get_or_insert_with(|| {
            let rows = self.parts.shared.registers.apps.list();
            Arc::new(rows.iter().map(|r| application_of(self, r)).collect())
        })
        .clone()
    }

    /// The register changed under this request: it is read again.
    /// A hot path, so it carries no span.
    pub fn forget_applications(&self) {
        *self.listed.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// An entry of the register as this family reads one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read_application(&self, row: &Json) -> Application {
        application_of(self, row)
    }

    /// `applications.get()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn application_named(&self, identifier: &str) -> Option<Application> {
        Service::application(self, identifier)
    }

    /// The time, in seconds.
    /// A hot path, so it carries no span.
    pub fn seconds(&self) -> i64 {
        StorePorts::now(self)
    }

    /// `monitor.snapshot()`: what every node counted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn counted(&self) -> Json {
        let minted = self.parts.shared.deps.persistence.minted();
        let mut elsewhere = Vec::new();
        if let Some(minted) = minted {
            for app in self.applications_now().iter() {
                let id = app.identifier.as_str();
                let rows = minted.fan_in().remote_rows(
                    super::stores::COUNTERS,
                    None,
                    id,
                );
                elsewhere.extend(rows.into_iter().map(|r| (id.to_string(), r)));
            }
        }
        self.parts.stores.snapshot(&elsewhere)
    }

    fn audit(&self, row: Json) {
        self.parts.shared.deps.audit.audit(&row);
    }

    // `sts_directory`'s key of a person, however they were named.
    fn key_of(&self, presented: &str) -> String {
        let resolve = |sub: &str| {
            Some(self.parts.people.name_for_subject(sub))
                .filter(|name| !name.is_empty())
        };
        sts_directory::funnel::identity_of(presented, &resolve).key
    }
}

// Without random bytes there is no identifier and no code, and one made up
// could be guessed: the request ends here, answered as a server error.
fn undrawn(why: &str) -> ! {
    tracing::error!("gnap: the random source gave nothing: {why}");
    std::panic::panic_any("no random bytes")
}

impl StorePorts for World {
    // These are the tables themselves, whose spans say what is done.
    fn row(&self, table: Table, key: &str) -> Option<Json> {
        self.parts.stores.row(table, key)
    }
    fn rows(&self, table: Table) -> Vec<(String, Json)> {
        self.parts.stores.rows(table)
    }
    fn put(&self, table: Table, key: &str, row: Json) {
        self.parts.stores.put(table, key, row);
    }
    fn remove(&self, table: Table, key: &str) {
        self.parts.stores.remove(table, key);
    }
    fn put_apart(&self, table: Table, key: &str, row: Json) {
        self.parts.stores.put_apart(table, key, row);
    }
    fn touch(&self, table: Table, key: &str, row: Json) {
        self.parts.stores.touch(table, key, row);
    }
    fn grants_approved(&self, key: &str) -> Vec<String> {
        self.parts.stores.grants_approved(key)
    }
    fn claim(
        &self,
        scope: &'static str,
        value: &str,
        ttl_s: i64,
    ) -> impl Future<Output = Claiming> + Send {
        self.parts.stores.claim(scope, value, ttl_s)
    }
    fn release(&self, claim: &Claim) -> impl Future<Output = ()> + Send {
        self.parts.stores.release(claim)
    }
    fn release_on_rollback(&self, claim: &Claim) {
        self.parts.stores.release_on_rollback(claim);
    }
    fn answered(
        &self,
        grant: &str,
        asked: &str,
    ) -> impl Future<Output = Option<Json>> + Send {
        self.parts.stores.answered(grant, asked)
    }
    fn now(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }
    fn random_id(&self, bytes: usize) -> String {
        match sts_crypto::random::random_bytes(bytes) {
            Ok(drawn) => sts_crypto::b64::encode(&drawn),
            Err(e) => undrawn(&e.to_string()),
        }
    }
    fn random_code(&self, alphabet: &str, length: usize) -> String {
        sts_crypto::random::random_string(alphabet, length)
            .unwrap_or_else(|e| undrawn(&e.to_string()))
    }
    // One cell: an identifier is as it was made.
    fn stamped(&self, id: String) -> String {
        id
    }
    fn instance_id_of(&self, identifier: &str, key: &str) -> String {
        let of = [&realm::current_id(), identifier, key];
        match self.derived(INSTANCE_LABEL, &of) {
            Some(id) => id.chars().take(24).collect(),
            // No two askers share one, and nobody can work it out.
            None => self.random_id(18),
        }
    }
    fn instance_lifetime_s(&self) -> i64 {
        match self.number("gnap.grantLifetimeS") {
            0 => 86_400,
            some => some,
        }
    }
    fn max_revocations(&self) -> usize {
        usize::try_from(self.number("oauth2.maxRevokedJtis")).unwrap_or(0)
    }
}

impl SubjectPorts for World {
    #[tracing::instrument(level = "debug", skip_all)]
    fn subject_for_name(&self, name: &str) -> Option<String> {
        let sub = self.parts.people.subject_for_name(name);
        (!sub.is_empty()).then_some(sub)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn name_for_subject(&self, subject: &str) -> Option<String> {
        // A subject issued before subjects were the entry's own number.
        let legacy = subject.trim().strip_prefix(LEGACY_SUBJECT_PREFIX);
        if let Some(name) = legacy {
            return (!name.is_empty()).then(|| name.to_string());
        }
        let name = self.parts.people.name_for_subject(subject);
        (!name.is_empty()).then_some(name)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn person(&self, username: &str) -> Person {
        let people = &self.parts.people;
        let held = |attribute: &str| {
            let values = people.person_attribute(username, attribute);
            values?.into_iter().find(|v| !v.is_empty())
        };
        let user = people.user_for(username);
        let said = |name: &str| {
            Some(js::or_empty(user.get(name))).filter(|t| !t.is_empty())
        };
        let phone = held("telephoneNumber").or_else(|| held("mobile"));
        let telephone = phone.map(|raw| raw.replace([' ', '-'], ""));
        Person {
            sub: said("sub"),
            email: held("mail").or_else(|| said("email")),
            telephone: telephone.filter(|t| is_e164(t)),
        }
    }
    /// `gnapSectorOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn sector_of(&self, client: &str) -> String {
        let clients = &self.parts.shared.registers.clients;
        let config = clients.client_config_of(client);
        let uri = js::or_empty(config.get("sector_identifier_uri"));
        let host = url::Url::parse(&uri).ok().and_then(|u| {
            let host = u.host_str()?.to_string();
            Some(match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        });
        match host {
            Some(host) => format!("sector:{host}"),
            None => format!("client:{client}"),
        }
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn opaque_for(&self, sector: &str, subject: &str) -> String {
        let of = [&realm::current_id(), sector, subject];
        self.derived(OPAQUE_LABEL, &of).unwrap_or_else(|| {
            // Never the person's own identifier in its place.
            tracing::error!(
                "gnap: the secret pairwise identifiers are derived from is \
                 not held; an identifier of one use was given."
            );
            self.random_id(32)
        })
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn client_subject(
        &self,
        client: &str,
        subject: &str,
        session: Option<&str>,
    ) -> Option<String> {
        let pairwise = &self.parts.shared.deps.oauth.pairwise;
        match pairwise.subject_for(client, subject, session.unwrap_or("")) {
            Ok(sub) => Some(sub).filter(|sub| !sub.is_empty()),
            Err(why) => {
                tracing::debug!("gnap: no subject for this client: {why}");
                None
            }
        }
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn verify_own_id_token(&self, token: &str) -> Option<Map<String, Json>> {
        let read = super::tokens::own_jws(
            &self.parts.shared.deps,
            token,
            Some(&["RS256"]),
        );
        match read {
            Ok(own) => Some(own.claims),
            Err(why) => {
                tracing::debug!("gnap: not an ID Token of this realm: {why}");
                None
            }
        }
    }
    // Refused: no reader of this realm's own assertions is wired here.
    fn verify_own_assertion(&self, _xml: &str) -> Option<SamlRead> {
        None
    }
    fn assertion_grace_s(&self) -> i64 {
        self.parts.shared.deps.mode.expired_assertion_grace_s()
    }
    #[tracing::instrument(level = "debug", skip_all)]
    async fn id_token(&self, release: &Release) -> Result<String, String> {
        let deps = &self.parts.shared.deps;
        let user = self.parts.people.user_for(&release.username);
        let issuing = json!({
            "username": release.username, "client_id": release.client,
            "user": user, "auth_time": release.auth_time,
            "amr": release.amr, "acr": release.acr,
            "session_id": release.session, "grant": "gnap",
            "set_id": release.grant,
        });
        let tokens = &deps.oauth.tokens;
        let minted = match &tokens.id_tokens {
            Some(all) => all.id_token(&release.base, &issuing).await,
            None => None,
        };
        let signed = minted.ok_or("the ID Token could not be made")?;
        let own = super::tokens::own_jws(deps, &signed, None)?;
        tokens.register.record_jwt(
            &realm::current_id(),
            &Json::Object(own.claims),
            &signed,
            &sts_oauth::minted::IssuedUnder {
                kind: "id_token".to_string(),
                grant: "gnap".to_string(),
                session_id: release.session.clone().unwrap_or_default(),
                session_authenticated: release.session.is_some(),
                set_id: release.grant.clone(),
                ..Default::default()
            },
            chrono::Utc::now().timestamp_millis(),
        );
        Ok(signed)
    }
    // Refused: SAML's assertions are not issued through here yet, and
    // `saml2` is not among the formats offered.
    async fn saml_assertion(
        &self,
        _release: &Release,
        _minutes: i64,
    ) -> Result<String, String> {
        Err("this runtime issues no SAML assertion for GNAP yet".to_string())
    }
}

// `/^\+[1-9][0-9]{1,14}$/`.
fn is_e164(text: &str) -> bool {
    let Some(digits) = text.strip_prefix('+') else {
        return false;
    };
    (2..=15).contains(&digits.len())
        && !digits.starts_with('0')
        && digits.bytes().all(|b| b.is_ascii_digit())
}

impl OwnershipPorts for World {
    #[tracing::instrument(level = "debug", skip_all)]
    fn resources(&self) -> Vec<Json> {
        let rows = self.parts.stores.rows(Table::Resources).into_iter();
        rows.map(|(_, row)| row).collect()
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn lookup_uri(&self, resource_server: &str) -> Option<String> {
        self.application(resource_server)?
            .value("gnapOwnerLookupUri")
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn directory_facts(&self, name: &str) -> Option<DirectoryFacts> {
        let tokens = &self.parts.shared.deps.oauth.tokens;
        let policy = tokens.delegation.as_ref()?;
        let facts = policy.directory.delegation_facts(name);
        (facts["found"] == true).then(|| DirectoryFacts {
            dn: js::or_empty(facts.get("dn")),
            person: facts["person"] == true,
            groups: facts["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|group| js::or_empty(group.get("dn")))
                .collect(),
        })
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn held_owner(&self, resource_server: &str, id: &str) -> Option<String> {
        let key = (
            realm::current_id(),
            resource_server.to_string(),
            id.to_string(),
        );
        let held = self.parts.owners.0.lock();
        let held = held.unwrap_or_else(PoisonError::into_inner);
        let (until, owner) = held.get(&key)?;
        (*until > self.now()).then(|| owner.clone())
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn hold_owner(&self, resource_server: &str, id: &str, owner: &str) {
        let life = self.number("gnap.ownerLookupCacheS");
        if life <= 0 {
            return;
        }
        let now = self.now();
        let held = self.parts.owners.0.lock();
        let mut held = held.unwrap_or_else(PoisonError::into_inner);
        if held.len() >= MAX_CACHED_OWNERS {
            held.retain(|_, (until, _)| *until > now);
        }
        if held.len() < MAX_CACHED_OWNERS {
            let key = (
                realm::current_id(),
                resource_server.to_string(),
                id.to_string(),
            );
            held.insert(key, (now + life, owner.to_string()));
        }
    }
    /// What the request wrote so far is stored first: nobody is dialled from
    /// inside a unit of work.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn fetch(&self, url: &str, max: usize) -> Fetched {
        let deps = &self.parts.shared.deps;
        let timeout = self.number("federation.outboundTimeoutMs").max(1);
        let asked = unit::outside(Box::pin(deps.trust.outbound.send(
            crate::outbound::Ask {
                family: &sts_trust::outbound::policy::FEDERATION,
                url,
                effect: crate::outbound::Effect::Asks,
                method: hyper::Method::GET,
                headers: vec![("accept", "application/json".to_string())],
                body: Vec::new(),
                agent: "gnap",
                timeout: Duration::from_millis(timeout as u64),
                cap: max,
                ca: Vec::new(),
                identity: None,
                exemption: Default::default(),
                signed_artifact: false,
            },
        )))
        .await;
        let why = match asked {
            Ok(Ok(answer)) => {
                return Fetched {
                    status: answer.status,
                    body: answer.body,
                    why: None,
                }
            }
            Ok(Err(unanswered)) => unanswered.why,
            Err(refused) => refused.why,
        };
        Fetched {
            why: Some(why),
            ..Fetched::default()
        }
    }
}

impl DelegationPorts for World {
    #[tracing::instrument(level = "debug", skip_all)]
    fn decide(&self, asked: &Asked) -> Decision {
        let tokens = &self.parts.shared.deps.oauth.tokens;
        let Some(policy) = tokens.delegation.as_ref() else {
            return Decision {
                allowed: false,
                enforced: true,
                refusal: "authority".to_string(),
                why: "the delegation policy cannot be asked".to_string(),
                authorized_by: String::new(),
            };
        };
        let decided = policy.decide(&delegation_policy::Question {
            protocol: PROTOCOL.to_string(),
            requested: asked.requested.to_string(),
            actor: asked.actor.clone(),
            subject: asked.subject.clone(),
            source: asked.source.iter().cloned().collect(),
            targets: vec![asked.target.clone()],
            target_kind: "audience".to_string(),
            may_act_present: asked.may_act_present,
            may_act_names_actor: asked.may_act_names_actor,
        });
        Decision {
            authorized_by: delegation_policy::row_text(&decided),
            allowed: decided.allowed,
            enforced: decided.enforced,
            refusal: decided.refusal,
            why: decided.why,
        }
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn may_act_names(&self, may_act: &Json, actor: &ActorNames) -> bool {
        let names = &actor.aliases;
        delegation_policy::may_act_names(may_act, &actor.sub, "", names)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn record(&self, row: &ActRow) {
        let tokens = &self.parts.shared.deps.oauth.tokens;
        let Some(acts) = tokens.acts.as_ref() else {
            return;
        };
        let produced: Vec<Json> = row
            .produced
            .iter()
            .map(|(jti, note)| {
                json!({ "kind": "GNAP access token", "identifier": jti,
                        "note": note })
            })
            .collect();
        let (kind, identifier, note) = &row.consumed;
        acts.record(&json!({
            "protocol": PROTOCOL, "type": row.kind,
            "outcome": if row.issued { "issued" } else { "refused" },
            "initial": { "presented": row.subject, "what": row.subject_is },
            "intermediary": { "presented": row.actor,
                              "application": row.actor,
                              "what": row.actor_is },
            "target": { "application": row.target, "what": row.target_is },
            "authorizedBy": row.authorized_by, "reason": row.reason,
            "consumed": [{ "kind": kind, "identifier": identifier,
                           "note": note }],
            "produced": produced, "sessionId": "", "note": row.note,
        }));
    }
    fn max_depth(&self) -> i64 {
        self.number("gnap.maxDerivationDepth")
    }
}

impl ApprovalPorts for World {
    #[tracing::instrument(level = "debug", skip_all)]
    fn approval_settings(&self) -> ApprovalSettings {
        ApprovalSettings {
            offered: self.on("gnap.ownerApproval"),
            lifetime_s: self.number("gnap.ownerApprovalLifetimeS"),
            max_pending: self.number("gnap.ownerApprovalMaxPending"),
            continue_wait_s: self.number("gnap.continueWaitS"),
            max_polls: self.number("gnap.maxPolls"),
        }
    }
    fn level_met(&self, acr: &str, session: &Json) -> bool {
        sts_oauth::step_up::meets(acr, session)
    }
    fn screen_for(&self, acr: &str) -> Screen {
        let (force_mfa, force_key) =
            sts_oauth::step_up::screen_demand_for(&[acr.to_string()]);
        Screen {
            force_mfa,
            force_key,
        }
    }
    fn person_known(&self, username: &str) -> bool {
        self.subject_for_name(username).is_some()
    }
    // One cell serves every person.
    async fn owner_is_here(&self, _username: &str) -> bool {
        true
    }
    // Refused, which leaves the request where the owner finds it: their
    // portal lists it.
    fn notify_owner(
        &self,
        _username: &str,
        _grant: &str,
        _client: &str,
        _rights: &str,
        _minutes: i64,
    ) -> Result<(), String> {
        Err("this runtime sends no mail about a GNAP request yet".to_string())
    }
}

impl RightsPolicy for World {
    fn type_of(&self, name: &str) -> Option<Json> {
        self.types().type_of(name)
    }
    fn conformance(
        &self,
        right: &Json,
        definition: &Json,
        at: &str,
    ) -> Option<(Nonconformance, String)> {
        catalogue::conformance(right, definition, at)
    }
    fn derivable_from(&self, name: &str, types: &[String]) -> Option<String> {
        self.types().derivable_from(name, types)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn introspection_view(
        &self,
        access: &Json,
        resource_server: &str,
        username: &str,
    ) -> Json {
        let (rights, wanted) = self.types().seen_by(access, resource_server);
        let tokens = &self.parts.shared.deps.oauth.tokens;
        let mut claims = Map::new();
        if let (Some(reader), false) =
            (&tokens.requested, wanted.is_empty() || username.is_empty())
        {
            let names: Map<String, Json> =
                wanted.into_iter().map(|one| (one, Json::Null)).collect();
            claims = reader.answer(
                Some(&json!({ "userinfo": names })),
                "userinfo",
                username,
                &Json::Null,
            );
        }
        json!({ "rights": rights, "claims": claims })
    }
    fn is_protected(&self, name: &str) -> bool {
        let settings = &self.parts.shared.deps.settings;
        sts_oauth::scopes::protected_scopes(settings)
            .iter()
            .any(|one| one == name)
    }
    #[tracing::instrument(level = "debug", skip(self))]
    fn declares(&self, application: &str, scope: &str) -> bool {
        let registers = &self.parts.shared.registers;
        registers
            .scopes
            .declared_scopes(application)
            .is_some_and(|held| held.iter().any(|one| one == scope))
    }
    fn ssf_scopes(&self) -> (String, String) {
        let or = |key: &str, other: &str| match self.text(key) {
            none if none.trim().is_empty() => other.to_string(),
            some => some.trim().to_string(),
        };
        (
            or("ssf.authScopeRead", "ssf.read"),
            or("ssf.authScopeWrite", "ssf.manage"),
        )
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn judge(&self, question: &Question) -> Vec<Verdict> {
        let deps = &self.parts.shared.deps;
        let accept = || json!("accept");
        let unknown = match self.value("gnap.unknownAccessReferences") {
            Json::Null => accept(),
            Json::String(text) if text.is_empty() => accept(),
            some => some,
        };
        let asked = json!({
            "subject": { "kind": question.subject_kind,
                         "name": question.subject },
            "protocol": PROTOCOL, "mode": deps.mode.current(),
            "stage": question.stage.as_str(),
            "settings": {
                "gnap.bearerTokens":
                    self.value("gnap.bearerTokens") != json!(false),
                "gnap.unknownAccessReferences": unknown,
            },
            "rights": question.rights,
        });
        let answer = self
            .parts
            .policies
            .gate()
            .check_gnap_rights(&realm::current_id(), &asked);
        let verdicts = answer["verdicts"].as_array();
        let verdicts = verdicts.map_or(&[][..], Vec::as_slice);
        // One verdict a right, by its place: a right without one is refused.
        (0..question.rights.len())
            .map(|at| verdicts.get(at).map_or_else(refused, verdict_of))
            .collect()
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn left_out(&self, what: &LeftOut) {
        let mut detail = json!({ "right": what.right });
        match &what.why {
            Some(why) => detail["why"] = json!(why),
            None => {
                detail["approval"] = json!(what.approval);
                detail["acr"] = json!(what.acr);
            }
        }
        self.audit(json!({
            "category": "protocol", "protocol": PROTOCOL, "channel": "http",
            "outcome": "failed", "errorCode": what.code.as_str(),
            "target": what.client, "summary": what.summary,
            "detail": detail,
        }));
    }
}

fn refused() -> Verdict {
    Verdict {
        ruling: Ruling::Refuse,
        code: Some(codes::STS_GNAP_0090),
        drop: json!({}),
        interaction: Interaction::Always,
        acr: Vec::new(),
        max_lifetime_s: None,
    }
}

// What the policy said of one right. A word it does not know refuses.
fn verdict_of(said: &Json) -> Verdict {
    let text = |name: &str| js::or_empty(said.get(name));
    Verdict {
        ruling: match text("verdict").as_str() {
            "keep" => Ruling::Grant,
            "narrow" => Ruling::Narrow,
            _ => {
                return Verdict {
                    code: sts_core::errors::known(&text("code"))
                        .or(Some(codes::STS_GNAP_0090)),
                    ..refused()
                }
            }
        },
        code: None,
        drop: said.get("drop").cloned().unwrap_or(json!({})),
        interaction: match text("interaction").as_str() {
            "none" => Interaction::None,
            "always" => Interaction::Always,
            _ => Interaction::Skippable,
        },
        acr: match &said["acr"] {
            Json::Array(all) => all.iter().map(js::string).collect(),
            _ => Vec::new(),
        },
        max_lifetime_s: said["maxLifetimeS"].as_f64(),
    }
}

impl ProofHistory for World {
    fn claim(
        &self,
        digest: &str,
        lifetime_s: i64,
    ) -> impl Future<Output = Claimed> + Send {
        self.parts.stores.prove(digest, lifetime_s)
    }
}

/// The realm's rules for a certificate a client's key is named by.
pub struct Certificates(pub Arc<crate::trust::Trust>);

impl CertificateRules for Certificates {
    #[tracing::instrument(level = "debug", skip_all)]
    fn registration_problem(&self, der: &[u8]) -> Option<Held> {
        let (cert, ask) = (Cert::from(der), Ask::default());
        self.0
            .door
            .registration_problem("jose-bare-key", &cert, &ask)
            .map(|problem| Held {
                code: problem.code,
                why: problem.why,
            })
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn pinned_problem(&self, der: &[u8]) -> Option<Held> {
        let refused = self.0.registered(der).err();
        refused.map(|(code, why)| Held { code, why })
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn subject_matches(
        &self,
        member: &str,
        value: &str,
        der: &[u8],
    ) -> Result<(), Vec<String>> {
        match self.0.matches(member, value, der) {
            (true, _) => Ok(()),
            (false, presented) => Err(presented),
        }
    }
}

impl World {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn push_settings(&self) -> PushSettings {
        PushSettings {
            enabled: self.on("gnap.pushFinish"),
            allow_http: self.on("gnap.pushAllowHttp"),
            allowed_hosts: self.list("gnap.pushAllowedHosts"),
            plain_http_mode: self
                .parts
                .shared
                .deps
                .mode
                .dials_plain_http_outbound(),
            timeout_ms: u64::try_from(self.number("gnap.pushTimeoutMs"))
                .unwrap_or(0),
        }
    }
}

impl World {
    // Never an operation's failure: what is told of it is not what it did.
    fn signalled(&self, signal: &Signal<'_>) {
        if let Signal::Approver { client, username } = signal {
            self.parts.stores.note_approver(client, username);
            return;
        }
        let gnap = &self.parts.shared.deps.oauth.gnap;
        let (Some(send), Some(family)) =
            (gnap.transmitter.get(), gnap.family())
        else {
            tracing::debug!("gnap: nothing transmits an event here.");
            return;
        };
        let event =
            super::signals::event_of(signal, self.bases.first().cloned());
        if let (true, Some(event), Some(runtime)) =
            (self.on("gnap.caepEvents"), event, family.runtime.get())
        {
            send(runtime, event);
        }
    }
}

impl Service for World {
    #[tracing::instrument(level = "debug", skip_all)]
    fn settings(&self) -> Settings {
        let mode = &self.parts.shared.deps.mode;
        let mut token_formats = self.list("gnap.tokenFormats");
        token_formats.retain(|one| TOKEN_FORMATS.contains(&one.as_str()));
        let mut assertion_formats = self.list("gnap.assertionFormats");
        assertion_formats.retain(|one| one != "saml2");
        Settings {
            grant_lifetime_s: self.number("gnap.grantLifetimeS"),
            interaction_lifetime_s: self.number("gnap.interactionLifetimeS"),
            access_token_lifetime_s: self.number("gnap.accessTokenLifetimeS"),
            signature_max_age_s: self.number("gnap.signatureMaxAgeS"),
            continue_wait_s: self.number("gnap.continueWaitS"),
            max_polls: self.number("gnap.maxPolls"),
            user_code_length: self.number("gnap.userCodeLength"),
            interaction_start_modes: self.list("gnap.interactionStartModes"),
            finish_methods: self.list("gnap.finishMethods"),
            key_proofs: self.list("gnap.keyProofs"),
            sub_id_formats: self.list("gnap.subIdFormats"),
            assertion_formats,
            token_formats,
            access_token_format: self.text("gnap.accessTokenFormat"),
            key_rotation: self.on("gnap.keyRotation"),
            unregistered_instances: self.on("gnap.unregisteredInstances"),
            durable_tokens: self.on("gnap.durableTokens"),
            token_management: self.on("gnap.tokenManagement"),
            token_derivation: self.on("gnap.tokenDerivation"),
            continue_after_approval: self.on("gnap.continueAfterApproval"),
            revoke_on_modify: self.on("gnap.revokeOnModify"),
            remember_approvals: self.on("gnap.rememberApprovals"),
            consent_required: self.on("gnap.consentRequired"),
            instance_ids: self.on("gnap.instanceIds"),
            introspection: self.on("gnap.introspection"),
            resource_registration: self.on("gnap.resourceRegistration"),
            mtls_trust: match self.text("gnap.mtlsTrust").as_str() {
                "pinned" => MtlsTrust::SelfSigned,
                "auto" if !mode.requires_pki_for_gnap_mtls() => {
                    MtlsTrust::SelfSigned
                }
                _ => MtlsTrust::Pki,
            },
            push: self.push_settings(),
            accepts_unregistered_addresses: mode
                .accepts_unregistered_addresses(),
            issues_to_unregistered: mode.issues_to_unregistered_applications(),
            auto_creates: mode.auto_creates(),
        }
    }

    // -- the application register ------------------------------------------

    fn applications(&self) -> Vec<Application> {
        self.applications_now().as_ref().clone()
    }
    #[tracing::instrument(level = "debug", skip(self))]
    fn application(&self, identifier: &str) -> Option<Application> {
        let row = self.parts.shared.registers.apps.get(identifier)?;
        Some(application_of(self, &row))
    }
    fn register_readable(&self) -> bool {
        let shared = &self.parts.shared;
        shared.registers.apps.registry_available()
            && shared.door.read(|_, _| ()).is_some()
    }
    /// One act on the directory: an entry somebody else changed meanwhile is
    /// read again and written over as it then is.
    #[tracing::instrument(level = "debug", skip_all)]
    fn seen(&self, seen: &Seen) {
        let mut row = json!({
            "identifier": seen.identifier, "protocol": PROTOCOL,
            "counts": seen.counts,
        });
        for (name, value) in [
            ("kind", seen.kind),
            ("user", seen.user),
            ("session", seen.session),
            ("note", seen.note),
        ] {
            if let Some(value) = value {
                row[name] = json!(value);
            }
        }
        if !seen.fields.is_empty() {
            let fields = seen.fields.iter();
            row["fields"] = Json::Object(
                fields.map(|(n, v)| (n.to_string(), json!(v))).collect(),
            );
        }
        let shared = &self.parts.shared;
        // It waits for its turn at the registers, from inside a future that
        // this thread, one of the blocking pool's, is driving.
        let written = tokio::task::block_in_place(|| {
            shared.door.act(
                |_| {
                    shared.registers.apps.seen(&row);
                    Ok::<(), String>(())
                },
                || "the directory never held still".to_string(),
            )
        });
        if let Err(why) = written {
            tracing::warn!(
                "{}gnap: the use of \"{}\" was not written to its entry: \
                 {why}",
                tag(codes::STS_GNAP_0655),
                seen.identifier
            );
        }
        self.forget_applications();
    }
    #[tracing::instrument(level = "debug", skip(self))]
    fn token_lifetime_s(&self, application: &str) -> i64 {
        let key = "gnap.accessTokenLifetimeS";
        let apps = &self.parts.shared.registers.apps;
        match apps.setting_for(application, key).as_i64() {
            Some(own) => own,
            None => self.number(key),
        }
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn symmetric_key(&self, app: &Application) -> Option<Vec<u8>> {
        let held = app.value("gnapSymmetricKey")?;
        let deps = &self.parts.shared.deps;
        let keys = deps.persistence.data_keys();
        let apps = &self.parts.shared.registers.apps;
        let text = if apps.env().is_sealed(&held) {
            let opened = keys.open(&held, SHARED_KEY_LABEL);
            if opened.is_none() {
                tracing::warn!(
                    "{}gnap: the shared key of \"{}\" is sealed and could \
                     not be opened; it verifies nothing.",
                    tag(codes::STS_GNAP_0653),
                    app.identifier
                );
            }
            opened?
        } else {
            held
        };
        let key = sts_crypto::b64::decode_loose(text.trim()).ok()?;
        (key.len() >= MIN_SHARED_KEY).then_some(key)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn certificate_subjects(&self, app: &Application) -> Vec<(String, String)> {
        SUBJECTS
            .iter()
            .filter_map(|(member, attribute)| {
                Some((member.to_string(), app.value(attribute)?))
            })
            .collect()
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn unregistered_targets(&self, locations: &[String]) -> Vec<String> {
        sts_oauth::scopes::RegisteredTargets {
            clients: &*self.parts.shared.registers.clients,
            settings: &self.parts.shared.deps.settings,
        }
        .unregistered(locations, &self.bases)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn type_presentation(&self, name: &str, preferred: &[String]) -> Json {
        catalogue::presentation(&self.applications_now(), name, preferred)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn capabilities_of(
        &self,
        server: &str,
        defaults: Map<String, Json>,
    ) -> Map<String, Json> {
        let servers = &self.parts.shared.deps.oauth.servers;
        let defaults = Json::Object(defaults);
        match servers.capabilities_of(server, defaults, "gnap") {
            Json::Object(all) => all,
            _ => Map::new(),
        }
    }

    // -- keys ---------------------------------------------------------------

    fn signature_policy(&self) -> &dyn SignaturePolicy {
        self.signatures.as_ref()
    }
    fn certificate_rules(&self) -> &dyn CertificateRules {
        &self.parts.rules
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn spki_thumbprint(&self, certificate: &[u8]) -> Option<String> {
        let read =
            sts_pki::x509::read::Certificate::from_der(certificate).ok()?;
        let digest = sts_crypto::jws_alg::Hash::Sha256.digest(&read.spki);
        Some(sts_crypto::b64::encode(&digest))
    }
    // No device register is held here, so no key is a device's.
    fn device_thumbprints(&self, _key: &PresentedKey) -> Vec<String> {
        Vec::new()
    }
    #[tracing::instrument(level = "debug", skip(self, data))]
    fn digest(&self, name: &str, data: &[u8]) -> Option<Vec<u8>> {
        sts_crypto::jws_alg::named_digest(name, data)
    }

    // -- policy, sessions and consent ---------------------------------------

    #[tracing::instrument(level = "debug", skip(self, session))]
    fn may_issue(
        &self,
        what: Issued,
        application: &str,
        username: Option<&str>,
        session: Option<&Json>,
    ) -> Result<(), IssuanceRefused> {
        let policies = &self.parts.policies;
        // Refused: no risk engine can be asked.
        if username.is_some() && policies.enforces_risk() {
            return Err(IssuanceRefused {
                code: codes::STS_GNAP_0090,
                why: "the risk of this sign-in could not be assessed"
                    .to_string(),
            });
        }
        let (kind, name) = match username {
            Some(name) => ("user", name),
            None => ("application", application),
        };
        let answer = policies.gate().check(
            &realm::current_id(),
            &json!({
                "application": application,
                "kind": match what {
                    Issued::AccessToken => "issue-access-token",
                    Issued::IdToken => "issue-id-token",
                    Issued::SamlAssertion => "issue-saml-assertion",
                },
                "protocolFamilies": ["gnap"],
                "subject": { "kind": kind, "name": name,
                             "authenticated": true },
                "claims": null, "session": session,
            }),
        );
        if answer.allowed {
            return Ok(());
        }
        let retiring = answer.code == Some(codes::STS_CORE_0121);
        Err(IssuanceRefused {
            code: if retiring {
                codes::STS_CORE_0121
            } else {
                codes::STS_GNAP_0090
            },
            why: answer.why.text(),
        })
    }
    // Neither a risk engine nor a device register is held here. Where risk
    // decides, `may_issue()` has refused already.
    fn session_facts(
        &self,
        _username: &str,
        _session: Option<&Json>,
    ) -> (Option<Json>, Option<Json>) {
        (None, None)
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn session(&self, id: &str) -> Option<Json> {
        let sessions = &self.parts.shared.deps.sessions;
        sessions
            .session_by_id(id)
            .filter(|held| sessions.session_ended(Some(held), 0.0).is_empty())
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn consents(&self, username: &str, client: &str) -> Vec<String> {
        let register = &self.parts.shared.deps.oauth.consent.register;
        register
            .consents_of(username)
            .into_iter()
            .filter(|one| one.client == client)
            .map(|one| one.scope)
            .collect()
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn consent(&self, username: &str, client: &str, scopes: &[String]) {
        let register = &self.parts.shared.deps.oauth.consent.register;
        let (kept, why) = register.record(username, client, scopes);
        if !kept {
            tracing::debug!("gnap: the approval is not remembered: {why}");
        }
    }
    // One that cannot be read is not let through.
    fn is_disabled(&self, username: &str) -> bool {
        self.parts.people.disabled_state(username)
            != sts_directory::AccountLock::Enabled
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn holder_key(&self, username: &str, subject: &str) -> String {
        if subject.to_lowercase().starts_with("urn:uuid:") {
            let named = self.parts.people.name_for_subject(subject);
            if !named.is_empty() {
                return self.key_of(&named);
            }
        }
        self.key_of(if username.is_empty() {
            subject
        } else {
            username
        })
    }
    // The review of unused accounts is not kept in this runtime.
    fn note_activity(&self, username: &str) {
        tracing::debug!("gnap: {username} was active");
    }

    // -- what was issued ----------------------------------------------------

    #[tracing::instrument(level = "debug", skip(self, _exp))]
    fn revoke_jti(&self, jti: &str, why: &str, _exp: Option<i64>) {
        self.parts.shared.deps.oauth.tokens.register.revoke(
            &realm::current_id(),
            jti,
            why,
            false,
            chrono::Utc::now().timestamp_millis(),
        );
    }
    fn is_revoked(&self, jti: &str) -> bool {
        let tokens = &self.parts.shared.deps.oauth.tokens;
        tokens.register.is_revoked(jti)
    }

    // -- outside ------------------------------------------------------------

    #[tracing::instrument(level = "debug", skip_all)]
    async fn push_address(&self, uri: &str) -> Result<(), PushRefusal> {
        let url = url_verdict(uri, &self.push_settings())?;
        let host = url.host_str().unwrap_or("");
        let outbound = &self.parts.shared.deps.trust.outbound;
        match outbound.vet_host(host, false).await {
            Ok(_) => Ok(()),
            Err(why) => Err(PushRefusal {
                code: codes::STS_GNAP_0606,
                why: format!(
                    "the push finish URI {} will not be dialled: {why}",
                    url.origin().ascii_serialization()
                ),
                status: None,
            }),
        }
    }
    fn push_after_commit(&self, finish: Finish) {
        let push = self.outbox.clone();
        unit::after_commit(move || push(finish));
    }
    #[tracing::instrument(level = "debug", skip_all)]
    fn tell(&self, event: Event) {
        match event {
            Event::Count {
                application,
                what,
                detail,
            } => self.parts.stores.count(application, what, &detail),
            Event::Audit(row) => {
                let mut said = json!({
                    "category": "protocol", "protocol": PROTOCOL,
                    "channel": row.channel, "actor": row.actor,
                    "target": row.target, "summary": row.summary,
                    "detail": row.detail,
                });
                if !row.action.is_empty() {
                    said["action"] = json!(row.action);
                }
                let (outcome, code) = match row.outcome {
                    Outcome::Success => ("success", None),
                    Outcome::Refused(code) => ("refused", Some(code)),
                    Outcome::Failed(code) => ("failed", Some(code)),
                };
                said["outcome"] = json!(outcome);
                if let Some(code) = code {
                    said["errorCode"] = json!(code.as_str());
                }
                self.audit(said);
            }
            Event::Signal(signal) => self.signalled(&signal),
        }
    }
}
