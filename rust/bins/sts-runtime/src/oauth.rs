// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE AUTHORIZATION SERVER IN THE RUNTIME (`common/protocol_stack.ts`'s
//! `9`, `oauth-oidc/oauth2`): `sts-oauth`'s endpoints over what the runtime
//! holds, and their routes.
//!
//! | Route | Answered by |
//! |---|---|
//! | `GET`, `POST /oauth2/authorize` | [`AuthorizationEndpoint`] |
//! | `POST /oauth2/token` | [`TokenEndpoint`] |
//! | `POST /oauth2/introspect`, `/oauth2/revoke` | [`TokenEndpoint`] ([`sts_oauth::introspection`]) |
//! | `GET /.well-known/oauth-authorization-server`, `/.well-known/openid-configuration` | [`sts_oauth::metadata`], with `signed_metadata` |
//! | `GET /oauth2/autopost.js` | the `form_post` page's one script |
//! | `GET /oauth2/check_session` | [`crate::check_session`] |
//!
//! WHAT EACH PORT IS ANSWERED WITH:
//!
//! * the clients are the APPLICATION REGISTER (`sts-registers`) over the
//!   embedded directory's model (`sts-directory`), loaded from the live
//!   directory once the store has opened and again whenever the store
//!   applies a change — so what a 1.x install registered is what this
//!   authorization server serves;
//! * the session, its doors and the pending sign-in are the session core's
//!   and the sign-in surface's (`sts-authn`, `sts-authn-api`): the one
//!   `Sessions` and the one `authn.pending` store the sign-in stack built;
//! * the person is the live directory's (`userFor()`, the subject
//!   resolver) through the sign-in stack's `DirectoryPorts`;
//! * the codes, the transactions, the refresh families, the token register,
//!   the revoked-token register and DPoP's nonces and history are declared
//!   here, under Node's handles, before the store opens;
//! * every token is signed with the AMBIENT realm's key set, read as the
//!   JWKS reads it; the claims are the cluster's (one process here);
//! * the scopes a resource gates by role are not narrowed here yet (the
//!   role register is not in the runtime): `/admin-api`'s gate holds the
//!   person to a role authorizing each scope itself (`STS-API-0125`);
//!   nobody's consent is recorded but the applications' global consent.

use std::sync::{Arc, Mutex};

use axum::extract::Request as AxumRequest;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Map, Value as Json};
use sts_core::mode::Mode;
use sts_core::realm::RealmRegistry;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles};
use sts_core::settings::Settings;
use sts_directory::shared::SharedDirectory;
use sts_directory::Directory;
use sts_oauth::authorization_servers::{self as named, AuthorizationServers};
use sts_oauth::authorize::{AuthorizationEndpoint, AuthorizeAsk, CatalogPages};
use sts_oauth::client_auth::{ClientAuth, SystemClock};
use sts_oauth::clients::{Clients, RegisterClients};
use sts_oauth::token_endpoint::Awaited;
use sts_oauth::token_endpoint::{Signer, TokenAsk, TokenEndpoint};
use sts_registers::applications::AppEnv;
use sts_registers::applications::ApplicationRegistry;
use sts_store::key_sets::KeySets;
use sts_store::persistence::{MemoryDirectory, Persistence};
use sts_threads::crypto::{CryptoPool, PoolError};

/// `declaredMechanismsFor()` before the person is known: the named
/// authentication policy the application's own entry names.
struct NamedPolicies(Arc<sts_authn_api::passkey_wiring::PasskeyProfiles>);

impl sts_oauth::signin::MechanismPolicy for NamedPolicies {
    fn allowed_for(&self, application: &str) -> Vec<String> {
        self.0.mechanisms_for(application, "").mechanisms
    }

    fn missing_for(&self, application: &str) -> Option<String> {
        self.0.mechanisms_for(application, "").missing
    }
}

/// The register as the live directory has it now. A sign-out arrives at the
/// sign-in service and from the management API, neither of which refills
/// this stack's copy first, and a delivery is swept by a job.
struct NowRegistered {
    clients: Arc<dyn Clients>,
    copy: Arc<crate::live_copy::LiveCopy>,
}

impl sts_logout::frontchannel::Registered for NowRegistered {
    fn client_config_of(&self, client_id: &str) -> Json {
        self.copy.reload();
        self.clients.client_config_of(client_id)
    }
}

/// The front and the back channel, the back channel's queue declared before
/// the store opens.
fn logout_channels(
    parts: &OAuthParts,
    clients: &Arc<dyn sts_logout::frontchannel::Registered>,
    signer: &Arc<dyn sts_oauth::token_endpoint::Signer>,
    encryption: &sts_oauth::id_token_encryption::ClientEncryption,
) -> Arc<sts_logout::channels::Channels> {
    use sts_logout::backchannel::{BackChannel, LogoutTokens, KIND, STORE};
    let queue = sts_deliveries::Deliveries::new(
        KIND,
        RealmMap::new(
            &parts.lifecycle,
            &parts.handles,
            sts_deliveries::row::store(STORE),
        ),
        Arc::new(LogoutTokens {
            settings: parts.settings.clone(),
            clients: clients.clone(),
            signer: signer.clone(),
            encryption: encryption.clone(),
            audit: parts.audit.clone(),
            now_s: Arc::new(|| chrono::Utc::now().timestamp()),
        }),
        deliveries::ports(parts),
    );
    parts.lifecycle.forgotten_by(&queue);
    Arc::new(sts_logout::channels::Channels {
        front: Arc::new(sts_logout::frontchannel::FrontChannel {
            settings: parts.settings.clone(),
            clients: clients.clone(),
        }),
        back: Arc::new(BackChannel {
            settings: parts.settings.clone(),
            clients: clients.clone(),
            queue,
            audit: parts.audit.clone(),
            now_ms: Arc::new(sts_core::time::now_ms_f64),
        }),
    })
}

/// What the composition root hands [`OAuthStack::declare`].
pub struct OAuthParts {
    /// What a delegation is numbered with.
    pub numbers: Arc<sts_store::seq_allocator::SeqAllocator>,
    /// This process's name on a row it is sending.
    pub node_name: String,
    pub signals: crate::account_events::Signals,
    /// THE SERVICE'S claims, the ones every family is handed
    /// (`FamilyDeps.claims`): a code, a rotated refresh token, a proof's
    /// `jti`, a device code and a pushed request are each used once
    /// wherever they are presented, not once in each process.
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    /// Who a request's TLS client certificate is (RFC 8705).
    pub trust: Arc<crate::trust::Trust>,
    pub caches: Arc<sts_cache::CacheRegistry>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub handles: Arc<StoreHandles>,
    pub persistence: Arc<Persistence>,
    pub live: Arc<MemoryDirectory>,
    /// Who a name or an issuer is, over the live directory.
    pub index: Arc<sts_directory::LiveIndex>,
    pub sessions: Arc<sts_authn::Sessions>,
    /// The page footer's facts, for the error page (#1326).
    pub footer: sts_http::footer::Facts,
    pub pending: RealmMap<Json>,
    /// The partners people sign in through, filled by their family.
    pub homes: Arc<sts_authn::home_realms::HomeRealmsSlot>,
    /// The realm's stored policies, which say what a sign-in allows.
    pub profiles: Arc<sts_authn_api::passkey_wiring::PasskeyProfiles>,
    pub people: Arc<dyn sts_authn::ports::People>,
    pub catalogs: Arc<sts_http::i18n::Catalogs>,
    /// The token register the stack declared, which sign-out revokes in.
    pub tokens: Arc<sts_oauth::minted::TokenRegister>,
    /// The live directory's person doors, where a consent is filed.
    pub directory_ports: Arc<sts_authn_api::wiring::DirectoryPorts>,
    /// `authn.clientDisplay(clientId)` (#1300), for the consent view.
    pub client_display: Arc<dyn Fn(&str) -> Json + Send + Sync>,
    /// The credential store, for the password grant.
    pub credentials: Arc<sts_credentials::credentials::Credentials>,
    /// The identity funnel the session core records through, which the
    /// password grant records through too (`stats.recordAuthentication()`).
    pub records: Arc<dyn sts_authn::ports::Records>,
    /// The audit log the application register's rows land in.
    pub audit: Arc<sts_audit::AuditLog>,
    /// What may be issued, to whom, for which application.
    pub policies: Arc<crate::family_kerberos::policy::Policies>,
    /// The threads tokens are signed and passwords hashed on.
    pub crypto: Arc<CryptoPool>,
    /// The realm's claim sets, as a token is issued from them.
    pub custom: Arc<crate::claim_sets::Issuing>,
    pub gnap: crate::family_gnap::Seam,
    pub uma: crate::family_uma::Seam,
    /// The register of devices, for the one a token request proves.
    pub devices: Arc<crate::devices::Register>,
}

#[path = "ciba_delivery.rs"]
mod ciba_delivery;
#[path = "deliveries.rs"]
mod deliveries;

/// The authorization server, built.
pub struct OAuthStack {
    index: Arc<sts_directory::LiveIndex>,
    /// The list a resource server reads a token's revocation from.
    pub token_status: Arc<crate::access_token_status::AccessTokenStatus>,
    trust: Arc<crate::trust::Trust>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub persistence: Arc<Persistence>,
    pub(crate) copy: Arc<crate::live_copy::LiveCopy>,
    pub catalogs: Arc<sts_http::i18n::Catalogs>,
    pub authorize: Arc<AuthorizationEndpoint>,
    pub tokens: Arc<TokenEndpoint>,
    pub sessions: Arc<sts_authn::Sessions>,
    /// The named authorization servers (rule 3j).
    pub servers: Arc<AuthorizationServers>,
    /// The consent register and screen (rule 4c).
    pub consent: Arc<sts_oauth::consent::ConsentScreen>,
    /// `/oauth2/userinfo` (OIDC Core section 5.3).
    pub userinfo: Arc<sts_oauth::userinfo::UserInfo>,
    /// The bootstrap administrator's claim at the authorization endpoint,
    /// handed its work when `/admin-api` is built.
    pub console_claim: Arc<crate::admin_api::ConsoleClaim>,
    /// `/oauth2/logout` (RP-Initiated Logout 1.0).
    pub logout: Arc<sts_oauth::logout_endpoint::LogoutEndpoint>,
    /// The subject each client is told (OpenID Connect Core section 8).
    pub pairwise: Arc<sts_oauth::pairwise::PairwiseSubjects>,
    /// What the rest of the service asks of GNAP, declared after it.
    pub gnap: crate::family_gnap::Seam,
    pub uma: crate::family_uma::Seam,
    /// The realm's claim sets, as every token is issued from them.
    pub custom: Arc<crate::claim_sets::Issuing>,
    /// The shared used-assertion history (`common/used_assertions.js`).
    pub used: Arc<sts_oauth::used_assertions::UsedAssertions>,
    /// The pushed authorization requests (RFC 9126).
    pub pushed: Arc<sts_oauth::par::PushedRequests>,
    /// CIBA's pings and pushes: their queue and its sweep.
    pub ciba_delivery: ciba_delivery::CibaDelivery,
    /// Who is told that a session ended.
    pub channels: Arc<sts_logout::channels::Channels>,
    /// `/oauth2/register`, and where it writes.
    pub(crate) registration: sts_oauth::registration::ClientRegistration,
    pub(crate) registrations: Arc<crate::client_registration::Writes>,
    /// Where a relying party of an OpenID Federation registers itself.
    federation: sts_oauth::federated_registration::Door,
}

/// The person's entry for UserInfo's claims: the live directory's person
/// doors (`DirectoryPorts::person_attribute`).
pub(crate) struct ClaimEntries(
    pub(crate) Arc<sts_authn_api::wiring::DirectoryPorts>,
);

/// What the `did` claim and the languages asked for read of a person.
struct ReleasedPerson(
    Arc<sts_authn_api::wiring::DirectoryPorts>,
    Arc<sts_credentials::credentials::Credentials>,
);

impl ReleasedPerson {
    fn values(&self, username: &str, attribute: &str) -> Vec<String> {
        self.0
            .person_attribute(username, attribute)
            .unwrap_or_default()
    }
}

impl sts_oauth::claim_release::PersonFacts for ReleasedPerson {
    fn is_disabled(&self, username: &str) -> bool {
        self.1.account_disabled(username)
    }
    fn preferred_did(&self, username: &str) -> String {
        self.values(username, "stsSelfIssuedSubject")
            .iter()
            .filter_map(|held| sts_oid4vc::siop::Enrolled::read(held))
            .find(|one| one.preferred)
            .map(|one| one.subject)
            .unwrap_or_default()
    }
    fn localized_claims(&self, username: &str) -> String {
        let held = sts_oauth::claim_locales::ATTRIBUTE;
        self.values(username, held)
            .into_iter()
            .next()
            .unwrap_or_default()
    }
}

impl sts_oauth::userinfo::ClaimDirectory for ClaimEntries {
    fn values_of(
        &self,
        username: &str,
        attribute: &str,
    ) -> Option<Vec<String>> {
        let values = self.0.person_attribute(username, attribute)?;
        if !attribute
            .eq_ignore_ascii_case(sts_oauth::identity_assurance::ATTRIBUTE)
        {
            return Some(values);
        }
        // `credentials.readIdaVerifications()`: SEALED since 2026-10-01
        // under the key-encryption key (label `identity-verifications`); a
        // value written before then, or without a durable key, is the JSON
        // as it is.
        Some(
            values
                .into_iter()
                .map(|v| {
                    if !sts_crypto::secrets::is_encrypted_with_kek(&v) {
                        return v;
                    }
                    match self
                        .0
                        .persistence
                        .data_keys()
                        .open(&v, "identity-verifications")
                    {
                        Some(opened) => opened,
                        None => {
                            tracing::warn!(
                                "{}credentials: the identity verifications \
                                 of {} are sealed and will not open under \
                                 this process's key-encryption key; read as \
                                 none.",
                                sts_core::log::tag(
                                    sts_core::errors::codes::STS_OAUTH_0788
                                ),
                                username
                            );
                            String::new()
                        }
                    }
                })
                .collect(),
        )
    }
}

/// `readCibaUserCode()` and `writeCibaUserCode()`: `stsCibaUserCode` on
/// the person's entry.
struct UserCodeOf(Arc<sts_authn_api::wiring::DirectoryPorts>);

impl sts_oauth::ciba::UserCodes for UserCodeOf {
    fn read(&self, username: &str) -> String {
        self.0
            .person_attribute(username, "stsCibaUserCode")
            .and_then(|v| v.into_iter().next())
            .unwrap_or_default()
    }

    fn write(&self, username: &str, hashed: &str) -> bool {
        let value = (!hashed.is_empty()).then(|| vec![hashed.to_string()]);
        self.0
            .write_attribute(username, "stsCibaUserCode", value)
            .unwrap_or_else(|why| {
                tracing::warn!(
                    "ciba: the user code of {username} was not stored: {why}"
                );
                false
            })
    }
}

/// `ldap_server.js`'s consent hooks over the live directory: the person's
/// entry by its `uid`, a value added only where it is not there already
/// (`addValues()`).
struct ConsentEntries(Arc<sts_authn_api::wiring::DirectoryPorts>);

impl sts_oauth::consent::ConsentDirectory for ConsentEntries {
    fn values_of(&self, key: &str, attribute: &str) -> Option<Vec<String>> {
        // Every entry carries its objectClass; none is no entry.
        self.0.person_attribute(key, "objectClass")?;
        Some(self.0.person_attribute(key, attribute).unwrap_or_default())
    }

    fn add_values(
        &self,
        key: &str,
        attribute: &str,
        values: &[String],
    ) -> Result<bool, String> {
        let Some(mut held) = self.values_of(key, attribute) else {
            return Err("noEntry".into());
        };
        let before = held.len();
        for v in values {
            if !held.contains(v) {
                held.push(v.clone());
            }
        }
        if held.len() == before {
            return Ok(false);
        }
        match self.0.write_attribute(key, attribute, Some(held)) {
            Ok(true) => Ok(true),
            Ok(false) => Err("noEntry".into()),
            Err(e) => Err(e),
        }
    }

    fn replace_values(
        &self,
        key: &str,
        attribute: &str,
        gone: &[String],
        added: &[String],
    ) -> Result<bool, String> {
        let Some(held) = self.values_of(key, attribute) else {
            return Err("noEntry".into());
        };
        let mut left: Vec<String> = held
            .iter()
            .filter(|v| !gone.iter().any(|g| g == v.trim()))
            .cloned()
            .collect();
        for v in added {
            if !left.contains(v) {
                left.push(v.clone());
            }
        }
        if left == held {
            return Ok(false);
        }
        match self.0.write_attribute(key, attribute, Some(left)) {
            Ok(true) => Ok(true),
            Ok(false) => Err("noEntry".into()),
            Err(e) => Err(e),
        }
    }

    fn name_for_subject(&self, sub: &str) -> String {
        use sts_authn::ports::People;
        self.0.name_for_subject(sub)
    }
}

/// The ambient realm's key set, as the JWKS reads it.
struct RealmSigner {
    persistence: Arc<Persistence>,
    threads: Arc<CryptoPool>,
}

impl RealmSigner {
    fn over(&self) -> Result<sts_oauth::token_endpoint::KeySetSigner, String> {
        Ok(sts_oauth::token_endpoint::KeySetSigner {
            set: Arc::new(self.set()?),
            threads: self.threads.clone(),
        })
    }

    fn set(&self) -> Result<sts_store::key_sets::KeySet, String> {
        let sets: Arc<KeySets> = self
            .persistence
            .key_sets()
            .ok_or_else(|| "no key set is held for this realm".to_string())?;
        sets.open(&sts_core::realm::current_id())
            .ok_or_else(|| "no key set is held for this realm".to_string())
    }
}

impl Signer for RealmSigner {
    fn sign<'a>(
        &'a self,
        payload: &'a Map<String, Json>,
        typ: &'a str,
        alg: &'a str,
    ) -> Awaited<'a, Result<String, String>> {
        Box::pin(async move { self.over()?.sign(payload, typ, alg).await })
    }

    fn sign_octets<'a>(
        &'a self,
        alg: &'a str,
        octets: &'a (dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync),
    ) -> Awaited<'a, Result<(String, Vec<u8>), String>> {
        Box::pin(async move { self.over()?.sign_octets(alg, octets).await })
    }

    fn refresh_keys(&self) -> Json {
        self.set()
            .map(|s| s.blob["refreshTokenEncKeys"].clone())
            .unwrap_or(Json::Null)
    }

    fn verify_own(&self, token: &str, now_s: i64) -> Result<Json, String> {
        self.over()?.verify_own(token, now_s)
    }

    fn verify_own_signature(
        &self,
        token: &str,
        now_s: i64,
    ) -> Result<Json, String> {
        self.over()?.verify_own_signature(token, now_s)
    }
}

/// THE REGISTER'S ENVIRONMENT WITH THE STORE'S DATA KEYS. `CoreEnv` opens
/// nothing, and in product mode with persisted keys Node seals every client
/// secret it writes (`sealCredentialText()`): a client a Node beside this
/// one registered then had "nothing on its entry to verify" here, and its
/// secret was refused. The register only READS through this one — this
/// runtime writes no application yet — so `seal()` is the keystore's as well
/// for when it does.
pub(crate) struct SealingEnv {
    pub(crate) core: sts_registers::applications::env::CoreEnv,
    pub(crate) persistence: Arc<Persistence>,
}

impl AppEnv for SealingEnv {
    fn now_ms(&self) -> i64 {
        self.core.now_ms()
    }
    fn setting(&self, key: &str) -> Json {
        self.core.setting(key)
    }
    fn mode(&self, predicate: &str) -> bool {
        self.core.mode(predicate)
    }
    fn parse_as(&self, key: &str, raw: &str) -> Result<Json, String> {
        self.core.parse_as(key, raw)
    }
    fn allows_value(&self, key: &str, value: &Json) -> bool {
        self.core.allows_value(key, value)
    }
    fn write_refusal_reason(&self, key: &str) -> String {
        self.core.write_refusal_reason(key)
    }
    fn random_bytes(&self, n: usize) -> Vec<u8> {
        self.core.random_bytes(n)
    }
    fn sha256_hex(&self, text: &str) -> String {
        self.core.sha256_hex(text)
    }
    fn is_sealed(&self, value: &str) -> bool {
        self.core.is_sealed(value)
    }
    fn keystore_persists(&self) -> bool {
        sts_store::keystore::DataKeys::persists(
            &self.core.settings,
            &self.core.mode,
        )
    }
    fn seals_client_secrets(&self) -> bool {
        self.keystore_persists() && self.persistence.data_keys().sealed()
    }
    fn seal(&self, text: &str, label: &str) -> Option<String> {
        self.persistence.data_keys().seal(
            text,
            label,
            &sts_core::realm::current_id(),
        )
    }
    fn open(&self, text: &str, label: &str) -> Option<String> {
        self.persistence.data_keys().open(text, label)
    }
    fn in_force(&self, key: &str, value: &Json) -> Json {
        self.core.in_force(key, value)
    }
}

/// WHO MAY ACT FOR WHOM over this stack's registers (rule 3az,
/// `delegation_policy.ts`'s dependencies): the application register, and
/// the person's entry and groups read off the stack's directory — the one
/// [`OAuthStack::reload_directory`] refills before each request — as
/// `ldap_server.js`'s `readDelegationFacts()` reads them.
struct DelegationEntries {
    outside: Arc<crate::external_pdp::ExternalPdp>,
    apps: Arc<ApplicationRegistry>,
    tree: Arc<SharedDirectory>,
    roles: Arc<sts_registers::roles::Roles>,
}

fn tree_realm(tree: &Directory) -> Option<usize> {
    let id = sts_core::realm::current_id();
    tree.realms().iter().position(|t| t.id == id)
}

/// The DN and cn of every group a person is in, by their name, subject or
/// DN: the groups that list them (`groupsOfUser()`, #1622).
fn groups_of(tree: &Directory, r: usize, who: &str) -> Vec<(String, String)> {
    tree.groups_of_person(r, who)
        .groups
        .into_iter()
        .map(|g| (g.dn, g.cn))
        .collect()
}

impl sts_oauth::delegation_policy::DelegationDirectory for DelegationEntries {
    fn outside(
        &self,
    ) -> Option<Arc<dyn sts_oauth::delegation_policy::OutsideOpinion>> {
        Some(self.outside.clone())
    }
    fn get(&self, identifier: &str) -> Option<Json> {
        self.apps.get(identifier)
    }
    fn for_client_id(&self, client_id: &str) -> Option<Json> {
        self.apps.for_client_id(client_id)
    }
    fn for_audience(&self, audience: &str) -> Option<Json> {
        self.apps.for_audience(audience)
    }
    fn for_applies_to(&self, applies_to: &str) -> Option<Json> {
        self.apps.for_applies_to(applies_to)
    }
    fn is_resource_server(&self, id: &str) -> bool {
        self.apps.is_resource_server(id)
    }
    fn required_roles_of(&self, identifier: &str) -> Vec<String> {
        self.apps.required_roles_of(identifier)
    }
    fn list(&self) -> Vec<Json> {
        self.apps.list()
    }
    fn at_dn(&self, dn: &str) -> Option<Json> {
        self.apps.at_dn(dn)
    }
    fn roles_of(&self, kind: &str, name: &str) -> Vec<String> {
        self.roles.roles_of(&sts_registers::roles::Who::subject(
            kind == "application",
            name,
            true,
        ))
    }
    // `readDelegationFacts(key)`.
    fn delegation_facts(&self, key: &str) -> Json {
        use sts_directory::EntryExt as _;
        let tree = self
            .tree
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let nobody = json!({ "found": false, "person": false, "dn": "",
                             "username": "", "sub": "",
                             "notDelegated": false, "mayAct": "",
                             "delegate": null, "groups": [],
                             "semantics": [], "defaultSemantics": "" });
        let Some(r) = tree_realm(&tree) else {
            return nobody;
        };
        let Some(stored) = tree.locate(r, key).cloned() else {
            return nobody;
        };
        let person = tree.is_person_dn(r, &stored.dn);
        let username = || Directory::username_of_dn(&stored.dn);
        let may_act = stored.first("stsmayact").unwrap_or("").to_string();
        let mut delegate = Json::Null;
        if !may_act.is_empty() {
            if let Some(named) = tree.locate(r, &may_act) {
                let applications =
                    format!("ou=applications,{}", tree.realms()[r].base);
                if tree.is_person_dn(r, &named.dn) {
                    delegate = json!({
                        "kind": "person", "dn": named.dn,
                        "name": Directory::username_of_dn(&named.dn),
                        "sub": format!("urn:uuid:{}", named.entry_uuid()),
                    });
                } else if sts_ldap::service_dn::normalize_dn(Some(&named.dn))
                    .ends_with(&format!(
                        ",{}",
                        sts_ldap::service_dn::normalize_dn(Some(&applications))
                    ))
                {
                    delegate = json!({ "kind": "application",
                                       "dn": named.dn, "name": "",
                                       "sub": "" });
                }
            }
        }
        let groups: Vec<Json> = groups_of(&tree, r, &stored.dn)
            .into_iter()
            .map(|(dn, cn)| json!({ "dn": dn, "cn": cn }))
            .collect();
        json!({
            "found": true, "person": person, "dn": stored.dn,
            "username": if person { username() } else { String::new() },
            "sub": if person {
                format!("urn:uuid:{}", stored.entry_uuid())
            } else { String::new() },
            "notDelegated": stored.first("stsnotdelegated")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            "mayAct": may_act, "delegate": delegate, "groups": groups,
            "semantics": stored.values("stsdelegationsemantics"),
            "defaultSemantics": stored
                .first("stsdefaultdelegationsemantics").unwrap_or(""),
        })
    }
}

/// `ou=roles` read off the stack's directory, for `roles.rolesOf()`: the
/// token endpoint reads roles and writes none.
struct RoleEntries(Arc<SharedDirectory>);

impl sts_registers::port::RoleDirectory for RoleEntries {
    fn all_roles(&self) -> Vec<Json> {
        use sts_directory::EntryExt as _;
        let tree = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(r) = tree_realm(&tree) else {
            return Vec::new();
        };
        let roles = format!("ou=roles,{}", tree.realms()[r].base);
        let key = sts_ldap::service_dn::normalize_dn(Some(&roles));
        tree.realms()[r]
            .entries
            .iter()
            .filter(|(k, e)| {
                **k != key
                    && sts_ldap::service_dn::is_under(Some(&e.dn), Some(&roles))
            })
            .map(|(_, e)| {
                let mut o =
                    sts_registers::applications::store::StoredApplication::of(
                        e,
                    )
                    .to_json();
                o["name"] = json!(e.first("cn").unwrap_or(""));
                o
            })
            .collect()
    }
    fn write_role(
        &self,
        _name: &str,
        _attributes: &Json,
    ) -> sts_registers::port::Marked {
        sts_registers::port::Marked::plain(json!(false))
    }
    fn delete_role(&self, _name: &str) -> bool {
        false
    }
    fn resolve_owner(&self, _text: &str) -> Json {
        json!({ "kind": "", "dn": "", "name": "" })
    }
    fn groups_of_user(&self, name: &str) -> Vec<String> {
        let tree = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(r) = tree_realm(&tree) else {
            return Vec::new();
        };
        groups_of(&tree, r, name)
            .into_iter()
            .map(|(_, cn)| cn)
            .collect()
    }
    fn ensure_group(&self, _name: &str, _options: &Json) -> Json {
        Json::Null
    }
    fn name_for_subject(&self, subject: &str) -> String {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .name_for_subject(&sts_core::realm::current_id(), subject)
    }
}

/// The settings, as the role register reads them.
struct RoleSettings(Arc<Settings>);

impl sts_registers::port::Settings for RoleSettings {
    fn value(&self, key: &str) -> Json {
        use sts_core::settings::SettingValue;
        match self.0.value_of(key) {
            SettingValue::Text(t) => json!(t),
            SettingValue::Int(n) => json!(n),
            SettingValue::Bool(b) => json!(b),
            SettingValue::List(l) => json!(l),
        }
    }
}

/// The person, from the live directory.
struct Directories(Arc<dyn sts_authn::ports::People>);

impl sts_oauth::token_endpoint::People for Directories {
    fn user_for(&self, username: &str) -> Json {
        self.0.user_for(username)
    }
    fn name_for_subject(&self, sub: &str) -> Option<String> {
        Some(self.0.name_for_subject(sub)).filter(|n| !n.is_empty())
    }
    fn has_subject_resolver(&self) -> bool {
        self.0.has_subject_resolver()
    }
}

/// The handed-in sessions, read by id.
struct GrantSessionsOf(Arc<sts_authn::Sessions>);

impl sts_oauth::token_endpoint::GrantSessions for GrantSessionsOf {
    fn ended(&self, sid: &str) -> String {
        sts_oauth::token_endpoint::GrantSessions::ended(self.0.as_ref(), sid)
    }

    fn act_while_live(&self, sid: &str) {
        self.0.act_while_live(sid);
    }
}

/// `cluster_counters.js`' windows in the store every process shares, for
/// the token endpoint's limits (`sts_store::windows`, which digests the
/// key).
struct StoreWindows(sts_store::windows::StoreWindows);

fn window_of(
    w: sts_core::windows::WindowCount,
) -> sts_oauth::secret_limit::Window {
    sts_oauth::secret_limit::Window {
        count: w.count,
        remaining_ms: w.remaining_ms,
    }
}

impl sts_oauth::secret_limit::SharedWindows for StoreWindows {
    fn shares(&self) -> bool {
        sts_core::windows::SharedWindows::shares(&self.0)
    }

    fn count<'a>(
        &'a self,
        key: &'a str,
        window_ms: i64,
    ) -> sts_oauth::secret_limit::WindowFuture<
        'a,
        Result<sts_oauth::secret_limit::Window, String>,
    > {
        use sts_core::windows::SharedWindows;
        Box::pin(async move {
            self.0
                .count(sts_oauth::secret_limit::SHARED_SCOPE, key, window_ms)
                .await
                .map(window_of)
        })
    }

    fn peek<'a>(
        &'a self,
        key: &'a str,
    ) -> sts_oauth::secret_limit::WindowFuture<
        'a,
        Result<sts_oauth::secret_limit::Window, String>,
    > {
        use sts_core::windows::SharedWindows;
        Box::pin(async move {
            self.0
                .peek(sts_oauth::secret_limit::SHARED_SCOPE, key)
                .await
                .map(window_of)
        })
    }

    fn clear<'a>(
        &'a self,
        key: &'a str,
    ) -> sts_oauth::secret_limit::WindowFuture<'a, Result<bool, String>> {
        use sts_core::windows::SharedWindows;
        Box::pin(self.0.clear(sts_oauth::secret_limit::SHARED_SCOPE, key))
    }
}

/// `sts_used_assertions` in the store every process shares, where the
/// driver holds it.
struct StoreUsed(Arc<Persistence>);

impl sts_oauth::used_assertions::UsedStore for StoreUsed {
    fn holds(&self) -> bool {
        self.0.driver().is_some_and(|d| d.holds_used_assertions())
    }

    fn origin(&self) -> String {
        self.0
            .driver()
            .and_then(|d| d.change_log().map(|log| log.origin()))
            .unwrap_or_else(|| "local".to_string())
    }

    fn claim<'a>(
        &'a self,
        row: &'a sts_oauth::used_assertions::Row,
        cap: i64,
        now_ms: i64,
    ) -> sts_oauth::used_assertions::UsedFuture<
        'a,
        Result<sts_store::driver::UsedClaim, String>,
    > {
        Box::pin(async move {
            let driver = self.0.driver().ok_or("no store")?;
            driver
                .claim_used_assertion(row, cap, now_ms)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "the store holds no used assertions".into())
        })
    }

    fn settle<'a>(
        &'a self,
        realm: &'a str,
        key: &'a str,
        reservation: &'a str,
        spent: bool,
        at_ms: i64,
    ) -> sts_oauth::used_assertions::UsedFuture<'a, Result<u64, String>> {
        Box::pin(async move {
            let driver = self.0.driver().ok_or("no store")?;
            driver
                .settle_used_assertion(realm, key, reservation, spent, at_ms)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn find<'a>(
        &'a self,
        realm: &'a str,
        key: &'a str,
        now_ms: i64,
    ) -> sts_oauth::used_assertions::UsedFuture<
        'a,
        Result<Option<sts_oauth::used_assertions::Row>, String>,
    > {
        Box::pin(async move {
            let driver = self.0.driver().ok_or("no store")?;
            driver
                .find_used_assertion(realm, key, now_ms)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn list<'a>(
        &'a self,
        realm: &'a str,
        asked: &'a sts_store::driver::UsedAsked,
    ) -> sts_oauth::used_assertions::UsedFuture<
        'a,
        Result<sts_store::driver::UsedPage, String>,
    > {
        Box::pin(async move {
            let driver = self.0.driver().ok_or("no store")?;
            driver
                .list_used_assertions(realm, asked)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

/// The keystore's data keys for the history's four text columns
/// (`sealedRowOf()`: where the keystore persists and is sealed).
struct UsedSealer {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    persistence: Arc<Persistence>,
}

impl sts_oauth::used_assertions::Sealer for UsedSealer {
    fn seals(&self) -> bool {
        sts_store::keystore::DataKeys::persists(&self.settings, &self.mode)
            && self.persistence.data_keys().sealed()
    }
    fn seal(&self, text: &str, label: &str, realm: &str) -> Option<String> {
        self.persistence.data_keys().seal(text, label, realm)
    }
    fn open(&self, text: &str, label: &str) -> Option<String> {
        self.persistence.data_keys().open(text, label)
    }
}

/// The password grant's checks over the credential store (`door: 'ropc'`).
struct RopcChecks {
    credentials: Arc<sts_credentials::credentials::Credentials>,
    crypto: Arc<CryptoPool>,
}

impl sts_oauth::token_endpoint::PasswordChecks for RopcChecks {
    fn verify<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Awaited<'a, Result<Result<String, (String, String)>, PoolError>> {
        let opts = sts_credentials::credentials::VerifyOptions::from_json(
            &json!({ "via": "the OAuth 2.0 password grant", "door": "ropc" }),
        );
        let credentials = self.credentials.clone();
        let (name, password) = (username.to_string(), password.to_string());
        Box::pin(async move {
            let verdict = self
                .crypto
                .run(move || credentials.verify(&name, &password, &opts))
                .await?;
            let reason = verdict.reason().to_string();
            if verdict.ok() {
                return Ok(Ok(reason));
            }
            let detail = verdict
                .value
                .get("detail")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            Ok(Err((reason, detail)))
        })
    }

    // `mechanismsFor(username)`: `webauthn` for a key that counts as a
    // second factor, else `totp` for an enrolment (`secondFactorDemand()`
    // reads the same two). The emailed factor (#64, off by default) is
    // not in this runtime yet.
    fn second_factor(&self, username: &str) -> String {
        let held = self.credentials.second_factor_demand(username);
        if held.get("key") == Some(&Json::Bool(true)) {
            "webauthn".into()
        } else if held.get("totp") == Some(&Json::Bool(true)) {
            "totp".into()
        } else {
            String::new()
        }
    }
}

fn header_of(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn dpop_of(headers: &HeaderMap) -> Option<String> {
    let sent = headers.get("dpop")?;
    match sent.to_str() {
        Ok(proof) => Some(proof.to_string()),
        Err(e) => {
            tracing::debug!("a DPoP header is no text: {e}");
            None
        }
    }
}

/// The random identifiers Node's `randomId()` mints: base64url.
// A hot path: no span.
pub(crate) fn random_id(n: usize) -> String {
    sts_crypto::b64::encode(&sts_crypto::random::or_stop(
        sts_crypto::random::random_bytes(n),
    ))
}

impl OAuthStack {
    /// Builds the endpoints, declaring their stores (before the store
    /// opens).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: OAuthParts) -> Arc<OAuthStack> {
        let console_claim = Arc::new(crate::admin_api::ConsoleClaim::default());
        let settings = parts.settings.clone();
        let mode = parts.mode.clone();
        let domain = settings.value_of("global.domain");
        let root = sts_core::realm::base_dn_of_domain(domain.as_str());
        let directory = Arc::new(SharedDirectory::from(Directory::new(&root)));
        let gnap = parts.gnap.clone();
        let uma = parts.uma.clone();
        let apps = Arc::new(ApplicationRegistry::new(
            Some(directory.clone()),
            Arc::new(SealingEnv {
                core: sts_registers::applications::env::CoreEnv {
                    settings: settings.clone(),
                    mode: mode.clone(),
                },
                persistence: parts.persistence.clone(),
            }),
            crate::solo::AuditedEffects::new(
                parts.audit.clone(),
                parts.trust.door.clone(),
                settings.clone(),
                mode.clone(),
                parts.signals.clone(),
                gnap.clone(),
            ),
        ));
        apps.set_value_sources(Arc::new(crate::value_sources::Sources {
            tree: directory.clone(),
            settings: settings.clone(),
            mode: mode.clone(),
        }));
        let accepts = mode.clone();
        let clients: Arc<dyn sts_oauth::clients::Clients> =
            Arc::new(RegisterClients {
                registry: apps.clone(),
                now_s: Arc::new(|| chrono::Utc::now().timestamp()),
                accepts_unregistered: Arc::new(move || {
                    accepts.accepts_unregistered_addresses()
                }),
            });
        let grants = sts_oauth::grants::GrantStores::declare(
            &parts.lifecycle,
            &parts.handles,
            settings.clone(),
        );
        // The stack's one token register (one declaration per handle):
        // the session core revokes through the same one at sign-out.
        let register = parts.tokens.clone();
        let dpop = sts_oauth::dpop_stores::DpopStores::new(
            &parts.lifecycle,
            &parts.handles,
            settings.clone(),
            Arc::new(|| chrono::Utc::now().timestamp()),
        );
        let scopes = Arc::new(sts_oauth::scopes::ScopePolicy {
            settings: settings.clone(),
            mode: mode.clone(),
            clients: clients.clone(),
            // OpenID4VCI's default configurations (phase 9's family).
            credential_scopes: [
                "identity_credential",
                "identity_credential_jwt",
                "identity_credential_ldp",
                "identity_credential_did",
                "identity_credential_ldp_did",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        });
        let signer: Arc<dyn Signer> = Arc::new(RealmSigner {
            persistence: parts.persistence.clone(),
            threads: parts.crypto.clone(),
        });
        // The client-facing subject (OIDC Core section 8, #149).
        let pairwise = Arc::new(sts_oauth::pairwise::PairwiseSubjects {
            settings: settings.clone(),
            clients: clients.clone(),
            // Node's `oidc-pairwise` cluster secret, read at each
            // derivation: the store's value is known once it has started.
            secret: {
                let secrets = parts.persistence.cluster_secrets();
                Arc::new(move || {
                    secrets.text("oidc-pairwise").unwrap_or_default()
                })
            },
            ephemeral: sts_oauth::pairwise::PairwiseSubjects::declare_ephemeral(
                &parts.lifecycle,
                &parts.handles,
            ),
            now_ms: Arc::new(sts_core::time::now_ms_f64),
        });
        let used = Arc::new(sts_oauth::used_assertions::UsedAssertions::new(
            settings.clone(),
            Arc::new(StoreUsed(parts.persistence.clone())),
            Arc::new(UsedSealer {
                settings: settings.clone(),
                mode: mode.clone(),
                persistence: parts.persistence.clone(),
            }),
            Arc::new(|| chrono::Utc::now().timestamp_millis()),
        ));
        parts.lifecycle.forgotten_by(&used);
        // WHO MAY ACT FOR WHOM (rule 3az) and the register an exchange is
        // written to (rule 3l), in Node's store.
        let roles = Arc::new(sts_registers::roles::Roles::new(
            Some(Arc::new(RoleEntries(directory.clone()))),
            Arc::new(RoleSettings(settings.clone())),
        ));
        let delegation =
            Arc::new(sts_oauth::delegation_policy::DelegationPolicy {
                directory: Arc::new(DelegationEntries {
                    outside: Arc::new(crate::external_pdp::ExternalPdp {
                        settings: settings.clone(),
                        trust: parts.trust.clone(),
                    }),
                    apps: apps.clone(),
                    tree: directory.clone(),
                    roles: roles.clone(),
                }),
                settings: settings.clone(),
                mode: mode.clone(),
            });
        let acts = Arc::new(sts_oauth::delegation_acts::DelegationActs {
            settings: settings.clone(),
            acts: sts_oauth::delegation_acts::DelegationActs::declare(
                &parts.lifecycle,
                &parts.handles,
            ),
            tally: sts_oauth::delegation_acts::DelegationActs::declare_tally(
                &parts.lifecycle,
                &parts.handles,
            ),
            // One that no other node gives; where this process is the only
            // one, its own, rising from the instant it started.
            seq: {
                let leased = parts.numbers.clone();
                let next = Arc::new(std::sync::atomic::AtomicI64::new(
                    chrono::Utc::now().timestamp_millis(),
                ));
                Arc::new(move || {
                    leased.next("delegation").unwrap_or_else(|| {
                        next.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    })
                })
            },
            origin: {
                let persistence = parts.persistence.clone();
                Arc::new(move || {
                    persistence
                        .driver()
                        .and_then(|d| d.change_log().map(|log| log.origin()))
                        .unwrap_or_default()
                })
            },
            identity_key: {
                let people = parts.people.clone();
                Arc::new(move |presented: &str| {
                    let resolve = |sub: &str| {
                        Some(people.name_for_subject(sub))
                            .filter(|n| !n.is_empty())
                    };
                    sts_directory::funnel::identity_of(presented, &resolve).key
                })
            },
            now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis()),
        });
        let issuance = Arc::new(crate::issuance::TokenIssuance {
            policies: parts.policies.clone(),
            sessions: parts.sessions.clone(),
        });
        let consents = Arc::new(sts_oauth::consent::ConsentRegister {
            settings: settings.clone(),
            clients: clients.clone(),
            directory: Arc::new(ConsentEntries(parts.directory_ports.clone())),
            answers: sts_oauth::consent::ConsentRegister::declare_answers(
                &parts.lifecycle,
                &parts.handles,
            ),
            now_ms: Arc::new(sts_core::time::now_ms_f64),
        });
        let release = sts_oauth::claim_release::ClaimRelease::new(
            settings.clone(),
            apps.clone(),
            scopes.clone(),
            consents.clone(),
            Arc::new(ReleasedPerson(
                parts.directory_ports.clone(),
                parts.credentials.clone(),
            )),
        );
        let servers = AuthorizationServers::declare(
            &parts.lifecycle,
            &parts.handles,
            settings.clone(),
            Arc::new(sts_core::time::now_ms_f64),
        );
        // CIBA's requests, in Node's store (#131), and the queue their pings
        // and pushes leave on.
        let effects = crate::solo::AuditedEffects::new(
            parts.audit.clone(),
            parts.trust.door.clone(),
            settings.clone(),
            mode.clone(),
            parts.signals.clone(),
            gnap.clone(),
        );
        // One store of what a client's own address published.
        let client_keys: Arc<dyn sts_oauth::client_auth::AssertionKeys> =
            Arc::new(crate::assertion_keys::RealmAssertionKeys::new(
                &crate::assertion_keys::Parts {
                    settings: &settings,
                    mode: &mode,
                    persistence: &parts.persistence,
                    trust: &parts.trust,
                    crypto: &parts.crypto,
                    applications: &apps,
                    caches: &parts.caches,
                },
            ));
        let encryption = sts_oauth::id_token_encryption::ClientEncryption {
            mode: mode.clone(),
            keys: client_keys.clone(),
        };
        let copy = Arc::new(crate::live_copy::LiveCopy::new(
            settings.clone(),
            parts.registry.clone(),
            parts.live.clone(),
            directory.clone(),
        ));
        let registered: Arc<dyn sts_logout::frontchannel::Registered> =
            Arc::new(NowRegistered {
                clients: clients.clone(),
                copy: copy.clone(),
            });
        let channels =
            logout_channels(&parts, &registered, &signer, &encryption);
        let ciba = sts_oauth::ciba::CibaRequests::declare(
            &parts.lifecycle,
            &parts.handles,
            settings.clone(),
            parts.claims.clone(),
            Arc::new(sts_core::time::now_ms_f64),
            Arc::new(UserCodeOf(parts.directory_ports.clone())),
            effects.clone(),
        );
        let ciba_delivery = ciba_delivery::CibaDelivery::declare(
            &parts,
            clients.clone(),
            effects.clone(),
            ciba.clone(),
        );
        let token_status = crate::access_token_status::AccessTokenStatus::new(
            &parts.lifecycle,
            &parts.handles,
            settings.clone(),
            parts.registry.clone(),
            parts.claims.clone(),
            signer.clone(),
        );
        let bits = Arc::downgrade(&token_status);
        register.mark_revoked_with(Box::new(move |jti, is_revoked| {
            if let Some(bits) = bits.upgrade() {
                bits.mark(jti, is_revoked);
            }
        }));
        let tokens = Arc::new(TokenEndpoint {
            settings: settings.clone(),
            mode: mode.clone(),
            clients: clients.clone(),
            auth: Arc::new(
                ClientAuth::new(
                    settings.clone(),
                    mode.clone(),
                    Arc::new(
                        sts_oauth::used_assertions::SharedAssertionHistory(
                            used.clone(),
                        ),
                    ),
                    client_keys.clone(),
                    Arc::new(SystemClock),
                )
                .with_issuers(Arc::new(
                    crate::assertion_issuers::RealmIssuers {
                        applications: apps.clone(),
                        index: parts.index.clone(),
                        registry: parts.registry.clone(),
                        people: parts.people.clone(),
                        trust: parts.trust.clone(),
                        mode: parts.mode.clone(),
                    },
                )),
            ),
            register: register.clone(),
            registered: Some(Arc::new(
                sts_oauth::registered_devices::RegisteredDevices {
                    register: Arc::new(crate::devices::Authorizing {
                        register: parts.devices.clone(),
                        sessions: parts.sessions.clone(),
                    }),
                    pairwise: pairwise.clone(),
                },
            )),
            status: token_status.clone(),
            signer: signer.clone(),
            crypto: parts.crypto.clone(),
            clock: Arc::new(SystemClock),
            id_tokens: Some(Arc::new(sts_oauth::id_token::CoreIdTokens {
                release: Some(release.clone()),
                encryption,
                custom: Some(parts.custom.clone()),
                register: register.clone(),
                settings: settings.clone(),
                clients: clients.clone(),
                signer: signer.clone(),
                now_s: Arc::new(|| chrono::Utc::now().timestamp()),
                pairwise: Some(pairwise.clone()),
            })),
            scopes: scopes.clone(),
            grants: grants.clone(),
            claims: parts.claims.clone(),
            dpop,
            gated: console_claim.clone(),
            issuance: issuance.clone(),
            people: Arc::new(Directories(parts.people.clone())),
            sessions: Arc::new(GrantSessionsOf(parts.sessions.clone())),
            limits: Some(Arc::new(sts_oauth::secret_limit::SharedLimits::new(
                settings.clone(),
                Arc::new(StoreWindows(sts_store::windows::StoreWindows::new(
                    &parts.persistence,
                ))),
                Arc::new(|| chrono::Utc::now().timestamp_millis()),
            ))),
            passwords: Some(Arc::new(RopcChecks {
                credentials: parts.credentials.clone(),
                crypto: parts.crypto.clone(),
            })),
            used: Some(used.clone()),
            records: Some(parts.records.clone()),
            custom: Some(parts.custom.clone()),
            requested: Some(Arc::new(
                sts_oauth::requested_claims::RequestedClaims {
                    directory: Arc::new(ClaimEntries(
                        parts.directory_ports.clone(),
                    )),
                    catalogue: parts.custom.clone(),
                    settings: settings.clone(),
                    invents: {
                        let mode = mode.clone();
                        Arc::new(move || {
                            mode.predicate("inventsClaimValues")
                                .unwrap_or(false)
                        })
                    },
                    now_ms: Arc::new(|| chrono::Utc::now().timestamp_millis()),
                },
            )),
            delegation: Some(delegation),
            acts: Some(acts),
            // RFC 8628's device codes, in Node's store (#150), claimed once
            // across the cluster.
            devices: Some(
                sts_oauth::device_authorization::DeviceCodes::declare(
                    &parts.lifecycle,
                    &parts.handles,
                    settings.clone(),
                    parts.claims.clone(),
                    Arc::new(sts_core::time::now_ms_f64),
                ),
            ),
            ciba: Some(ciba),
            consents: Some(consents.clone()),
            offers: Default::default(),
            kerberos: Default::default(),
            uma: Default::default(),
            fine: Default::default(),
            servers: Some(servers.clone()),
            sightings: Default::default(),
        });
        ciba_delivery.mints_through(tokens.clone());
        let for_caps = (
            settings.clone(),
            mode.clone(),
            parts.catalogs.clone(),
            servers.clone(),
            tokens.clone(),
        );
        let consent = Arc::new(sts_oauth::consent::ConsentScreen {
            register: consents,
            pending: sts_oauth::consent::ConsentScreen::declare_pending(
                &parts.lifecycle,
                &parts.handles,
            ),
            sign_on: parts.sessions.clone(),
            client_display: parts.client_display.clone(),
            random_id: Arc::new(random_id),
            words: Default::default(),
        });
        // `capabilityFor(req, member)`: the document this request's
        // authorization server publishes, its profile applied.
        let capabilities: Arc<dyn Fn(&str) -> Json + Send + Sync> =
            Arc::new(move |base: &str| {
                let (settings, mode, catalogs, servers, tokens) = &for_caps;
                let id = named::current();
                let own = named::path_of(&id);
                let realm_base =
                    base.strip_suffix(own.as_str()).unwrap_or(base);
                servers.capabilities_of(
                    &id,
                    sts_oauth::metadata::as_metadata(
                        &sts_oauth::metadata::MetadataInputs {
                            settings,
                            mode,
                            base,
                            ui_locales: offered(catalogs),
                            grant_types: tokens.grant_types_supported(),
                            details_types: tokens.rich().types_supported(),
                            mtls_available: settings
                                .value_of("global.https")
                                .as_bool(),
                            realm_base,
                        },
                    ),
                    "oauth",
                )
            });
        let pushed = sts_oauth::par::PushedRequests::declare(
            &parts.lifecycle,
            &parts.handles,
            settings.clone(),
            Arc::new(sts_core::time::now_ms_f64),
        );
        let authorize = Arc::new(AuthorizationEndpoint {
            settings: settings.clone(),
            mode: mode.clone(),
            clients: clients.clone(),
            scopes,
            grants,
            sign_on: parts.sessions.clone(),
            hand_off: Arc::new(sts_oauth::signin::PendingSignIns {
                sessions: parts.sessions.clone(),
                pending: parts.pending.clone(),
                settings: settings.clone(),
                mechanisms: Arc::new(NamedPolicies(parts.profiles.clone())),
                homes: parts.homes.clone(),
                random_id: Arc::new(random_id),
                now_ms: Arc::new(sts_core::time::now_ms_f64),
            }),
            gated: console_claim.clone(),
            issuance,
            consent: Some(consent.clone()),
            request_objects: Some(Arc::new(
                sts_oauth::request_object::RequestObjects {
                    uris: Arc::new(crate::request_uris::RequestUris::new(
                        settings.clone(),
                        mode.clone(),
                        parts.trust.outbound.clone(),
                        apps.clone(),
                        &parts.caches,
                        &parts.lifecycle,
                    )),
                    settings: settings.clone(),
                    mode: mode.clone(),
                    published: capabilities.clone(),
                    pushed: pushed.clone(),
                    now_s: Arc::new(|| chrono::Utc::now().timestamp()),
                    seen: Mutex::new(std::collections::HashMap::new()),
                },
            )),
            pairwise: Some(pairwise.clone()),
            tokens: Some(tokens.clone()),
            pages: Arc::new(CatalogPages {
                catalogs: parts.catalogs.clone(),
                footer: parts.footer.clone(),
                // The incident ID the request's call-log row will carry.
                incident: Arc::new(sts_http::call_log::reserve_incident),
            }),
            signer: Some(signer.clone()),
            session_states: Arc::new(
                sts_oauth::session_management::SessionStates {
                    settings: settings.clone(),
                    accounts: parts.sessions.clone(),
                },
            ),
            capabilities,
            now_ms: Arc::new(sts_core::time::now_ms_f64),
            random_id: Arc::new(random_id),
        });
        let userinfo = Arc::new(sts_oauth::userinfo::UserInfo {
            tokens: tokens.clone(),
            directory: Arc::new(ClaimEntries(parts.directory_ports.clone())),
            pairwise: Some(pairwise.clone()),
            release: Some(release),
        });
        let logout = Arc::new(sts_oauth::logout_endpoint::LogoutEndpoint {
            settings: settings.clone(),
            mode: mode.clone(),
            clients: clients.clone(),
            sessions: parts.sessions.clone(),
            hints: authorize.clone(),
            catalogs: parts.catalogs.clone(),
            footer: parts.footer.clone(),
            // The incident ID the request's call-log row will carry.
            incident: Arc::new(sts_http::call_log::reserve_incident),
            channels: channels.clone(),
        });
        let registrations =
            Arc::new(crate::client_registration::Writes::default());
        let registration = sts_oauth::registration::ClientRegistration {
            settings: settings.clone(),
            mode: mode.clone(),
            applications: apps.clone(),
            statements: sts_oauth::software_statement::SoftwareStatements {
                settings: settings.clone(),
                applications: apps.clone(),
                auth: tokens.auth.clone(),
                signer: signer.clone(),
            },
            encryption: sts_oauth::id_token_encryption::ClientEncryption {
                mode: mode.clone(),
                keys: client_keys.clone(),
            },
            keys: client_keys.clone(),
            register: registrations.clone(),
            documents: Arc::new(crate::client_registration::Fetched {
                trust: parts.trust.clone(),
                settings: settings.clone(),
            }),
            random_id: Arc::new(random_id),
            now_s: Arc::new(|| chrono::Utc::now().timestamp()),
        };
        Arc::new(OAuthStack {
            index: parts.index.clone(),
            token_status,
            custom: parts.custom,
            registration,
            registrations,
            trust: parts.trust,
            copy,
            console_claim,
            channels,
            ciba_delivery,
            logout,
            pairwise,
            gnap,
            uma,
            used,
            pushed,
            federation: Default::default(),
            settings,
            mode,
            registry: parts.registry,
            persistence: parts.persistence,
            catalogs: parts.catalogs,
            authorize,
            tokens,
            sessions: parts.sessions,
            servers,
            consent,
            userinfo,
        })
    }

    /// The outbound queues, as `/admin-api/deliveries` lists them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn outbound(
        &self,
    ) -> Vec<crate::admin_families::deliveries::OutboundKind> {
        let logout = crate::admin_families::deliveries::OutboundKind {
            id: "backchannel-logout",
            title: "Back-Channel Logout Tokens",
            page: "/admin/logout",
            noun: sts_logout::backchannel::NOUN,
            queue: self.channels.back.queue.clone(),
        };
        vec![logout, self.ciba_delivery.listed()]
    }

    /// The application register's directory, refilled from the live one:
    /// what was written since the last request. Called once the store
    /// has opened, and before each request reads a client.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reload_directory(&self) {
        self.copy.reload();
    }

    /// Lets clients register through an OpenID Federation.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn register_through_federation(
        &self,
        door: Arc<dyn sts_oauth::federated_registration::FederatedRegistration>,
    ) {
        self.federation.open(door);
    }

    /// The ambient realm's key set, made where it has none yet, before an
    /// endpoint signs with it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn ensure_keys(&self) {
        if let Some(sets) = self.persistence.key_sets() {
            let realm = sts_core::realm::current_id();
            // THE POST-QUANTUM HALF TOO, where the realm signs with it
            // (`pqKeysForAsync()`): an ML-DSA or SLH-DSA ID Token, a
            // hybrid response's, is signed by a synchronous signer that
            // cannot wait for eleven keys to be made.
            let pq = sts_oauth::jwks::JwksPolicy::from_settings(
                &self.settings,
                &self.mode,
            )
            .post_quantum;
            // Not certified here: a token names its key by `kid`, and the
            // JWKS, which publishes the certificate, has it made.
            let made = if pq {
                sets.with_pq_keys(&realm).await
            } else {
                sets.open_or_make(&realm).await
            };
            if let Err(e) = made {
                tracing::error!(
                    "{}oauth2: the realm's key set could not be read: {}",
                    sts_core::log::tag(sts_core::errors::codes::STS_OAUTH_0184),
                    e
                );
            }
        }
    }
}

/// A method nobody routed on these paths: Express's `Cannot <METHOD>`
/// 404, which the HTTP layer makes Node's 405 from the `Allow` axum puts
/// on it (`sts_http::method_refusal`).
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) async fn unrouted(request: AxumRequest) -> Response {
    let (parts, _) = request.into_parts();
    sts_http::not_found(parts.method, parts.uri, None).await
}

impl OAuthStack {
    /// The routes, for the runtime's router.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn router(
        self: &Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
    ) -> axum::Router {
        let routes = axum::Router::new();
        let me = self.clone();
        let h = http.clone();
        let routes = routes.route(
            "/oauth2/authorize",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.authorize(h, r).await }
                }
            })
            .post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.authorize(h, r).await }
                }
            })
            .fallback(unrouted),
        );
        let routes = routes.route(
            "/oauth2/token",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { Box::pin(me.token(h, r)).await }
                }
            })
            .fallback(unrouted),
        );
        // RFC 7662 introspection (with RFC 9701's JWT answer) and RFC 7009
        // revocation.
        // CIBA's backchannel authentication endpoint (#131).
        let routes = routes.route(
            "/oauth2/bc-authorize",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.bc_authorize(h, r).await }
                }
            })
            .fallback(unrouted),
        );
        // RFC 8628's device authorization endpoint (#150).
        let routes = routes.route(
            "/oauth2/device_authorization",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.device_authorization(h, r).await }
                }
            })
            .fallback(unrouted),
        );
        let routes = routes.route(
            "/oauth2/introspect",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.introspect_or_revoke(h, r, true).await }
                }
            })
            .fallback(unrouted),
        );
        let routes = routes.route(
            "/oauth2/revoke",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.introspect_or_revoke(h, r, false).await }
                }
            })
            .fallback(unrouted),
        );
        // The three mode reports (`GET /oauth2/rfc9700`, `/oauth2/oauth21`,
        // `/oauth2/fapi`).
        let routes = routes.route(
            "/oauth2/rfc9700",
            axum::routing::get({
                let me = me.clone();
                move || {
                    let me = me.clone();
                    async move { me.report(true) }
                }
            })
            .fallback(unrouted),
        );
        let routes = routes.route(
            "/oauth2/oauth21",
            axum::routing::get({
                let me = me.clone();
                move || {
                    let me = me.clone();
                    async move { me.report(false) }
                }
            })
            .fallback(unrouted),
        );
        let routes = routes.route(
            "/oauth2/fapi",
            axum::routing::get({
                let me = me.clone();
                move || {
                    let me = me.clone();
                    async move { me.fapi_report() }
                }
            })
            .fallback(unrouted),
        );
        // `/oauth2/userinfo`, GET and POST (OIDC Core section 5.3.1).
        let routes = routes.route(
            "/oauth2/userinfo",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.userinfo(h, r).await }
                }
            })
            .post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.userinfo(h, r).await }
                }
            })
            .fallback(unrouted),
        );
        // `/oauth2/groups` (#2247), GET.
        let routes = routes.route(
            "/oauth2/groups",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.groups(h, r).await }
                }
            })
            .fallback(unrouted),
        );
        // `/oauth2/logout`, GET and POST (RP-Initiated Logout 1.0 section
        // 2's MUST).
        let routes = routes.route(
            "/oauth2/logout",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.logout(h, r).await }
                }
            })
            .post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.logout(h, r).await }
                }
            })
            .fallback(unrouted),
        );
        let routes = routes.route(
            "/oauth2/par",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.par(h, r).await }
                }
            })
            .fallback(par_method_not_allowed),
        );
        let routes = routes.route(
            "/.well-known/oauth-authorization-server",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.metadata(h, r, false, None).await }
                }
            }),
        );
        let routes = routes.route(
            "/.well-known/openid-configuration",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.metadata(h, r, true, None).await }
                }
            }),
        );
        let routes = routes.route(
            "/oauth2/autopost.js",
            axum::routing::get(|| async {
                let mut response = (
                    axum::http::StatusCode::OK,
                    [
                        (
                            axum::http::header::CONTENT_TYPE,
                            "application/javascript; charset=utf-8",
                        ),
                        (axum::http::header::CACHE_CONTROL, "no-store"),
                    ],
                    sts_oauth::authorize::AUTOPOST_SCRIPT,
                )
                    .into_response();
                if let Ok(v) = axum::http::HeaderValue::from_str(
                    &sts_http::csp::content_security_policy(&[
                        ("style-src", None),
                        ("img-src", None),
                    ]),
                ) {
                    response.headers_mut().insert("content-security-policy", v);
                }
                response
            }),
        );
        self.discovery_routes(self.check_session_route(routes), http)
    }

    /// The issuer-with-path forms (RFC 8414 section 3.1's inserted one and
    /// OpenID Connect Discovery section 4's appended one), the endpoints
    /// under every named authorization server's own name, and the
    /// documents the metadata links to.
    fn discovery_routes(
        self: &Arc<Self>,
        routes: axum::Router,
        http: Arc<sts_http::HttpLayer>,
    ) -> axum::Router {
        use axum::extract::Path;
        let me = self.clone();
        let h = http;
        let routes = routes.route(
            "/.well-known/oauth-authorization-server/{*rest}",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |Path(rest): Path<String>, r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.discovery_for_path(h, r, rest, false).await }
                }
            }),
        );
        let routes = routes.route(
            "/.well-known/openid-configuration/{*rest}",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |Path(rest): Path<String>, r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.discovery_for_path(h, r, rest, true).await }
                }
            }),
        );
        let routes = routes.route(
            "/{as}/.well-known/openid-configuration",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |Path(server): Path<String>, r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move { me.appended_discovery(h, r, server).await }
                }
            }),
        );
        let authorize = {
            let (me, h) = (me.clone(), h.clone());
            move |Path(server): Path<String>, r: AxumRequest| {
                let (me, h) = (me.clone(), h.clone());
                async move {
                    let inner = me.clone();
                    me.for_profile(server, move || inner.authorize(h, r)).await
                }
            }
        };
        let routes = routes.route(
            "/{as}/oauth2/authorize",
            axum::routing::get(authorize.clone())
                .post(authorize)
                .fallback(unrouted),
        );
        let routes = routes.route(
            "/{as}/oauth2/token",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |Path(server): Path<String>, r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move {
                        let inner = me.clone();
                        me.for_profile(server, move || inner.token(h, r)).await
                    }
                }
            })
            .fallback(unrouted),
        );
        let userinfo = {
            let (me, h) = (me.clone(), h.clone());
            move |Path(server): Path<String>, r: AxumRequest| {
                let (me, h) = (me.clone(), h.clone());
                async move {
                    let inner = me.clone();
                    let told =
                        move || async move { inner.userinfo(h, r).await };
                    me.for_profile(server, told).await
                }
            }
        };
        let routes = routes.route(
            "/{as}/oauth2/userinfo",
            axum::routing::get(userinfo.clone())
                .post(userinfo)
                .fallback(unrouted),
        );
        let routes = routes.route(
            "/{as}/oauth2/fapi",
            axum::routing::get({
                let me = me.clone();
                move |Path(server): Path<String>| {
                    let me = me.clone();
                    async move {
                        let inner = me.clone();
                        let told = move || async move { inner.fapi_report() };
                        me.for_profile(server, told).await
                    }
                }
            })
            .fallback(unrouted),
        );
        let mut routes = routes;
        for (path, introspect) in [
            ("/{as}/oauth2/introspect", true),
            ("/{as}/oauth2/revoke", false),
        ] {
            let (me, h) = (me.clone(), h.clone());
            routes = routes.route(
                path,
                axum::routing::post(
                    move |Path(server): Path<String>, r: AxumRequest| {
                        let (me, h) = (me.clone(), h.clone());
                        async move {
                            let inner = me.clone();
                            me.for_profile(server, move || {
                                inner.introspect_or_revoke(h, r, introspect)
                            })
                            .await
                        }
                    },
                )
                .fallback(unrouted),
            );
        }
        let logout = {
            let (me, h) = (me.clone(), h.clone());
            move |Path(server): Path<String>, r: AxumRequest| {
                let (me, h) = (me.clone(), h.clone());
                async move {
                    let inner = me.clone();
                    me.for_profile(server, move || inner.logout(h, r)).await
                }
            }
        };
        let routes = routes.route(
            "/{as}/oauth2/logout",
            axum::routing::get(logout.clone())
                .post(logout)
                .fallback(unrouted),
        );
        let routes = routes.route(
            "/{as}/oauth2/par",
            axum::routing::post({
                let (me, h) = (me.clone(), h.clone());
                move |Path(server): Path<String>, r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move {
                        let inner = me.clone();
                        me.for_profile(server, move || inner.par(h, r)).await
                    }
                }
            })
            .fallback(par_method_not_allowed),
        );
        let routes = self.registration_routes(&h, routes);
        // `/docs`, `/policy`, `/tos`: the documents the metadata links to.
        let routes = routes.route(
            "/docs",
            axum::routing::get({
                let (me, h) = (me.clone(), h.clone());
                move |r: AxumRequest| {
                    let (me, h) = (me.clone(), h.clone());
                    async move {
                        let (base, _, _, _) = me.arrived(&h, &r);
                        text_document(&format!(
                            "Authorization server (service_documentation).\n\n\
                             Every endpoint in {}/.well-known/oauth-authorization-server \
                             answers.\nTokens are RS256 JWTs signed with the key at \
                             {}/oauth2/jwks.\nNo credential is ever verified: this \
                             server exists to exercise a client.\n",
                            base, base
                        ))
                    }
                }
            }),
        );
        let routes = routes.route(
            "/policy",
            axum::routing::get(|| async {
                text_document(
                    "Authorization server policy (op_policy_uri). Test data \
                     only.\n",
                )
            }),
        );
        routes.route(
            "/tos",
            axum::routing::get(|| async { text_document(&tos_text()) }),
        )
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn arrived(
        &self,
        http: &sts_http::HttpLayer,
        request: &AxumRequest,
    ) -> (String, HeaderMap, String, String) {
        let over_tls = request
            .extensions()
            .get::<sts_http::cookie_wire::OverTls>()
            .is_some();
        let peer = request
            .extensions()
            .get::<sts_http::client_address::Peer>()
            .copied();
        let headers = request.headers().clone();
        let prefix = http.registry().current_prefix();
        // `asBaseOf(req)`: a named authorization server is its own issuer.
        let base = format!(
            "{}{}",
            sts_authn_api::router::base_of(
                &self.settings,
                &headers,
                over_tls,
                &prefix,
            ),
            named::path_of(&named::current())
        );
        let address = http.client_address_of(&headers, peer.as_ref());
        let body = request
            .extensions()
            .get::<sts_http::body::ParsedBody>()
            .and_then(|b| b.text.clone())
            .unwrap_or_default();
        (base, headers, address, body)
    }

    async fn authorize(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, address, body) = self.arrived(&http, &request);
        let url = match request.uri().query() {
            Some(q) => format!("{}?{}", request.uri().path(), q),
            None => request.uri().path().to_string(),
        };
        let mut session_request = sts_authn::ports::Request {
            cookie: header_of(&headers, "cookie"),
            user_agent: header_of(&headers, "user-agent"),
            skipped: header_of(&headers, "secure-session-skipped"),
            address,
            url,
            ..sts_authn::ports::Request::default()
        };
        session_request.accounts.lock().response_open = true;
        self.sessions
            .spend_account_ticket(&mut session_request)
            .await;
        let query = session_request
            .url
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default();
        let ask = AuthorizeAsk {
            method: request.method().to_string(),
            content_type: header_of(&headers, "content-type"),
            query,
            body,
            accept: header_of(&headers, "accept"),
            accept_language: header_of(&headers, "accept-language"),
            base,
            prefix: http.registry().current_prefix(),
            request: session_request.clone(),
            federation: self.federation.clone(),
            ..AuthorizeAsk::default()
        };
        // `/oauth2/authorize` IS AN ARRIVAL PATH (`ARRIVAL_PATHS`): a
        // browser that arrives with no `sts_session` is given an arrival
        // session, which the sign-in it is sent to binds its step to.
        self.sessions.touch_arrival_session(&session_request);
        let mut arrival = sts_authn::ports::Response::default();
        if self
            .sessions
            .cookie_session(
                Some(&session_request),
                sts_authn_api::door::SESSION_COOKIE,
            )
            .is_none()
            && self
                .sessions
                .start_arrival_session(
                    &session_request,
                    &mut arrival,
                    "arrival",
                )
                .is_none()
        {
            tracing::debug!("oauth2: no arrival session was started.");
        }
        // AN RFC 9101 REQUEST OBJECT'S jti, claimed in the shared history
        // on arrival (`lookUp()` reads it, `spend()` keeps it); a redirect
        // is the endpoint's success, so anything below 400 keeps a claim
        // the verifier spent.
        let input = if ask.method.eq_ignore_ascii_case("POST") {
            sts_oauth::js::fold(&sts_oauth::js::form_decode(&ask.body))
        } else {
            sts_oauth::js::fold(&sts_oauth::js::form_decode(&ask.query))
        };
        let claimed = sts_oauth::used_assertions::reserve_request_object(
            &self.used, &input,
        )
        .await;
        let answer = sts_oauth::used_assertions::ARRIVAL
            .scope(claimed.clone(), self.authorize.answer(&ask))
            .await;
        claimed.settle(&self.used, answer.status, 400).await;
        let mut response = answer.into_response();
        for line in arrival.cookies {
            if let Ok(v) = axum::http::HeaderValue::from_str(&line) {
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, v);
            }
        }
        // What the session core queued on the request (an account set's
        // cookie, #561).
        for line in session_request.accounts.lock().appended.drain(..) {
            if let Ok(v) = axum::http::HeaderValue::from_str(&line) {
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, v);
            }
        }
        response
    }

    /// `GET`/`POST /oauth2/logout` (RP-Initiated Logout 1.0): the page or
    /// the return, with the cookies the session core wrote.
    async fn logout(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, address, body) = self.arrived(&http, &request);
        let url = match request.uri().query() {
            Some(q) => format!("{}?{}", request.uri().path(), q),
            None => request.uri().path().to_string(),
        };
        let mut session_request = sts_authn::ports::Request {
            cookie: header_of(&headers, "cookie"),
            user_agent: header_of(&headers, "user-agent"),
            skipped: header_of(&headers, "secure-session-skipped"),
            address,
            url,
            ..sts_authn::ports::Request::default()
        };
        session_request.accounts.lock().response_open = true;
        self.sessions
            .spend_account_ticket(&mut session_request)
            .await;
        let query = session_request
            .url
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default();
        let ask = sts_oauth::logout_endpoint::LogoutAsk {
            method: request.method().to_string(),
            content_type: header_of(&headers, "content-type"),
            query,
            body,
            accept_language: header_of(&headers, "accept-language"),
            fetch_dest: header_of(&headers, "sec-fetch-dest"),
            fetch_mode: header_of(&headers, "sec-fetch-mode"),
            base,
            prefix: http.registry().current_prefix(),
            as_path: named::path_of(&named::current()),
            request: session_request.clone(),
        };
        let answered = self.logout.answer(&ask);
        let mut response = answered.answer.into_response();
        for line in answered
            .response
            .cookies
            .iter()
            .cloned()
            .chain(session_request.accounts.lock().appended.drain(..))
        {
            if let Ok(v) = axum::http::HeaderValue::from_str(&line) {
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, v);
            }
        }
        response
    }

    /// `POST /oauth2/par` (RFC 9126).
    async fn par(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, address, body) = self.arrived(&http, &request);
        let peer = self.trust.client_of(connection_of(&request)).await;
        let ask = AuthorizeAsk {
            method: "POST".into(),
            content_type: header_of(&headers, "content-type"),
            body,
            accept: header_of(&headers, "accept"),
            base,
            prefix: http.registry().current_prefix(),
            request: sts_authn::ports::Request {
                address,
                ..sts_authn::ports::Request::default()
            },
            federation: self.federation.clone(),
            ..AuthorizeAsk::default()
        };
        let dpop = headers
            .get("dpop")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        fn sendable<T: Send>(t: T) -> T {
            t
        }
        // The client assertion and the request object, claimed on arrival
        // and settled by the answer (a push is answered 201).
        let folded =
            sts_oauth::js::fold(&sts_oauth::js::form_decode(&ask.body));
        let authorization = header_of(&headers, "authorization");
        let client_id =
            sts_oauth::token_endpoint::client_from(&authorization, &folded)
                .client_id;
        let arrival = sts_oauth::used_assertions::reserve_for_token(
            &self.used, &folded, &client_id,
        )
        .await;
        let objects = sts_oauth::used_assertions::reserve_request_object(
            &self.used, &folded,
        )
        .await;
        arrival.absorb(&objects);
        let answer = sts_oauth::used_assertions::ARRIVAL
            .scope(
                arrival.clone(),
                sendable(self.authorize.push(
                    &ask,
                    &self.tokens,
                    &authorization,
                    peer,
                    dpop.as_deref(),
                )),
            )
            .await;
        arrival.settle(&self.used, answer.status, 300).await;
        answer.into_response()
    }

    /// `bcp.state()` or `oauth21.state()`, for the ambient realm.
    fn report(&self, rfc9700: bool) -> Response {
        let reports = sts_oauth::reports::Reports {
            settings: &self.settings,
            mode: &self.mode,
        };
        let grants = &self.tokens.grants;
        let state = if rfc9700 {
            reports.rfc9700(sts_oauth::reports::Remembered {
                transactions: grants.transactions.len(),
                client_assertions: self.tokens.auth.assertions_remembered(),
                refresh_tokens: grants.refresh_tokens.len(),
                refresh_families: grants.refresh_families.len(),
            })
        } else {
            reports.oauth21_state()
        };
        sts_oauth::reports::answer(&state).into_response()
    }

    /// `fapiReport()`: the profile of the authorization server asked, named
    /// or default.
    fn fapi_report(&self) -> Response {
        let own = self.servers.fapi_of(&named::current());
        let alg = self.tokens.algorithms().access();
        let fapi = sts_oauth::fapi::Fapi::of(&self.settings);
        sts_oauth::reports::answer(&fapi.report(&own, &alg)).into_response()
    }

    /// `userinfoResponse()`: the base is `baseUrlOf(req)` — the realm's,
    /// never a named server's, since UserInfo is the realm's resource.
    async fn userinfo(
        &self,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        let ask = self.presented_at(http, request, "/oauth2/userinfo").await;
        fn sendable<T: Send>(t: T) -> T {
            t
        }
        sendable(self.userinfo.answer(&ask)).await.into_response()
    }

    /// `GET /oauth2/groups`: a groups claim past its cap, to its own token.
    async fn groups(
        &self,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        let mut ask = self.presented_at(http, request, "/oauth2/groups").await;
        ask.any_audience = true;
        self.userinfo.groups(&ask).await.into_response()
    }

    /// A request to a door an access token opens.
    async fn presented_at(
        &self,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
        path: &str,
    ) -> sts_oauth::userinfo::UserinfoAsk {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, _address, body) = self.arrived(&http, &request);
        let token_in_query = request
            .uri()
            .query()
            .map(|q| {
                sts_oauth::js::form_decode(q)
                    .iter()
                    .any(|(k, _)| k == "access_token" || k == "token")
            })
            .unwrap_or(false);
        sts_oauth::userinfo::UserinfoAsk {
            any_audience: false,
            query: request.uri().query().unwrap_or("").to_string(),
            htu: format!("{base}{path}"),
            base,
            method: request.method().as_str().to_string(),
            authorization: header_of(&headers, "authorization"),
            dpop: headers
                .get("dpop")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            content_type: header_of(&headers, "content-type"),
            body,
            token_in_query,
            peer_der: connection_of(&request)
                .and_then(|c| c.tls)
                .and_then(|tls| tls.peer_chain.into_iter().next()),
        }
    }

    /// `POST /oauth2/introspect` and `POST /oauth2/revoke`.
    async fn introspect_or_revoke(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
        introspect: bool,
    ) -> Response {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, address, body) = self.arrived(&http, &request);
        let peer = self.trust.client_of(connection_of(&request)).await;
        let ask = sts_oauth::introspection::EndpointAsk {
            base,
            address,
            body,
            authorization: header_of(&headers, "authorization"),
            accept: header_of(&headers, "accept"),
            dpop: dpop_of(&headers),
            peer,
        };
        fn sendable<T: Send>(t: T) -> T {
            t
        }
        if introspect {
            sendable(self.tokens.introspect(&ask)).await.into_response()
        } else {
            sendable(self.tokens.revoke_request(&ask))
                .await
                .into_response()
        }
    }

    /// `POST /oauth2/bc-authorize` (CIBA Core section 7).
    async fn bc_authorize(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, address, body) = self.arrived(&http, &request);
        let peer = self.trust.client_of(connection_of(&request)).await;
        let ask = sts_oauth::introspection::EndpointAsk {
            base,
            address,
            body,
            authorization: header_of(&headers, "authorization"),
            accept: header_of(&headers, "accept"),
            dpop: dpop_of(&headers),
            peer,
        };
        fn sendable<T: Send>(t: T) -> T {
            t
        }
        sendable(self.tokens.bc_authorize(&ask))
            .await
            .into_response()
    }

    /// `POST /oauth2/device_authorization` (RFC 8628 section 3.1).
    async fn device_authorization(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, address, body) = self.arrived(&http, &request);
        let peer = self.trust.client_of(connection_of(&request)).await;
        let htu = format!("{}/oauth2/device_authorization", base);
        let dpop = dpop_of(&headers);
        let ask = sts_oauth::introspection::EndpointAsk {
            base,
            address,
            body,
            authorization: header_of(&headers, "authorization"),
            accept: header_of(&headers, "accept"),
            dpop: dpop_of(&headers),
            peer,
        };
        fn sendable<T: Send>(t: T) -> T {
            t
        }
        sendable(
            self.tokens
                .device_authorization(&ask, dpop.as_deref(), &htu),
        )
        .await
        .into_response()
    }

    async fn token(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
    ) -> Response {
        self.reload_directory();
        self.ensure_keys().await;
        let (base, headers, address, body) = self.arrived(&http, &request);
        let peer = self.trust.client_of(connection_of(&request)).await;
        let ask = TokenAsk {
            base: base.clone(),
            address,
            body,
            authorization: header_of(&headers, "authorization"),
            dpop: headers
                .get("dpop")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            htu: format!("{}/oauth2/token", base),
            peer,
            ..TokenAsk::default()
        };
        fn sendable<T: Send>(t: T) -> T {
            t
        }
        Box::pin(sendable(self.tokens.answer(&ask)))
            .await
            .into_response()
    }

    /// `sendAsMetadata()` and `sendOidcMetadata()`: the document of the
    /// request's authorization server, its profile applied (twice for the
    /// OpenID one, as Node applies it: the OpenID members are merged after
    /// `asMetadata()` ran), signed. Built inside that server's own FAPI
    /// profile, whichever address it was asked at: the endpoints under its
    /// name put the profile in force themselves, and these addresses are
    /// not under it.
    async fn metadata(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
        oidc: bool,
        issuer: Option<String>,
    ) -> Response {
        let own = self.servers.fapi_of(&named::current());
        let made = Box::pin(self.document(http, request, oidc, issuer));
        named::with_fapi(own, made).await
    }

    /// The languages the people of a realm have claims in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn claim_languages(&self, realm: &str) -> Vec<String> {
        let field = sts_directory::Field::ClaimLanguage;
        self.index.values(realm, field)
    }

    /// The document itself, the server and its profile in force.
    async fn document(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
        oidc: bool,
        issuer: Option<String>,
    ) -> Response {
        // It names the access types that the applications declare.
        self.reload_directory();
        self.ensure_keys().await;
        let (base, _, _, _) = self.arrived(&http, &request);
        let id = named::current();
        let own = named::path_of(&id);
        let realm_base =
            base.strip_suffix(own.as_str()).unwrap_or(&base).to_string();
        let inputs = sts_oauth::metadata::MetadataInputs {
            settings: &self.settings,
            mode: &self.mode,
            base: &base,
            ui_locales: offered(&self.catalogs),
            grant_types: self.tokens.grant_types_supported(),
            details_types: self.tokens.rich().types_supported(),
            mtls_available: self.settings.value_of("global.https").as_bool(),
            realm_base: &realm_base,
        };
        let mut doc = if oidc {
            let applied = sts_oauth::metadata::oidc_metadata(
                &inputs,
                issuer.as_deref(),
                &self.claim_languages(&sts_core::realm::current_id()),
            );
            self.servers.capabilities_of(&id, applied, "oauth")
        } else {
            self.servers.capabilities_of(
                &id,
                sts_oauth::metadata::as_metadata(&inputs),
                "oauth",
            )
        };
        let claims = sts_oauth::metadata::signed_metadata_claims(
            &doc,
            chrono::Utc::now().timestamp(),
        );
        let signer = &self.tokens.signer;
        // `signPublishedDocumentAsync()`: as the setting names, or the
        // realm's default where it does not sign with that one.
        let named = self.settings.value_of("oauth2.signedMetadataAlgorithm");
        let named = Some(named.as_str()).filter(|alg| !alg.is_empty());
        let alg = sts_oauth::token_algorithms::usable_in_realm(
            &self.settings,
            named.unwrap_or("RS256").to_string(),
        );
        match signer.sign(&claims, "JWT", &alg).await {
            Ok(signed) => {
                doc["signed_metadata"] = json!(signed);
            }
            Err(e) => tracing::error!(
                "{}signed_metadata: {}",
                sts_core::log::tag(sts_core::errors::codes::STS_OAUTH_0183),
                e
            ),
        }
        let body = serde_json::to_string_pretty(&doc).unwrap_or_default();
        (
            axum::http::StatusCode::OK,
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "application/json; charset=utf-8",
                ),
                (axum::http::header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response()
    }

    /// `asMetadata()` outside a request (`asTruthRequest()`): what this
    /// service says of the default authorization server, with that one's
    /// own profile on it or not.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn own_document(&self, profiled: bool) -> Json {
        self.document_at(&self.own_base(), profiled)
    }

    /// The same, as it is said to somebody who reached this service at
    /// `base`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn document_at(&self, base: &str, profiled: bool) -> Json {
        self.reload_directory();
        let own = self.servers.fapi_of(named::DEFAULT_ID);
        let built = named::inside_fapi(own, || {
            sts_oauth::metadata::as_metadata(
                &sts_oauth::metadata::MetadataInputs {
                    settings: &self.settings,
                    mode: &self.mode,
                    base,
                    ui_locales: offered(&self.catalogs),
                    grant_types: self.tokens.grant_types_supported(),
                    details_types: self.tokens.rich().types_supported(),
                    mtls_available: self
                        .settings
                        .value_of("global.https")
                        .as_bool(),
                    realm_base: base,
                },
            )
        });
        if profiled {
            self.servers
                .capabilities_of(named::DEFAULT_ID, built, "oauth")
        } else {
            built
        }
    }

    /// Where this service is reached, with no request to say so.
    fn own_base(&self) -> String {
        let pinned = self.settings.value_of("global.publicBaseUrl");
        let pinned = pinned.as_str().trim().trim_end_matches('/').to_string();
        let origin = if pinned.is_empty() {
            let secure = self.settings.value_of("global.https").as_bool();
            format!(
                "{}://localhost:{}",
                if secure { "https" } else { "http" },
                self.settings.value_of("global.port").as_int()
            )
        } else {
            pinned
        };
        format!("{origin}{}", self.registry.current_prefix())
    }

    /// `issuerPathTarget(raw)`: `[realm/<id>][/<server>]` — a realm that
    /// exists, named only where no realm is entered yet, and at most one
    /// server segment of the profile id's shape; `None` names nothing.
    fn issuer_path_target(
        &self,
        raw: &str,
    ) -> Option<(Arc<sts_core::realm::Realm>, String)> {
        let mut segments: Vec<&str> =
            raw.split('/').filter(|s| !s.is_empty()).collect();
        let mut realm = sts_core::realm::current();
        if segments.first() == Some(&"realm") {
            let named_realm = if segments.len() >= 2 && realm.is_default() {
                self.registry.get(segments[1])
            } else {
                None
            };
            match named_realm {
                Some(r) if segments[1] != sts_core::realm::DEFAULT_ID => {
                    realm = r;
                }
                _ => return None,
            }
            segments.drain(..2);
        }
        if segments.len() > 1
            || (segments.len() == 1 && !named::id_shape(segments[0]))
        {
            return None;
        }
        Some((realm, segments.first().unwrap_or(&"").to_string()))
    }

    /// `profileFromPath(raw)`: fetching the metadata is accessing the
    /// server, so a name that arrives here is created as at an endpoint.
    fn profile_from_path(&self, server: &str) -> String {
        if server.is_empty() || server == named::DEFAULT_ID {
            return named::DEFAULT_ID.to_string();
        }
        self.servers.ensure(server, true, true);
        server.to_string()
    }

    /// `discoveryForPath()`: the RFC 8414 inserted form, answered inside
    /// the realm and for the server the path names, or Express's 404
    /// (`STS-OAUTH-0594`).
    async fn discovery_for_path(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
        rest: String,
        oidc: bool,
    ) -> Response {
        let Some((realm, server)) = self.issuer_path_target(&rest) else {
            tracing::debug!(
                "{}oauth2: the discovery path names nothing.",
                sts_core::log::tag(sts_core::errors::codes::STS_OAUTH_0594)
            );
            return unrouted(request).await;
        };
        let me = self.clone();
        sts_core::realm::run(realm, async move {
            let id = me.profile_from_path(&server);
            named::run(id, me.metadata(http, request, oidc, None)).await
        })
        .await
    }

    /// The path-appended form, `/<server>/.well-known/openid-configuration`:
    /// the issuer built back up from the path the request arrived on.
    async fn appended_discovery(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        request: AxumRequest,
        server: String,
    ) -> Response {
        let target = self.issuer_path_target(&server);
        if target.is_none() || server == "realm" {
            tracing::debug!(
                "{}oauth2: the discovery path names nothing.",
                sts_core::log::tag(sts_core::errors::codes::STS_OAUTH_0594)
            );
            return unrouted(request).await;
        }
        let id = self.profile_from_path(&server);
        let me = self.clone();
        named::run(id, async move {
            let (base, _, _, _) = me.arrived(&http, &request);
            me.clone().metadata(http, request, true, Some(base)).await
        })
        .await
    }

    /// `forProfile(handler)`: a route under `/<as>/…` answered for that
    /// authorization server, created on first sight; a malformed name is
    /// refused `invalid_request` (`STS-OAUTH-0186`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn for_profile<F, Fut>(
        self: Arc<Self>,
        server: String,
        handler: F,
    ) -> Response
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Response>,
    {
        // `validation.checkParsed({ as }, 'params', AS_PROFILE_PARAMS)`:
        // the model bounds the segment; an unknown name is not refused.
        let mut params = Map::new();
        params.insert("as".into(), Json::from(server.clone()));
        let id = match sts_oauth::model::check(
            "authorization-server",
            &params,
            "params",
        ) {
            Ok(v) => sts_oauth::js::string_of(v.get("as")).trim().to_string(),
            Err(e) => {
                return sts_oauth::answer::Answer::refusal(
                    sts_core::errors::codes::STS_OAUTH_0186,
                    400,
                    "invalid_request",
                    &e.detail,
                )
                .into_response();
            }
        };
        self.servers.ensure(&id, true, true);
        // A NAMED SERVER'S OWN FAPI PROFILE (#138): in force for its
        // requests, the realm's where it names none.
        let own = self.servers.fapi_of(&id);
        // On the heap: this is a second future around the whole of an
        // endpoint's, and a request thread's stack holds one.
        let work = Box::pin(handler());
        named::run(id, named::with_fapi(own, work)).await
    }
}

/// `parMethodNotAllowed()`: 405, `Allow: POST`.
/// The connection a request arrived on, as its listener described it.
fn connection_of(request: &AxumRequest) -> Option<sts_tls::ConnectionFacts> {
    request.extensions().get().cloned()
}

async fn par_method_not_allowed() -> Response {
    let mut a = sts_oauth::answer::Answer::refusal(
        sts_core::errors::codes::STS_OAUTH_0401,
        405,
        "invalid_request",
        "The pushed authorization request endpoint accepts POST only (RFC \
         9126 section 2), with the authorization request in an \
         application/x-www-form-urlencoded body.",
    );
    a.set("Allow", "POST");
    a.set("Cache-Control", "no-store");
    a.into_response()
}

/// `res.type('text/plain').send(text)`.
fn text_document(text: &str) -> Response {
    (
        axum::http::StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        text.to_string(),
    )
        .into_response()
}

/// `/tos`'s text.
fn tos_text() -> String {
    "Authorization server terms of service (op_tos_uri). Test data only.\n"
        .to_string()
}

/// `i18n.offered()`'s tags.
fn offered(catalogs: &sts_http::i18n::Catalogs) -> Vec<String> {
    catalogs
        .offered()
        .iter()
        .map(|o| sts_oauth::js::string_of(o.get("tag")))
        .collect()
}

/// The consent screen's operations behind `/authn-api/consent`
/// (`consent_screen.ts`'s, reached by the door's late binding).
struct ConsentDoor(Arc<sts_oauth::consent::ConsentScreen>, Arc<Persistence>);

impl sts_authn_api::ports::ConsentPages for ConsentDoor {
    fn claim(
        &self,
        id: &str,
        session_id: &str,
        call: &sts_authn_api::flow::Call,
    ) -> bool {
        self.0.claim_for_browser(id, session_id, &call.request)
    }

    fn view(
        &self,
        call: &sts_authn_api::flow::Call,
        id: &str,
    ) -> Result<
        (Json, String, String),
        (sts_core::errors::ErrorCode, sts_core::sentence::Sentence),
    > {
        let record = self
            .0
            .asked_of(&call.request, id, false)
            .map_err(|(code, why)| (code, why.into()))?;
        let text = |name: &str| sts_oauth::js::string_of(record.get(name));
        Ok((
            self.0.view(&call.base, &record),
            text("uiLocales"),
            text("username"),
        ))
    }

    fn act(
        &self,
        call: &sts_authn_api::flow::Call,
        id: &str,
        action: &str,
    ) -> sts_authn_api::ports::ConsentAnswer {
        use sts_authn_api::ports::ConsentAnswer;
        use sts_oauth::consent::ActOutcome;
        match self.0.act(&call.request, id, action) {
            ActOutcome::Refused { code, why } => {
                let why = why.into();
                ConsentAnswer::Refused { code, why }
            }
            ActOutcome::Back {
                target,
                username,
                code,
            } => ConsentAnswer::Back {
                target,
                username,
                code,
            },
        }
    }

    fn settle(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>
    {
        Box::pin(async move {
            if let Err(e) = self.1.flush().await {
                tracing::warn!(
                    "consent: the answer's write was not committed before \
                     the answer was sent: {}",
                    e
                );
            }
        })
    }
}

impl OAuthStack {
    /// `ConsentScreen.registerRoutes()`: `GET /oauth2/consent` — the
    /// sign-in surface's shell once the three checks pass, refused as
    /// `invalid_request` otherwise — and the screen's operations behind
    /// `/authn-api/consent/{id}` (#576). The page's script,
    /// `/oauth2/consent.js`, is the static surfaces' host's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn consent_router(
        self: &Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        surfaces: Arc<sts_http::surfaces::SurfaceHost>,
        api: &sts_authn_api::door::AuthnApi,
    ) -> axum::Router {
        api.set_consent(Arc::new(ConsentDoor(
            self.consent.clone(),
            self.persistence.clone(),
        )));
        let me = self.clone();
        axum::Router::new().route(
            sts_oauth::consent::CONSENT_PATH,
            axum::routing::get(move |r: AxumRequest| {
                let (me, h, surfaces) =
                    (me.clone(), http.clone(), surfaces.clone());
                async move { me.consent_shell(h, surfaces, r).await }
            })
            .fallback(unrouted),
        )
    }

    async fn consent_shell(
        self: Arc<Self>,
        http: Arc<sts_http::HttpLayer>,
        surfaces: Arc<sts_http::surfaces::SurfaceHost>,
        request: AxumRequest,
    ) -> Response {
        self.reload_directory();
        let (_, headers, address, _) = self.arrived(&http, &request);
        let query = request.uri().query().unwrap_or("").to_string();
        let shell = |client: &str, person: &str| {
            let shown = (self.consent.client_display)(client);
            let html = surfaces.shells().consent(&headers, "", client, person);
            let options = sts_http::surfaces::Shells::client_options(&shown);
            sts_http::shell::serve(&headers, html, &options)
        };
        let asked = sts_oauth::js::fold(&sts_oauth::js::form_decode(&query));
        let named = sts_oauth::js::string_of(asked.get("consent"));
        if self.mode.hides_step_ids() && named.is_empty() {
            return shell("", "");
        }
        let checked = match sts_oauth::model::check("consent", &asked, "query")
        {
            Ok(v) => v,
            Err(e) => {
                return sts_oauth::answer::Answer::refusal(
                    sts_core::errors::codes::STS_OAUTH_0148,
                    400,
                    "invalid_request",
                    &e.detail,
                )
                .into_response();
            }
        };
        let session_request = sts_authn::ports::Request {
            cookie: header_of(&headers, "cookie"),
            user_agent: header_of(&headers, "user-agent"),
            skipped: header_of(&headers, "secure-session-skipped"),
            address,
            url: request.uri().to_string(),
            ..sts_authn::ports::Request::default()
        };
        let id = sts_oauth::js::string_of(checked.get("consent"));
        match self.consent.asked_of(&session_request, &id, false) {
            Err((code, why)) => sts_oauth::answer::Answer::refusal(
                code,
                400,
                "invalid_request",
                &why,
            )
            .into_response(),
            Ok(record) => shell(
                &sts_oauth::js::string_of(record.get("clientId")),
                &sts_oauth::js::string_of(record.get("username")),
            ),
        }
    }
}
