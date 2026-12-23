// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A CLIENT'S ASSERTION IS VERIFIED WITH, beyond its own registration:
//! the realm's keys that open an encrypted one, the document at its
//! `jwks_uri` (`client_jwks.js`), a certificate this realm issued, the key
//! sets an administrator bound to it, and certificate trust's answers about
//! the certificate a registered key carries.
//!
//! A certificate or a chain that cannot be judged refuses the assertion, in
//! both modes: it is the client's only credential.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use hyper::Method;
use serde_json::Value as Json;
use sts_cache::{clip_key, CacheRegistry, Counter, Descriptor, Row, Scope};
use sts_cluster::schedule::BoxFuture;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_crypto::jwe::JwePolicy;
use sts_crypto::xmldsig::XmlPolicy;
use sts_crypto::xmlenc::{decrypt_element, DecryptOptions, DecryptionKey};
use sts_enroll::core::trust::san_uris;
use sts_oauth::assertion_jwe::Opening;
use sts_oauth::client_auth::{
    AssertionKeys, AuthRefusal, BoundSet, IssuedKey, KeysOf, OpenedXml,
    RegisteredKey,
};
use sts_oauth::token_endpoint::Awaited;
use sts_pki::x509::read::Certificate;
use sts_registers::applications::ApplicationRegistry;
use sts_store::persistence::Persistence;
use sts_threads::crypto::CryptoPool;
use sts_trust::checks::Ask as TrustAsk;
use sts_trust::material::Cert;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;
use sts_trust::realm_chain::{Registered, SigningKey};
use sts_trust::revocation::registered::Material;
use sts_trust::revocation::Status;

use crate::outbound::{Ask, Effect};
use crate::trust::Trust;

const JOSE_SIGNER: &str = "jose-signer";
const SAML_SIGNER: &str = "saml-signer";
/// `MAX_CACHED_KEY_SETS`, per realm.
const MAX_CACHED_KEY_SETS: usize = 256;

fn refusal(code: ErrorCode, description: String) -> AuthRefusal {
    AuthRefusal {
        code,
        description,
        error: String::new(),
        status: 0,
    }
}

/// A JWK Set as it was fetched.
#[derive(Clone)]
struct Fetched {
    document: Json,
    at: i64,
    until: i64,
}

impl Fetched {
    fn names(&self, kid: &str) -> bool {
        kid.is_empty()
            || self.document["keys"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k["kid"] == kid))
    }
}

/// `keySets`: by realm and address.
type Held = HashMap<(String, String), Fetched>;

/// `client_jwks.js`: the documents clients publish their keys at.
struct PublishedKeys {
    settings: Arc<Settings>,
    held: Mutex<Held>,
}

impl PublishedKeys {
    fn lock(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seconds(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    /// What is held for an address and may be used without asking again. A
    /// `kid` it lacks has it read again, but no oftener than
    /// `oauth2.clientJwksRefetchS`: anybody can invent one.
    fn usable(&self, uri: &str, kid: &str, now: i64) -> Option<Json> {
        let refetch = self.seconds("oauth2.clientJwksRefetchS") * 1000;
        self.fresh(uri, now)
            .filter(|held| held.names(kid) || now - held.at < refetch)
            .map(|held| held.document)
    }

    fn fresh(&self, uri: &str, now: i64) -> Option<Fetched> {
        let key = (sts_core::realm::current_id(), uri.to_string());
        self.lock().get(&key).filter(|h| h.until > now).cloned()
    }

    fn keep(&self, uri: &str, document: Json, now: i64) {
        let life = self.seconds("oauth2.clientJwksCacheS") * 1000;
        let realm = sts_core::realm::current_id();
        let key = (realm.clone(), uri.to_string());
        let mut held = self.lock();
        if !held.contains_key(&key) {
            let mut here: Vec<_> = held
                .iter()
                .filter(|((r, _), _)| *r == realm)
                .map(|(key, one)| (one.at, key.clone()))
                .collect();
            if here.len() >= MAX_CACHED_KEY_SETS {
                here.sort();
                held.remove(&here[0].1);
            }
        }
        held.insert(
            key,
            Fetched {
                document,
                at: now,
                until: now + life.max(1000),
            },
        );
    }
}

impl Descriptor for PublishedKeys {
    fn name(&self) -> &str {
        "oauth2.client-jwks"
    }
    fn title(&self) -> &str {
        "Fetched client key sets"
    }
    fn description(&self) -> &str {
        "The JSON Web Key Set a client's registered jwks_uri answered with, \
         so its client assertions, request objects and encrypted responses \
         find its keys without a fetch per request (#120)."
    }
    fn owner(&self) -> &str {
        "oauth-oidc/client_jwks.js"
    }
    fn scope(&self) -> Scope {
        Scope::Realm
    }
    fn max_entries(&self) -> usize {
        MAX_CACHED_KEY_SETS
    }
    fn bound(&self) -> String {
        format!(
            "Enforced: {MAX_CACHED_KEY_SETS} key sets per realm, the oldest \
             dropped and fetched again when next needed."
        )
    }
    fn lifetime(&self) -> String {
        format!(
            "oauth2.clientJwksCacheS ({} s) after the fetch, per realm; \
             sooner when a kid it lacks is asked for.",
            self.seconds("oauth2.clientJwksCacheS")
        )
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        Ok(self
            .lock()
            .iter()
            .map(|((realm, uri), held)| {
                Row::timed(
                    Some(realm.clone()),
                    clip_key(uri, 0),
                    Some(held.until),
                    now,
                )
            })
            .collect())
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        let mut held = self.lock();
        let before = held.len();
        held.retain(|_, one| one.until > now);
        Ok(before - held.len())
    }
    fn settings(&self) -> Vec<String> {
        vec![
            "oauth2.clientJwksCacheS".into(),
            "oauth2.clientJwksRefetchS".into(),
        ]
    }
}

/// What it is made over.
pub struct Parts<'a> {
    pub settings: &'a Arc<Settings>,
    pub mode: &'a Arc<Mode>,
    pub persistence: &'a Arc<Persistence>,
    pub trust: &'a Arc<Trust>,
    pub crypto: &'a Arc<CryptoPool>,
    pub applications: &'a Arc<ApplicationRegistry>,
    pub caches: &'a Arc<CacheRegistry>,
}

/// The realm's answers to [`AssertionKeys`].
pub struct RealmAssertionKeys {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    persistence: Arc<Persistence>,
    trust: Arc<Trust>,
    crypto: Arc<CryptoPool>,
    applications: Arc<ApplicationRegistry>,
    published: Arc<PublishedKeys>,
    fetches: Counter,
}

impl RealmAssertionKeys {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(from: &Parts<'_>) -> RealmAssertionKeys {
        let published = Arc::new(PublishedKeys {
            settings: from.settings.clone(),
            held: Mutex::default(),
        });
        RealmAssertionKeys {
            settings: from.settings.clone(),
            mode: from.mode.clone(),
            persistence: from.persistence.clone(),
            trust: from.trust.clone(),
            crypto: from.crypto.clone(),
            applications: from.applications.clone(),
            fetches: from.caches.register(published.clone()),
            published,
        }
    }

    fn opening(&self, registered: &Json) -> Result<Opening, AuthRefusal> {
        let text = |name: &str| {
            registered[name].as_str().unwrap_or_default().to_string()
        };
        let held = self
            .persistence
            .key_sets()
            .and_then(|sets| sets.open(&sts_core::realm::current_id()))
            .ok_or_else(|| {
                refusal(
                    codes::STS_OAUTH_0030,
                    "this assertion is encrypted and no key set is held for \
                     this realm."
                        .to_string(),
                )
            })?;
        let least = self
            .settings
            .value_of("security.pbes2MinIterations")
            .as_int();
        Ok(Opening {
            keys: held.blob,
            kem_algs: self
                .settings
                .value_of("keys.encryptionKemAlgs")
                .as_list()
                .to_vec(),
            secret: text("client_secret"),
            registered_alg: text("request_object_encryption_alg"),
            now_ms: sts_core::time::now_ms_f64(),
            policy: JwePolicy {
                cbc: self.mode.allows_cbc_jwe(),
                legacy_hashes: self.mode.allows_legacy_hashes(),
            },
            pbes2_min_iterations: u64::try_from(least).unwrap_or(0),
        })
    }

    async fn fetch(&self, uri: &str) -> Result<Json, String> {
        let number = |key: &str| {
            u64::try_from(self.settings.value_of(key).as_int()).unwrap_or(0)
        };
        // Boxed: the client's own future is deep, and every request's future
        // would hold it.
        let sent: BoxFuture<'_, _> = Box::pin(
            self.trust.outbound.send(Ask {
                family: &FEDERATION,
                url: uri,
                method: Method::GET,
                headers: vec![(
                    "accept",
                    "application/jwk-set+json, application/json".to_string(),
                )],
                body: Vec::new(),
                agent: "client keys",
                timeout: Duration::from_millis(number(
                    "federation.outboundTimeoutMs",
                )),
                cap: usize::try_from(number("federation.maxResponseBytes"))
                    .unwrap_or(usize::MAX),
                ca: Vec::new(),
                identity: None,
                exemption: Exemption::default(),
                signed_artifact: false,
                effect: Effect::Asks,
            }),
        );
        let answer = sent.await.map_err(|unanswered| unanswered.why)?;
        if answer.status != 200 {
            return Err(format!("the jwks_uri answered {}", answer.status));
        }
        serde_json::from_slice::<Json>(&answer.body)
            .ok()
            .filter(|document| document["keys"].is_array())
            .ok_or_else(|| {
                "the jwks_uri did not answer a JSON Web Key Set".to_string()
            })
    }

    async fn published_at(
        &self,
        uri: &str,
        kid: &str,
    ) -> (Option<Json>, String) {
        let now = chrono::Utc::now().timestamp_millis();
        if let Some(held) = self.published.usable(uri, kid, now) {
            self.fetches.hit();
            return (Some(held), String::new());
        }
        match self.fetch(uri).await {
            Ok(document) => {
                self.fetches.miss();
                self.published.keep(
                    uri,
                    document.clone(),
                    chrono::Utc::now().timestamp_millis(),
                );
                (Some(document), String::new())
            }
            Err(why) => {
                tracing::warn!(
                    "{}oauth2: a client's jwks_uri {uri} could not be read: \
                     {why}",
                    tag(codes::STS_OAUTH_0599)
                );
                let held = self.published.fresh(uri, now);
                (held.map(|one| one.document), why)
            }
        }
    }

    // `keyFromChain()`, for an assertion that carries an `x5c`.
    fn issued_key(&self, chain: &[Json]) -> Result<IssuedKey, AuthRefusal> {
        let cert =
            |one: &Json| Cert::Text(one.as_str().unwrap_or("").to_string());
        let leaf = cert(&chain[0]);
        let rest: Vec<Cert> = chain[1..].iter().map(cert).collect();
        let checked = self.trust.door.realm_leaf(
            JOSE_SIGNER,
            None,
            &leaf,
            &rest,
            &TrustAsk::default(),
        );
        if !checked.ok {
            return Err(refused_chain(&checked));
        }
        let unread = |why: String| {
            refusal(
                codes::STS_OAUTH_0036,
                format!(
                    "the certificate in this assertion's x5c header could \
                     not be read: {why}"
                ),
            )
        };
        let der = leaf.der().ok_or_else(|| unread("it is not X.509".into()))?;
        let read =
            Certificate::from_der(&der).map_err(|e| unread(e.to_string()))?;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let key = sts_crypto::keys::JwsKey::from_pem(&pem)
            .map_err(|e| unread(e.to_string()))?;
        // The last name it gives, as Node takes it.
        let named = |uri: &String| {
            let rest = uri.strip_prefix("urn:sts:")?;
            let (form, name) = rest.split_once(':')?;
            let kind = match form {
                "application" => "application",
                "person" | "sa" => "person",
                _ => return None,
            };
            (!name.is_empty()).then(|| (kind.to_string(), name.to_string()))
        };
        let (kind, name) = san_uris(&read)
            .iter()
            .rev()
            .find_map(named)
            .unwrap_or_default();
        Ok(IssuedKey { key, kind, name })
    }

    /// An encrypted XML element, by the first of the realm's keys that
    /// opens it: the XML key, the realm's own, then the live standby ones.
    async fn opened(&self, element: &str) -> Result<OpenedXml, String> {
        let held = self
            .persistence
            .key_sets()
            .and_then(|sets| sets.open(&sts_core::realm::current_id()))
            .ok_or("no key set is held for this realm")?;
        let keys = Opening {
            keys: held.blob,
            now_ms: sts_core::time::now_ms_f64(),
            ..Opening::default()
        }
        .xml_keys();
        let options = DecryptOptions {
            broken_algorithms: self.mode.uses_broken_algorithms(),
            allows_legacy_hashes: self.mode.allows_legacy_hashes(),
            ..DecryptOptions::default()
        };
        let sent = element.to_string();
        let opened = self
            .crypto
            .run(move || {
                let mut first = None;
                for pem in keys {
                    let key = DecryptionKey::from_pem(&pem);
                    let opened = decrypt_element(&sent, &key, &options);
                    if opened.ok {
                        return Ok(opened);
                    }
                    first.get_or_insert(opened.why);
                }
                Err(first.unwrap_or_else(|| "no key is held".to_string()))
            })
            .await
            .map_err(|busy| busy.to_string())??;
        Ok(OpenedXml {
            xml: opened.xml,
            algorithm: opened.algorithm,
        })
    }

    /// The RFC 7522 certificate that verified an assertion: its chain, then
    /// its revocation.
    async fn certificate_holds(
        &self,
        pem: &str,
        chain: &[String],
        who: &str,
    ) -> Result<(), AuthRefusal> {
        let source = format!("the issued RFC 7522 certificate for \"{who}\"");
        let refused = |code: ErrorCode, what: &str, why: &str| {
            tracing::warn!(
                "saml_assertion_grant: the certificate that verified an \
                 assertion from \"{who}\" is refused: {why}"
            );
            refusal(
                code,
                format!(
                    "the certificate registered against \"{who}\" that \
                     verified this assertion {what}: {why}"
                ),
            )
        };
        const CHAIN: &str = "does not have a valid trust chain";
        const REVOKED: &str = "may no longer be used";
        let leaf = Cert::Text(pem.to_string());
        let above: Vec<Cert> =
            chain.iter().map(|one| Cert::Text(one.clone())).collect();
        let checked = self
            .trust
            .door
            .signer_chain(
                SAML_SIGNER,
                &Registered {
                    certificate: Some(leaf.clone()),
                    chain: above.clone(),
                    key: None,
                    source: source.clone(),
                },
                &TrustAsk::default(),
            )
            .map_err(|fault| refused(codes::STS_PKI_0157, CHAIN, &fault.why))?;
        if !checked.ok {
            return Err(refused(
                checked.code.unwrap_or(codes::STS_PKI_0157),
                CHAIN,
                &checked.why,
            ));
        }
        let verdict = self
            .trust
            .door
            .revocation()
            .registered_verdict_for(&Material {
                certificate: Some(leaf),
                chain: above,
                source,
            })
            .await
            .map_err(|fault| {
                refused(codes::STS_PKI_0129, REVOKED, &fault.why)
            })?;
        if verdict.refused {
            return Err(refused(codes::STS_PKI_0129, REVOKED, &verdict.why));
        }
        Ok(())
    }

    async fn registered(
        &self,
        key: &RegisteredKey,
        client_id: &str,
    ) -> Result<(), AuthRefusal> {
        let source = format!(
            "the key \"{}\" registered for client \"{client_id}\"",
            if key.kid.is_empty() {
                "(no kid)"
            } else {
                &key.kid
            }
        );
        let unusable = |why: &str| {
            tracing::warn!(
                "client_auth: the registered key that verified client \
                 \"{client_id}\"'s assertion is refused: {why}"
            );
            refusal(
                codes::STS_PKI_0129,
                format!(
                    "the key this client registered, which verified the \
                     assertion, may no longer be used: {why}"
                ),
            )
        };
        if let Some((leaf, rest)) =
            key.jwk["x5c"].as_array().and_then(|x5c| x5c.split_first())
        {
            let cert =
                |one: &Json| Cert::Text(one.as_str().unwrap_or("").into());
            let broken = |code: ErrorCode, why: &str| {
                tracing::warn!(
                    "client_auth: the registered key that verified client \
                     \"{client_id}\"'s assertion has a chain that does not \
                     hold: {why}"
                );
                refusal(
                    code,
                    format!(
                        "the certificate of the key this client registered, \
                         which verified the assertion, does not have a valid \
                         trust chain: {why}"
                    ),
                )
            };
            let chain = self
                .trust
                .door
                .signer_chain(
                    JOSE_SIGNER,
                    &Registered {
                        certificate: Some(cert(leaf)),
                        chain: rest.iter().map(cert).collect(),
                        key: Some(SigningKey::Jwk(key.jwk.clone())),
                        source: source.clone(),
                    },
                    &TrustAsk::default(),
                )
                .map_err(|fault| broken(codes::STS_PKI_0157, &fault.why))?;
            if !chain.ok {
                return Err(broken(
                    chain.code.unwrap_or(codes::STS_PKI_0157),
                    &chain.why,
                ));
            }
        }
        let verdict = self
            .trust
            .door
            .revocation()
            .registered_key_verdict_for(&key.jwk, &source)
            .await
            .map_err(|fault| unusable(&fault.why))?;
        if verdict.refused {
            return Err(unusable(&verdict.why));
        }
        Ok(())
    }
}

// Why a certificate presented with an assertion was not taken as this
// realm's: withdrawn, signed by something that may not sign, or another
// authority's, which are three different things to put right.
fn refused_chain(
    checked: &sts_trust::realm_chain::ChainVerdict,
) -> AuthRefusal {
    if let Some(status) =
        checked.revocation.as_ref().filter(|answer| answer.refused)
    {
        return refusal(
            if status.status == Status::Revoked {
                codes::STS_PKI_0118
            } else {
                codes::STS_PKI_0119
            },
            format!(
                "the certificate in this assertion's x5c header chains to \
                 this realm's certificate authority and was refused on \
                 revocation: {}",
                status.why
            ),
        );
    }
    match checked.code {
        Some(code)
            if code == codes::STS_PKI_0158 || code == codes::STS_PKI_0159 =>
        {
            refusal(
                code,
                format!(
                    "the certificate path in this assertion's x5c header \
                     ends at this realm's certificate authority and was \
                     refused: {}",
                    checked.why
                ),
            )
        }
        _ => refusal(
            codes::STS_OAUTH_0035,
            format!(
                "the certificate in this assertion's x5c header does not \
                 chain to this realm's own certificate authority: {} A \
                 certificate that arrives WITH the signature proves nothing \
                 on its own, so this service uses one only when it can see \
                 that it issued it.",
                checked.why
            ),
        ),
    }
}

impl AssertionKeys for RealmAssertionKeys {
    fn unwrap<'a>(
        &'a self,
        compact: &'a str,
        registered: &'a Json,
    ) -> Awaited<'a, Result<String, AuthRefusal>> {
        Box::pin(async move {
            if compact.trim().split('.').count() != 5 {
                return Opening::default().open(compact);
            }
            let opening = self.opening(registered)?;
            let sent = compact.to_string();
            self.crypto
                .run(move || opening.open(&sent))
                .await
                .unwrap_or_else(|busy| {
                    Err(refusal(
                        busy.code(),
                        format!(
                            "this assertion is encrypted and could not be \
                             decrypted now: {busy}"
                        ),
                    ))
                })
        })
    }

    fn keys_of(&self, client_id: &str) -> Result<KeysOf, AuthRefusal> {
        if client_id.is_empty() {
            return Ok(KeysOf {
                registered: true,
                bound: Vec::new(),
            });
        }
        let sources = self
            .trust
            .truststores
            .key_sources("client-jws", "client", client_id, None)
            .map_err(|fault| {
                refusal(
                    codes::STS_PKI_0308,
                    format!(
                        "which keys verify this client's assertions could \
                         not be read: {}",
                        fault.why
                    ),
                )
            })?;
        for problem in &sources.problems {
            tracing::warn!(
                "{}client_auth: the key set \"{}\" bound to client \
                 \"{client_id}\" is not used: {}",
                tag(problem.code),
                problem.store,
                problem.why
            );
        }
        Ok(KeysOf {
            registered: sources.registered,
            bound: sources
                .sets
                .into_iter()
                .map(|set| match set.uri {
                    Some(uri) => BoundSet::At(uri),
                    None => BoundSet::Pasted(set.keys.unwrap_or_default()),
                })
                .collect(),
        })
    }

    fn published<'a>(
        &'a self,
        uri: &'a str,
        kid: &'a str,
    ) -> Awaited<'a, (Option<Json>, String)> {
        Box::pin(self.published_at(uri, kid))
    }

    fn issued<'a>(
        &'a self,
        header: &'a Json,
    ) -> Awaited<'a, Option<Result<IssuedKey, AuthRefusal>>> {
        let found = header["x5c"]
            .as_array()
            .filter(|chain| !chain.is_empty())
            .map(|chain| self.issued_key(chain));
        Box::pin(std::future::ready(found))
    }

    fn open_xml<'a>(
        &'a self,
        element: &'a str,
    ) -> Awaited<'a, Result<OpenedXml, String>> {
        Box::pin(self.opened(element))
    }

    fn xml_policy(&self) -> XmlPolicy {
        crate::saml::xml_policy(&self.settings, &self.mode)
    }

    fn registered_certificate<'a>(
        &'a self,
        pem: &'a str,
        chain: &'a [String],
        who: &'a str,
    ) -> Awaited<'a, Result<(), AuthRefusal>> {
        Box::pin(self.certificate_holds(pem, chain, who))
    }

    fn names_client(&self, key: &IssuedKey, client_id: &str) -> bool {
        key.kind == "application"
            && !client_id.is_empty()
            && (key.name == client_id
                || self
                    .applications
                    .for_client_id(client_id)
                    .is_some_and(|entry| entry["identifier"] == key.name))
    }

    fn registered_key<'a>(
        &'a self,
        key: &'a RegisteredKey,
        client_id: &'a str,
    ) -> Awaited<'a, Result<(), AuthRefusal>> {
        Box::pin(self.registered(key, client_id))
    }
}
