// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-TRUST 1.0 TO 1.4 IN THE RUNTIME (`ws-trust/wstrust.ts`): one endpoint
//! that takes a SOAP RequestSecurityToken, the documents that describe it,
//! and the operations. `sts-ws-trust` reads, decides and builds; this module
//! gives it the realm it does so in ([`ports`]) and writes what happened.
//!
//! A REFUSAL IS A 500 (SOAP 1.1 section 6.2) AND KEEPS WHAT IT RECORDED: a
//! failed guess counts, a delegation refused is in the register. Only this
//! service's own failure is undone.
//!
//! A Kerberos token is accepted by this realm's acceptor and made by its KDC
//! (`crate::family_kerberos::tokens`), each behind its own setting.

use std::sync::Arc;

use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::keys::JwsKey;
use sts_crypto::signer::{
    CryptoThreads, SignatureFuture, SignatureScheme, SigningKey, SigningWork,
    SoftwareKey,
};
use sts_crypto::xml_composites::{XmlComposites, XmlSurface};
use sts_crypto::xmlenc::{recipient_public_key, DecryptionKey, RecipientKey};
use sts_crypto::CryptoError;
use sts_directory::LiveIndex;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oauth::delegation_acts;
use sts_oid4vc::ports::HeldKey;
use sts_registers::applications::ApplicationRegistry;
use sts_ws_trust::capabilities::{self, Capabilities};
use sts_ws_trust::credential::DelegationElement;
use sts_ws_trust::delegation::{Act, Artifact, Party};
use sts_ws_trust::metadata::{self, Flags, Live};
use sts_ws_trust::mex;
use sts_ws_trust::operation::{
    self, Exchange, IssueSettings, Outcome, Record, SignIn,
};
use sts_ws_trust::protection::CryptoPolicy;
use sts_ws_trust::soap::{receiver_fault, SoapVersion};
use sts_ws_trust::ticket::Kdc;
use sts_ws_trust::token::{JwtSigner, RealmSigner};
use sts_ws_trust::verification::{
    ConnectionCertificate, KerberosAcceptor, Service,
};

use crate::browser_sso::Visit;
use crate::family::{Family, FamilyDeps, Opened, Shared};
use crate::family_kerberos::{tokens::Tokens, KerberosFamily};
use crate::family_oid4vc::keys::{HeaderUse, Keys, Signing};
use crate::family_oid4vc::ports::Directory;
use crate::family_oid4vc::{answer, now_ms};
use crate::family_saml::{at, Saml, Served};
use crate::threads::Threads;

pub(crate) mod decryption_admin;
mod ports;

use ports::{Asking, AssessedHere, Connection};

const PROTOCOL: &str = "WS-Trust";

/// The certificate members of a JWT this service issues here.
const JWT_CERTIFICATE: HeaderUse =
    HeaderUse::new("wstrust.jwtCertificateHeader", "none", false);

/// The crypto threads, where a software key signs.
struct OnThreads(Threads);

impl std::fmt::Debug for OnThreads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnThreads")
    }
}

impl CryptoThreads for OnThreads {
    // A hot path, one signature handed on: no span.
    fn run(&self, work: SigningWork) -> SignatureFuture<'static> {
        let working = self.0.crypto.run(work);
        Box::pin(async move { working.await.map_err(CryptoError::from)? })
    }
}

/// The realm's key for `wstrust.jwtAlgorithm`, or why there is none: only a
/// request for a JWT needs one.
struct JwtKey(Result<Signing, String>);

impl std::fmt::Debug for JwtKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JwtKey")
    }
}

impl SigningKey for JwtKey {
    // A hot path, one signature handed on: no span.
    fn sign<'a>(
        &'a self,
        _scheme: SignatureScheme,
        octets: &'a [u8],
    ) -> SignatureFuture<'a> {
        Box::pin(async move {
            let key = self.0.as_ref().map_err(CryptoError::new)?;
            HeldKey::sign(key, octets)
                .await
                .map_err(|e| CryptoError::new(e.to_string()))
        })
    }
}

/// WS-Trust, built.
pub(crate) struct WsTrust {
    saml: Arc<Saml>,
    shared: Arc<Shared>,
    people: Directory,
    /// The entries, by what a stranger's request names one by.
    index: Arc<LiveIndex>,
    keys: Arc<Keys>,
    tickets: Tokens,
}

impl Served for WsTrust {
    fn saml(&self) -> &Saml {
        &self.saml
    }
}

fn plain(
    kind: &str,
    headers: &[(&'static str, &str)],
    body: String,
) -> Response {
    answer(200, kind, headers, body, true)
}

fn described(kind: &str, body: String) -> Response {
    plain(kind, &[("cache-control", "no-store")], body)
}

// A SOAP answer, in the version it was asked in.
fn soap(status: u16, version: SoapVersion, body: String) -> Response {
    let kind = match version {
        SoapVersion::V11 => "text/xml",
        SoapVersion::V12 => "application/soap+xml",
    };
    answer(status, kind, &[], body, true)
}

fn party(one: &Party) -> Json {
    json!({
        "presented": one.presented,
        "application": one.application,
        "what": one.what,
    })
}

fn artifacts(all: &[Artifact]) -> Json {
    all.iter()
        .map(|one| {
            json!({
                "kind": one.kind,
                "identifier": one.identifier,
                "note": one.note,
            })
        })
        .collect()
}

impl WsTrust {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn family(
        saml: Arc<Saml>,
        kerberos: Arc<KerberosFamily>,
    ) -> Arc<dyn Family> {
        let shared = saml.shared.clone();
        Arc::new(WsTrustFamily(Arc::new(WsTrust {
            people: Directory::new(&shared.deps),
            index: LiveIndex::new(shared.deps.live.clone()),
            keys: Keys::over(&shared.deps),
            tickets: Tokens(kerberos),
            shared,
            saml,
        })))
    }

    // A hot path, a read of one field: no span.
    fn deps(&self) -> &FamilyDeps {
        &self.shared.deps
    }

    // A hot path, a read of one field: no span.
    fn apps(&self) -> &Arc<ApplicationRegistry> {
        &self.shared.registers.apps
    }

    fn on(&self, key: &str) -> bool {
        self.deps().settings.value_of(key).as_bool()
    }

    fn number(&self, key: &str) -> i64 {
        self.deps().settings.value_of(key).as_int()
    }

    // `WsTrustMetadata.liveFlags()`.
    fn flags(&self) -> Flags {
        let deps = self.deps();
        let asked = |key: &str| {
            let held = deps.settings.value_of(key);
            held.as_str().to_string()
        };
        let or = |value: String, otherwise: &str| match value.is_empty() {
            true => otherwise.to_string(),
            false => value,
        };
        let legacy = deps.mode.allows_legacy_hashes();
        let transport = match or(
            asked("wstrust.keyTransportAlgorithm"),
            "rsa-oaep-mgf1p",
        ) {
            named if named == "rsa-oaep-mgf1p" && !legacy => {
                "rsa-oaep".to_string()
            }
            named => named,
        };
        let certificate = self
            .saml
            .stack
            .signer("wstrust")
            .map(|(signer, _)| signer.cert_pem)
            .unwrap_or_default();
        let rsa = matches!(
            recipient_public_key(&certificate),
            Ok(RecipientKey::Key(key)) if key.rsa().is_ok()
        );
        Flags::live(&Live {
            accept_kerberos: self.on("wstrust.acceptKerberos"),
            issue_kerberos: self.on("wstrust.issueKerberos"),
            accept_client_certificate: self
                .on("wstrust.acceptClientCertificate"),
            accept_encrypted_elements: self
                .on("wstrust.acceptEncryptedElements"),
            advertise_endpoint_identity: self
                .on("wstrust.advertiseEndpointIdentity"),
            sign_response: self.on("wstrust.signResponse"),
            encrypt_signature: self.on("wstrust.encryptSignature"),
            encrypt_response: self.on("wstrust.encryptResponse"),
            response_protection_order: asked("wstrust.responseProtectionOrder"),
            effective_cipher: or(
                asked("wstrust.encryptionAlgorithm"),
                "aes256-gcm",
            ),
            effective_transport: transport,
            verifies_credentials: deps.mode.verifies_credentials(),
            uses_broken_algorithms: deps.mode.uses_broken_algorithms(),
            allows_legacy_hashes: legacy,
            encryption_certificate_pem: certificate,
            encryption_certificate_is_rsa: rsa,
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn description(self: &Arc<Self>, visit: &Visit, _: &str) -> Response {
        plain(
            "text/plain",
            &[],
            format!(
                "WS-Trust STS. POST a SOAP RequestSecurityToken here.\n\
                 Issuer: {}\n",
                self.saml.entity_id(visit)
            ),
        )
    }

    /// The certificate of the key that signs the assertions issued here.
    #[tracing::instrument(level = "debug", skip_all)]
    fn certificate(self: &Arc<Self>, _: &Visit, _: &str) -> Response {
        match self.saml.stack.signer("wstrust") {
            Some((signer, _)) => described("text/plain", signer.cert_pem),
            None => crate::saml::metadata_signing_failed(codes::STS_SAML_0014),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn wsdl(self: &Arc<Self>, visit: &Visit, _: &str) -> Response {
        let issuer = self.saml.entity_id(visit);
        let document = metadata::document(&visit.base, &issuer, &self.flags());
        described("application/wsdl+xml", document)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn capabilities(self: &Arc<Self>, visit: &Visit, _: &str) -> Response {
        let issuer = self.saml.entity_id(visit);
        let tokens = self.flags().tokens;
        described(
            "application/xml",
            Capabilities::document(&visit.base, &issuer, tokens),
        )
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn capabilities_schema(self: &Arc<Self>, _: &Visit, _: &str) -> Response {
        described("application/xml", capabilities::schema())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn metadata_exchange(self: &Arc<Self>, visit: &Visit, _: &str) -> Response {
        let issuer = self.saml.entity_id(visit);
        let made =
            mex::answer(&visit.body, &visit.base, &issuer, &self.flags());
        let kind = made.content_type.split(';').next().unwrap_or("").trim();
        let response = answer(
            made.status,
            kind,
            &[("cache-control", "no-store")],
            made.body,
            true,
        );
        match made.code {
            // A SOAP fault of a refusal, as the endpoint's own are.
            Some(code) => {
                sts_http::refused_in_full(sts_http::mark(response, code))
            }
            None => response,
        }
    }

    /// `stsEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn endpoint(self: &Arc<Self>, visit: &Visit, _: &str) -> Response {
        let kind = visit.header("content-type").to_string();
        // The register as it is now: a request names people and applications.
        self.shared.door.refresh();
        let answered = self.saml.wait(self.exchange(visit, &kind));
        let (outcome, assessed) = match answered {
            Ok(both) => both,
            Err(why) => return self.failed(&kind, &why),
        };
        self.write_down(visit, &outcome);
        if let Some(who) = &outcome.sign_in {
            self.sign_in(visit, who, assessed);
        }
        tracing::debug!(status = outcome.status, "wstrust: answered");
        let failed = outcome.status >= 500
            && outcome.code.is_none_or(|code| self.is_failure(code));
        let response = soap(outcome.status, outcome.version, outcome.body);
        let response = match outcome.code {
            Some(code) => sts_http::mark(response, code),
            None => response,
        };
        match outcome.status >= 500 && !failed {
            true => sts_http::refused_in_full(response),
            false => response,
        }
    }

    // What says this service could not do its part, where every other fault
    // is a refusal: a token that could not be signed.
    fn is_failure(&self, code: ErrorCode) -> bool {
        [
            codes::STS_WSTRUST_0015,
            codes::STS_SAML_0023,
            codes::STS_SAML_0024,
        ]
        .contains(&code)
    }

    fn failed(&self, kind: &str, why: &str) -> Response {
        let code = codes::STS_WSTRUST_0015;
        tracing::error!("{}STS error: {why}", tag(code));
        let version = SoapVersion::detect(None, kind);
        let hides = self.deps().mode.hides_failure_detail();
        let body = receiver_fault(version, why, hides);
        sts_http::mark(soap(500, version, body), code)
    }

    async fn exchange(
        &self,
        visit: &Visit,
        kind: &str,
    ) -> Result<(Outcome, Option<AssessedHere>), String> {
        let deps = self.deps();
        let (settings, mode) = (&deps.settings, &deps.mode);
        let (xml, published) = self
            .saml
            .stack
            .signer("wstrust")
            .ok_or("this realm has no XML signing key")?;
        let private = JwsKey::from_pem(&xml.private_key_pem)
            .map_err(|e| e.to_string())?;
        let xml_key = SoftwareKey::new(
            private,
            Arc::new(OnThreads(deps.threads.clone())),
        );
        let named = settings.value_of("wstrust.jwtAlgorithm");
        let algorithm = match named.as_str() {
            "" => "RS256",
            named => named,
        };
        let jwt = self.keys.realm_key(algorithm).await;
        // The chain is one address, whichever realm signed.
        let origin = visit.base.strip_suffix(&visit.prefix);
        let origin = origin.unwrap_or(&visit.base);
        let (key_id, header) = match &jwt {
            Ok(key) => (
                HeldKey::kid(key).to_string(),
                self.keys.certificate_header(JWT_CERTIFICATE, key, origin),
            ),
            Err(_) => (String::new(), Map::new()),
        };
        let jwt = JwtKey(jwt.map_err(|e| e.to_string()));
        let verifies = mode.verifies_credentials();
        let skew_s = self.number("oauth2.clockSkewS").max(0);
        let asking = Asking {
            ws: self,
            visit,
            verifies,
            skew_s,
            xml: xml.policy.clone(),
            own_certificates: published
                .into_iter()
                .map(|one| one.cert_pem)
                .collect(),
            realm_keys: self
                .saml
                .stack
                .decryption_keys()
                .iter()
                .map(|pem| Arc::new(DecryptionKey::from_pem(pem)))
                .collect(),
            claimed: Default::default(),
            opened: Default::default(),
            assessed: Default::default(),
        };
        let connection = match self.on("wstrust.acceptClientCertificate") {
            true => Connection::of(&asking),
            false => None,
        };
        let crypto = CryptoPolicy {
            signatures: xml.policy.clone(),
            broken_algorithms: mode.uses_broken_algorithms(),
            allows_legacy_hashes: mode.allows_legacy_hashes(),
            composites: XmlComposites::from_settings(
                settings,
                XmlSurface::WsTrust,
            ),
        };
        let issuer = self.saml.entity_id(visit);
        let endpoint = format!("{}/sts", visit.base);
        let now = chrono::DateTime::from_timestamp_millis(now_ms())
            .ok_or("the clock says no time")?;
        let exchange = Exchange {
            service: Service {
                verifies,
                clock_skew_s: skew_s,
                now,
                issuer: &issuer,
                endpoint: &endpoint,
                crypto: &crypto,
                directory: &asking,
                passwords: &asking,
                own_keys: &asking,
                signers: &asking,
                one_time: &asking,
            },
            settings: IssueSettings {
                issues_to_unregistered: mode
                    .issues_to_unregistered_applications(),
                token_lifetime_min: self.number("wstrust.tokenLifetimeMin"),
                max_token_lifetime_min: self
                    .number("wstrust.maxTokenLifetimeMin"),
                assertion_skew_s: self.number("saml.clockSkewS") as f64,
                client_subjects_namespaced: sts_oauth::bcp::enabled(
                    settings, mode,
                ),
                hides_failure_detail: mode.hides_failure_detail(),
            },
            applications: &asking,
            decryption_keys: &asking,
            recipient_trust: &asking,
            policy: &asking,
            delegation: &asking,
            claims: &asking,
            signer: RealmSigner {
                key: &xml_key,
                certificate_pem: &xml.cert_pem,
                chain_pem: &xml.chain_pem,
                algorithm: &xml.sig_alg,
                canonicalization: &xml.c14n_alg,
            },
            jwt: JwtSigner {
                key: &jwt,
                algorithm,
                key_id: &key_id,
                certificate_header: &header,
            },
            acceptor: self
                .on("wstrust.acceptKerberos")
                .then_some(&self.tickets as &dyn KerberosAcceptor),
            kdc: self
                .on("wstrust.issueKerberos")
                .then_some(&self.tickets as &dyn Kdc),
            connection: connection
                .as_ref()
                .map(|one| one as &dyn ConnectionCertificate),
            over_tls: visit.base.starts_with("https://"),
        };
        let outcome = operation::answer(&visit.body, kind, &exchange).await;
        asking.spent().await;
        let assessed = asking.assessed.into_inner();
        Ok((outcome, assessed.unwrap_or_else(|e| e.into_inner())))
    }

    /// What happened, in the registers it belongs in. Who authenticated is
    /// there already ([`ports`]).
    fn write_down(&self, visit: &Visit, outcome: &Outcome) {
        for one in &outcome.records {
            match one {
                Record::Authenticated { .. } => {}
                Record::Refused {
                    name,
                    code,
                    fault,
                    application,
                } => {
                    self.refused(visit, name, *code, fault.name(), application);
                }
                Record::Sighting {
                    applies_to,
                    saml2,
                    subject,
                } => {
                    let mut kinds = vec!["wstrust-relying-party"];
                    if *saml2 {
                        kinds.push("saml2-service-provider");
                    }
                    self.saml.seen(&json!({
                        "identifier": applies_to,
                        "kind": kinds,
                        "protocol": PROTOCOL,
                        "user": subject,
                        "note": "a token was issued for this AppliesTo",
                        "fields": {
                            "wstrustAppliesTo": applies_to,
                            "samlEntityId": applies_to,
                        },
                    }));
                }
                Record::Act(act) => self.acted(act),
                Record::Assertion {
                    version,
                    id,
                    subject,
                    audience,
                    expires_at_ms,
                } => self.saml.note_assertion(
                    version,
                    json!({
                        "id": id, "subject": subject, "audience": audience,
                        "expiresAt": expires_at_ms, "signed": true,
                    }),
                ),
            }
        }
    }

    // `recordRefusedAuthentication()`. The refusal's own row carries the
    // code; this one, about the person, has it in its detail only.
    fn refused(
        &self,
        visit: &Visit,
        name: &str,
        code: ErrorCode,
        note: &str,
        application: &str,
    ) {
        let who = sts_directory::funnel::identity_of(name, &|_| None);
        if who.key.is_empty() {
            return;
        }
        let method = "WS-Security UsernameToken";
        let sub = {
            use sts_oid4vc::credential_request::People as _;
            self.people.subject_for_name(&who.key)
        };
        self.deps().audit.audit(&json!({
            "action": "authentication.refused", "outcome": "refused",
            "actor": who.key, "actorForm": who.form,
            "protocol": PROTOCOL, "channel": "http",
            "address": visit.request.address, "target": "",
            "summary": format!(
                "{} was refused through {PROTOCOL} ({method})", who.key
            ),
            "detail": {
                "method": method, "presented": who.form, "realm": who.realm,
                "sub": sub, "client_id": "", "application": application,
                "amr": "", "acr": "", "sessionId": "", "isClient": false,
                "note": note, "code": code.to_string(),
            },
        }));
    }

    fn acted(&self, act: &Act) {
        let Some(acts) = &self.deps().oauth.tokens.acts else {
            return;
        };
        let kind = match act.element {
            DelegationElement::ActAs => delegation_acts::Act::WstrustActas,
            DelegationElement::OnBehalfOf => {
                delegation_acts::Act::WstrustOnbehalfof
            }
        };
        acts.record(
            kind,
            &json!({
                "protocol": PROTOCOL,
                "outcome": if act.issued { "issued" } else { "refused" },
                "initial": party(&act.initial),
                "intermediary": party(&act.intermediary),
                "target": party(&act.target),
                "authorizedBy": act.authorized_by,
                "reason": act.reason,
                "consumed": artifacts(&act.consumed),
                "produced": artifacts(&act.produced),
                "note": act.note,
            }),
        );
    }

    /// The session a token's issue starts. The token was permitted in its
    /// own right, so nothing here takes it back.
    fn sign_in(
        &self,
        visit: &Visit,
        who: &SignIn,
        assessed: Option<AssessedHere>,
    ) {
        let mut detail = Map::new();
        // Its row was written when they authenticated.
        detail.insert("recorded".to_string(), json!(true));
        // Decided on the assessment the token was, and not made again.
        if let Some(held) = assessed.filter(|a| a.username == who.username) {
            detail.insert("risk".to_string(), held.assessment);
            detail.insert("riskDecision".to_string(), json!(held.decision));
        }
        let mut response = sts_authn::ports::Response::default();
        let password = vec!["pwd".to_string()];
        let amr = match who.amr.is_empty() {
            true => &password,
            false => &who.amr,
        };
        let started = self.deps().sessions.start_session(
            &mut response,
            &who.username,
            amr,
            "1",
            &who.via,
            &mut detail,
            Some(&visit.request),
        );
        visit.keep(response);
        if started.is_none() {
            tracing::info!(
                "ws-trust: the token was issued and the issuance policy \
                 refused the browser SESSION for {}. The RSTR is unaffected: \
                 the token was permitted in its own right.",
                who.username
            );
        }
    }
}

struct WsTrustFamily(Arc<WsTrust>);

impl Family for WsTrustFamily {
    fn name(&self) -> &'static str {
        "ws-trust"
    }

    fn opened(&self, services: &Opened) {
        self.0.keys.opened(services);
    }

    fn administers(&self, family: &str) -> bool {
        family == "wstrust-decryption-key"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.0.administer(asked)
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let me = &self.0;
        let none = crate::oauth::unrouted;
        axum::Router::new()
            .route(
                "/sts",
                get(at(me, false, WsTrust::description))
                    .post(at(me, false, WsTrust::endpoint))
                    .fallback(none),
            )
            .route(
                "/sts/cert",
                get(at(me, false, WsTrust::certificate)).fallback(none),
            )
            .route(
                "/sts/metadata",
                get(at(me, false, WsTrust::wsdl)).fallback(none),
            )
            .route(
                "/sts/metadata/capabilities",
                get(at(me, false, WsTrust::capabilities)).fallback(none),
            )
            .route(
                "/sts/metadata/capabilities.xsd",
                get(at(me, false, WsTrust::capabilities_schema)).fallback(none),
            )
            .route(
                "/sts/mex",
                post(at(me, false, WsTrust::metadata_exchange)).fallback(none),
            )
    }
}
