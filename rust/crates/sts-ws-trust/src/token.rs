// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TOKENS THIS SERVICE ISSUES (`ws-trust/wstrust.ts`, `buildToken()`):
//! a SAML 2.0 or SAML 1.1 assertion, or a JWT in a BinarySecurityToken.
//!
//! One Issuer in all three, the realm's (#523). An assertion says HOW THE
//! REQUESTER authenticated, and states `unspecified` where the subject is
//! somebody else, who presented nothing here. Each names the parties that
//! acted (#186), least to most recent: SAML 2.0 in its Delegation
//! Restriction, SAML 1.1 in a `delegates` attribute (#522), and a JWT in
//! RFC 8693 section 4.1's nested `act`, the most recent outermost.
//!
//! A SIGNATURE IS CPU WORK, or a device's (D22): it is awaited, through
//! `sts-crypto`'s signer. A token that could not be signed is not issued.

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jws::{sign_jws_by, SignOptions};
use sts_crypto::signer::SigningKey;
use sts_crypto::xmldsig::{sign_enveloped_by, EnvelopedOptions, Placement};
use sts_saml::assertion::{
    build_unsigned, x509_data_xml, AssertionOptions, AttributeRow, Instants,
};
use sts_saml::authn_context::AC_UNSPECIFIED;
use sts_saml::saml11::{self, Attribute11, Options11};

use crate::answer::jwt_element;
use crate::credential::Delegate;
use crate::delegation::ActorNames;
use crate::integrity::AnswerSigner;
use crate::model::term;
use crate::verification::{Kind, Requester, Service};

/// The SAML 1.1 attribute naming the parties that acted.
pub(crate) const DELEGATES: &str = "delegates";
pub(crate) const DELEGATES_NAMESPACE: &str = "urn:iya:sts:delegation";

/// The realm's XML signing key (`STS.xmlSigner` and
/// `documentSettings.signatureOptions()`), which signs an assertion and an
/// answer.
#[derive(Clone, Copy, Debug)]
pub struct RealmSigner<'a> {
    pub key: &'a dyn SigningKey,
    pub certificate_pem: &'a str,
    /// The chain beside the certificate, without it.
    pub chain_pem: &'a [String],
    /// The SignatureMethod.
    pub algorithm: &'a str,
    /// The canonicalization; empty for exclusive.
    pub canonicalization: &'a str,
}

impl<'a> RealmSigner<'a> {
    /// The same key, for the signature of an answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of_answers(&self) -> AnswerSigner<'a> {
        AnswerSigner {
            key: self.key,
            certificate_pem: self.certificate_pem,
            algorithm: self.algorithm,
        }
    }
}

/// The key a JWT is signed with (`signingKeyFor(wstrust.jwtAlgorithm)`).
#[derive(Clone, Copy, Debug)]
pub struct JwtSigner<'a> {
    pub key: &'a dyn SigningKey,
    pub algorithm: &'a str,
    pub key_id: &'a str,
    /// The `x5c` or `x5u` that `wstrust.jwtCertificateHeader` asks for.
    pub certificate_header: &'a Map<String, Json>,
}

/// What an application's claim settings are asked about (#483, #484).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimQuestion<'a> {
    /// The person's name; empty for nobody.
    pub username: &'a str,
    pub sub: &'a str,
    pub client_id: &'a str,
    pub audience: &'a str,
    /// The application whose settings govern: the AppliesTo's.
    pub application: &'a str,
}

/// What the realm's settings put in a token beside the protocol's own.
pub trait Claims: Send + Sync {
    /// The access-token claims of an application, about the subject. The
    /// protocol's own are written over them.
    fn access_token(&self, about: &ClaimQuestion<'_>) -> Map<String, Json>;
    /// The application's configured scopes, narrowed by the scope policy
    /// (#485); empty for none.
    fn scope(&self, application: &str) -> String;
    /// The subject's own choice of who may act for them (RFC 8693 section
    /// 4.4).
    fn may_act(&self, sub: &str) -> Option<Json>;
    /// `recordAssertion()`: a signed one was made, `2.0` or `1.1`.
    fn issued(
        &self,
        version: &str,
        at: &Instants,
        subject: &str,
        audience: &str,
    );
    fn saml2(
        &self,
        subject: &str,
        audience: &str,
        application: &str,
    ) -> Vec<AttributeRow>;
    fn saml11(
        &self,
        subject: &str,
        audience: &str,
        application: &str,
    ) -> Vec<Attribute11>;
}

/// What a token is to say.
#[derive(Clone, Debug)]
pub(crate) struct TokenOrder<'a> {
    pub token_type: &'static str,
    pub subject: &'a str,
    /// Whether the subject is known to be an application.
    pub subject_is_client: bool,
    pub audience: &'a str,
    pub application: &'a str,
    pub minutes: i64,
    /// Who authenticated, for a token about them; `None` for one about
    /// somebody else, or issued to nobody.
    pub authenticated: Option<&'a Requester>,
    pub delegates: &'a [Delegate],
    /// The name of the requester, whose application is the `client_id`.
    pub requester: &'a str,
}

/// A token, and what identifies it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Built {
    /// The element that goes in the answer.
    pub xml: String,
    pub id: String,
}

/// The service could not do what it decided to. Not a refusal: the caller
/// answers that it failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceFailure {
    pub code: ErrorCode,
    pub why: String,
}

impl ServiceFailure {
    fn unsigned(
        code: ErrorCode,
        what: &str,
        why: impl std::fmt::Display,
    ) -> ServiceFailure {
        let why = format!("{what} could not be signed: {why}");
        tracing::error!("{}{why}", sts_core::log::tag(code.as_str()));
        ServiceFailure { code, why }
    }
}

/// `authnContextOf()`: how the requester authenticated, as SAML 2.0's
/// class.
fn context_class(requester: Option<&Requester>) -> &'static str {
    let name = match requester.map(|r| r.kind) {
        None => return AC_UNSPECIFIED,
        Some(Kind::Certificate) => "tlsClient",
        Some(Kind::Signature) => "x509",
        Some(Kind::Kerberos) => "kerberos",
        Some(Kind::Password) => "passwordProtectedTransport",
        Some(Kind::Assertion) => "previousSession",
    };
    sts_saml::model::term("saml2.authnContext", name)
}

/// The same as SAML 1.1's authentication method, where it has one of the
/// three this service states.
fn method11(requester: Option<&Requester>) -> &'static str {
    let name = match requester.map(|r| r.kind) {
        Some(Kind::Certificate) => "tlsClient",
        Some(Kind::Signature) => "x509",
        Some(Kind::Password) => "password",
        _ => "unspecified",
    };
    sts_saml::model::term("saml11.authnMethod", name)
}

/// What every token is built with.
#[derive(Clone, Copy)]
pub(crate) struct Mint<'a> {
    pub service: &'a Service<'a>,
    pub claims: &'a dyn Claims,
    pub signer: RealmSigner<'a>,
    pub jwt: JwtSigner<'a>,
    /// Whether a client's subject is `urn:sts:client:<id>` (#471).
    pub namespaced: bool,
    /// `saml.clockSkewS`, by which an assertion's Conditions are widened.
    pub assertion_skew_s: f64,
}

/// `count` random bytes, or that there are none.
fn random(count: usize) -> Result<Vec<u8>, ServiceFailure> {
    sts_crypto::random::random_bytes(count).map_err(|e| ServiceFailure {
        code: codes::STS_WSTRUST_0015,
        why: format!("no random identifier could be made: {e}"),
    })
}

impl Mint<'_> {
    /// `buildToken()`. CPU work (D22).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn build(
        &self,
        order: &TokenOrder<'_>,
    ) -> Result<Built, ServiceFailure> {
        if order.token_type == term("wst.tokenType", "jwt") {
            return self.jwt(order).await;
        }
        let id: String =
            random(16)?.iter().map(|b| format!("{b:02x}")).collect();
        let at = Instants::at(
            self.service.now.timestamp_millis(),
            order.minutes as f64,
            self.assertion_skew_s,
            format!("_{id}"),
        );
        if order.token_type == term("wst.tokenType", "saml11") {
            let xml = self.assertion11(order, &at);
            let xml =
                self.signed(&xml, Placement::Last).await.map_err(|why| {
                    ServiceFailure::unsigned(
                        codes::STS_SAML_0024,
                        "SAML 1.1 assertion",
                        why,
                    )
                })?;
            self.claims
                .issued("1.1", &at, order.subject, order.audience);
            return Ok(Built { xml, id: at.id });
        }
        let xml = self.assertion2(order, &at);
        let xml =
            self.signed(&xml, Placement::AfterIssuer)
                .await
                .map_err(|why| {
                    ServiceFailure::unsigned(
                        codes::STS_SAML_0023,
                        "SAML 2.0 assertion",
                        why,
                    )
                })?;
        self.claims
            .issued("2.0", &at, order.subject, order.audience);
        Ok(Built { xml, id: at.id })
    }

    async fn signed(
        &self,
        xml: &str,
        placement: Placement,
    ) -> Result<String, String> {
        let signer = &self.signer;
        let key_info = x509_data_xml(signer.certificate_pem, signer.chain_pem);
        let options = EnvelopedOptions {
            sig_alg: Some(signer.algorithm).filter(|s| !s.is_empty()),
            c14n_alg: Some(signer.canonicalization).filter(|s| !s.is_empty()),
            placement,
            cert_pem: Some(signer.certificate_pem),
            key_info_xml: Some(&key_info),
            policy: self.service.crypto.signatures.clone(),
            ..EnvelopedOptions::default()
        };
        sign_enveloped_by(xml, signer.key, &options)
            .await
            .map_err(|e| e.to_string())
    }

    fn assertion2(&self, order: &TokenOrder<'_>, at: &Instants) -> String {
        let delegates =
            order
                .delegates
                .iter()
                .map(|one| sts_saml::assertion::Delegate {
                    name_id: one.name_id.clone(),
                    format: one.format.clone(),
                    instant: one.instant.clone(),
                });
        let options = AssertionOptions {
            authn_context_class_ref: context_class(order.authenticated)
                .to_string(),
            issuer: self.service.issuer.to_string(),
            delegates: delegates.collect(),
            custom: self.claims.saml2(
                order.subject,
                order.audience,
                order.application,
            ),
            ..AssertionOptions::default()
        };
        build_unsigned(order.subject, order.audience, at, &options)
    }

    fn assertion11(&self, order: &TokenOrder<'_>, at: &Instants) -> String {
        let mut attributes = Vec::new();
        if !order.delegates.is_empty() {
            let acted = order.delegates.iter().map(|d| d.name_id.clone());
            attributes.push(Attribute11 {
                name: DELEGATES.to_string(),
                namespace: DELEGATES_NAMESPACE.to_string(),
                values: acted.collect(),
            });
        }
        let options = Options11 {
            subject: order.subject.to_string(),
            audience: order.audience.to_string(),
            issuer: self.service.issuer.to_string(),
            authn_method: method11(order.authenticated).to_string(),
            attributes,
            custom: self.claims.saml11(
                order.subject,
                order.audience,
                order.application,
            ),
            ..Options11::default()
        };
        saml11::build_unsigned(at, &options)
    }

    /// `clientIdOf()`: the client_id of the application of this name; empty
    /// for no application.
    fn client_id_of(&self, name: &str) -> String {
        self.service
            .application(name)
            .map(|app| app.client_id)
            .unwrap_or_default()
    }

    fn client_subject(&self, client_id: &str) -> String {
        if self.namespaced {
            format!("urn:sts:client:{client_id}")
        } else {
            client_id.to_string()
        }
    }

    /// `mayActActor()`: the names a `may_act` claim may know a requester by.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn actor_names(
        &self,
        requester: Option<&Requester>,
    ) -> ActorNames {
        let Some(requester) = requester else {
            return ActorNames::default();
        };
        let sub = self.actor_subject_of(&requester.subject);
        let client_id = self.client_id_of(&requester.subject);
        let mut aliases = Vec::new();
        if !client_id.is_empty() {
            let named = format!("urn:sts:client:{client_id}");
            aliases = vec![client_id, named];
            aliases.retain(|one| *one != sub);
        }
        ActorNames {
            sub,
            iss: requester.issuer.clone(),
            aliases,
        }
    }

    /// `actorSubjectOf()`: an application by its client subject, a person by
    /// their own, and anything else as it was named.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn actor_subject_of(&self, name: &str) -> String {
        let client_id = self.client_id_of(name);
        if !client_id.is_empty() {
            return self.client_subject(&client_id);
        }
        self.service
            .directory
            .subject_of(name)
            .unwrap_or_else(|| name.to_string())
    }

    /// The `sub` of a token. A token about an application names it as a
    /// client, whoever else bears its name; one about a person carries their
    /// `urn:uuid:` subject. The bare name is left for a service with no
    /// directory.
    fn subject_of(&self, order: &TokenOrder<'_>) -> String {
        if !order.subject_is_client {
            let person = self.service.directory.subject_of(order.subject);
            if let Some(sub) = person {
                return sub;
            }
            if self.service.application_named_by(order.subject).is_empty() {
                return order.subject.to_string();
            }
        }
        self.actor_subject_of(order.subject)
    }

    /// `act`: the parties that acted, the most recent outermost, each with
    /// this issuer.
    fn acted(&self, delegates: &[Delegate]) -> Option<Json> {
        let mut act: Option<Json> = None;
        for one in delegates {
            let mut next = Map::new();
            next.insert(
                "sub".into(),
                self.actor_subject_of(&one.name_id).into(),
            );
            if !self.service.issuer.is_empty() {
                next.insert("iss".into(), self.service.issuer.into());
            }
            if let Some(earlier) = act.take() {
                next.insert("act".into(), earlier);
            }
            act = Some(Json::Object(next));
        }
        act
    }

    /// `jwtDraft()`'s claims.
    fn jwt_claims(
        &self,
        order: &TokenOrder<'_>,
        jti: &str,
    ) -> Map<String, Json> {
        let now = self.service.now.timestamp();
        let sub = self.subject_of(order);
        let client_id = self.client_id_of(order.requester);
        let mut own = Map::new();
        own.insert("iss".into(), self.service.issuer.into());
        own.insert("sub".into(), sub.clone().into());
        own.insert("name".into(), order.subject.into());
        own.insert("iat".into(), now.into());
        own.insert("exp".into(), (now + order.minutes * 60).into());
        own.insert("jti".into(), jti.into());
        if !order.audience.is_empty() {
            own.insert("aud".into(), order.audience.into());
        }
        if !client_id.is_empty() {
            own.insert("client_id".into(), client_id.clone().into());
        }
        if !order.application.is_empty() {
            let scope = self.claims.scope(order.application);
            if !scope.is_empty() {
                own.insert("scope".into(), scope.into());
            }
        }
        let amr = order.authenticated.map(Requester::amr).unwrap_or_default();
        if !amr.is_empty() {
            own.insert("amr".into(), amr.into());
        }
        if let Some(act) = self.acted(order.delegates) {
            own.insert("act".into(), act);
        }
        if let Some(may_act) = self.claims.may_act(&sub) {
            own.insert("may_act".into(), may_act);
        }
        // The protocol's own are written over an application's, so none of
        // them can replace `sub`, `act` or `exp`.
        let mut claims = self.claims.access_token(&ClaimQuestion {
            username: order.subject,
            sub: &sub,
            client_id: &client_id,
            audience: order.audience,
            application: order.application,
        });
        claims.extend(own);
        claims
    }

    async fn jwt(
        &self,
        order: &TokenOrder<'_>,
    ) -> Result<Built, ServiceFailure> {
        let jti = sts_crypto::b64::encode(&random(18)?);
        let claims = self.jwt_claims(order, &jti);
        let mut header = Map::new();
        header.insert("typ".into(), "at+jwt".into());
        header.extend(self.jwt.certificate_header.clone());
        let options = SignOptions {
            algorithm: Some(self.jwt.algorithm.to_string()),
            header,
            keyid: Some(self.jwt.key_id.to_string()),
            now: Some(self.service.now.timestamp()),
            ..SignOptions::default()
        };
        let token =
            sign_jws_by(&claims, self.jwt.key, &options).await.map_err(
                |e| ServiceFailure::unsigned(codes::STS_WSTRUST_0015, "JWT", e),
            )?;
        Ok(Built {
            xml: jwt_element(&token),
            id: jti,
        })
    }
}
