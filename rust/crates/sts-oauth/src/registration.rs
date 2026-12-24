// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/oauth2/register`: RFC 7591's dynamic client registration, and RFC
//! 7592's management of what it registered.
//!
//! WHO MAY REGISTER is asked before anything the document says is acted on:
//! in product mode the endpoint is closed unless `oauth2.openRegistration`
//! is on, and the one other way through is a software statement this realm
//! trusts. WHO MAY MANAGE a registration is whoever holds its registration
//! access token, and an unknown client and a wrong token are answered with
//! the same words.
//!
//! Every check runs on the document as it will be stored, and the register
//! asks the ones that decide something again under its own lock
//! (`registration_backstop()`), so a document no door checked is not
//! stored either.

use std::sync::Arc;

use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_registers::applications::registration::StatementFacts;
use sts_registers::applications::{
    grants_and_response_types_of, ApplicationRegistry, MetadataRefusal,
};

use crate::answer::{Answer, Body};
use crate::client_auth::AssertionKeys;
use crate::id_token_encryption::ClientEncryption;
use crate::js::string_of;
use crate::registration_rules::{check_document, type_problem};
use crate::reports::Reports;
use crate::software_statement::{
    update_problem, Resolved, SoftwareStatements, StatementRefusal,
};
use crate::token_endpoint::Awaited;

type Meta = Map<String, Json>;

const ID_TOKEN_ALG: &str = "id_token_encrypted_response_alg";
const RESPONSE_ALG: &str = "authorization_encrypted_response_alg";

/// The members that ask for an answer encrypted to a key of the client's.
const ENCRYPTED: [&str; 4] = [
    ID_TOKEN_ALG,
    "userinfo_encrypted_response_alg",
    "introspection_encrypted_response_alg",
    RESPONSE_ALG,
];

/// The writes, made where a write may wait. An `Err` says why nothing was
/// decided; `false`, that the register would not take it.
pub trait Registrations: Send + Sync {
    fn register(
        &self,
        client_id: String,
        record: Meta,
        statement: Option<StatementFacts>,
    ) -> Awaited<'_, Result<bool, String>>;
    fn update(
        &self,
        client_id: String,
        record: Meta,
        statement: Option<StatementFacts>,
    ) -> Awaited<'_, Result<bool, String>>;
    fn forget(&self, client_id: String) -> Awaited<'_, Result<bool, String>>;
    /// RFC 7592 section 2.1: a token presented for a client there is none
    /// of is withdrawn, whichever registration it is the token of.
    fn withdraw(&self, token: String) -> Awaited<'_, Result<(), String>>;
}

/// `fedHttp.fetchPublished()`: a document at an address the client names.
pub trait Documents: Send + Sync {
    fn fetch<'a>(
        &'a self,
        uri: &'a str,
        accept: &'a str,
    ) -> Awaited<'a, Result<Vec<u8>, String>>;
}

/// The endpoint.
#[derive(Clone)]
pub struct ClientRegistration {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub applications: Arc<ApplicationRegistry>,
    pub statements: SoftwareStatements,
    pub encryption: ClientEncryption,
    /// Where the keys of a client's `jwks_uri` are read.
    pub keys: Arc<dyn AssertionKeys>,
    pub register: Arc<dyn Registrations>,
    pub documents: Arc<dyn Documents>,
    pub random_id: Arc<dyn Fn(usize) -> String + Send + Sync>,
    pub now_s: Arc<dyn Fn() -> i64 + Send + Sync>,
}

/// A request to it.
#[derive(Debug, Clone, Default)]
pub struct RegistrationAsk {
    /// The realm's base, which a statement is addressed to.
    pub realm_base: String,
    /// The authorization server's, a named one's its own.
    pub base: String,
    pub authorization: String,
    pub body: Meta,
}

fn refused(problem: &MetadataRefusal) -> Answer {
    Answer::refusal(problem.code, 400, problem.error, &problem.description)
}

fn statement_refused(why: &StatementRefusal) -> Answer {
    Answer::refusal(why.code, 400, why.error, &why.description)
}

fn metadata(code: ErrorCode, description: String) -> MetadataRefusal {
    MetadataRefusal {
        code,
        error: "invalid_client_metadata",
        description,
    }
}

/// A 500 that says nothing of what went wrong.
fn failed(what: &str, why: &str) -> Answer {
    tracing::error!(
        "{}{what} failed: {why}",
        sts_core::log::tag(codes::STS_OAUTH_0228)
    );
    Answer::refusal(
        codes::STS_OAUTH_0228,
        500,
        "server_error",
        "the request could not be completed.",
    )
}

/// `JSON.stringify(record, null, 2)`, not to be kept by anybody.
fn document(status: u16, record: Meta) -> Answer {
    let record = Json::Object(record);
    match serde_json::to_string_pretty(&record) {
        Ok(text) => {
            let mut out = Answer::new(status, Body::Raw(text));
            out.set("Content-Type", "application/json; charset=utf-8");
            out.set("Cache-Control", "no-store");
            out
        }
        Err(e) => failed("the registration endpoint", &e.to_string()),
    }
}

fn unauthorized(code: ErrorCode, challenge: &str) -> Answer {
    let mut out = Answer::refusal(
        code,
        401,
        "invalid_token",
        "The registration access token does not match.",
    );
    out.set("WWW-Authenticate", challenge);
    out
}

/// `withRegistrationDefaults()`: what RFC 7591 and OpenID Connect
/// Registration assume of a client that does not say.
fn with_defaults(meta: &Meta) -> Meta {
    let said = |name: &str, otherwise: &str| match string_of(meta.get(name)) {
        text if text.is_empty() => Json::from(otherwise),
        text => Json::from(text),
    };
    let (grants, responses) = grants_and_response_types_of(meta);
    let mut out = meta.clone();
    out.insert(
        "token_endpoint_auth_method".into(),
        said("token_endpoint_auth_method", "client_secret_basic"),
    );
    out.insert("grant_types".into(), Json::from(grants));
    out.insert("response_types".into(), Json::from(responses));
    out.insert("application_type".into(), said("application_type", "web"));
    out
}

// `/^Bearer\s+/i` taken off.
fn bearer_of(authorization: &str) -> &str {
    match authorization.get(..6) {
        Some(scheme) if scheme.eq_ignore_ascii_case("bearer") => {
            let rest = &authorization[6..];
            let token = rest.trim_start();
            if token.len() < rest.len() {
                token
            } else {
                authorization
            }
        }
        _ => authorization,
    }
}

impl ClientRegistration {
    /// `registrationOpen()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn open(&self) -> bool {
        self.mode.opens_test_controls()
            || self.settings.value_of("oauth2.openRegistration").as_bool()
    }

    fn closed(&self, statements_admit: bool) -> Answer {
        tracing::warn!(
            statements_admit,
            "oauth2: a dynamic client registration was refused — this realm \
             is in product mode and oauth2.openRegistration is off."
        );
        let why = if statements_admit {
            "Dynamic client registration is closed to a registration without \
             a trusted software statement: this realm is in product mode, \
             where an application is created by an administrator — on \
             /admin/applications/new or with POST \
             /admin-api/applications/create — or registers with a software \
             statement this realm trusts (RFC 7591 section 2.3). Set \
             oauth2.openRegistration to let anybody who can reach this \
             endpoint register a client."
        } else {
            "Dynamic client registration is closed: this realm is in product \
             mode, where an application is created by an administrator — on \
             /admin/applications/new or with POST \
             /admin-api/applications/create. Set oauth2.openRegistration to \
             let anybody who can reach this endpoint register a client."
        };
        Answer::refusal(codes::STS_OAUTH_0231, 403, "access_denied", why)
    }

    // The keys at the client's `jwks_uri`, read where an answer is to be
    // encrypted to one, so that a registration nothing can be encrypted
    // for is refused now and not at every answer.
    async fn with_keys(&self, meta: &Meta) -> Json {
        let mut with = Json::Object(meta.clone());
        let wants = ENCRYPTED
            .iter()
            .any(|member| crate::js::truthy(meta.get(*member)));
        let uri = meta.get("jwks_uri").and_then(Json::as_str);
        let uri = uri.unwrap_or_default();
        let https = uri
            .get(..8)
            .is_some_and(|start| start.eq_ignore_ascii_case("https://"));
        if wants && https && !crate::js::truthy(meta.get("jwks")) {
            if let (Some(keys), _) = self.keys.published(uri, "").await {
                with["jwks"] = keys;
            }
        }
        with
    }

    // `idTokenEncryption.registrationKeyProblem()`.
    fn id_token_key(&self, with: &Json) -> Option<MetadataRefusal> {
        let (alg, _) = self.encryption.asked_of(with).ok().flatten()?;
        let why = crate::jarm::recipient_key(with, &alg, ID_TOKEN_ALG).err()?;
        Some(metadata(
            codes::STS_REG_0165,
            format!(
                "{ID_TOKEN_ALG}: {why} An ID Token (and a back-channel Logout \
                 Token) would be encrypted to that key, so the registration \
                 is refused rather than accepted and failed at every \
                 authorization response."
            ),
        ))
    }

    // `jarm.registrationKeyProblem()`. The algorithm was checked before it.
    fn response_key(with: &Json) -> Option<MetadataRefusal> {
        let alg = string_of(with.get(RESPONSE_ALG));
        let alg = alg.trim();
        if alg.is_empty() {
            return None;
        }
        let why = crate::jarm::recipient_key(with, alg, RESPONSE_ALG).err()?;
        Some(metadata(
            codes::STS_REG_0180,
            format!(
                "{RESPONSE_ALG}: {why} Every JWT-secured authorization \
                 response would be encrypted to that key, so the registration \
                 is refused."
            ),
        ))
    }

    // `mtlsRegistrationProblem()`.
    fn binding_problem(&self, meta: &Meta) -> Option<MetadataRefusal> {
        let asked = meta.get("tls_client_certificate_bound_access_tokens")
            == Some(&Json::Bool(true));
        if !asked || self.settings.value_of("global.https").as_bool() {
            return None;
        }
        Some(metadata(
            codes::STS_REG_0133,
            "tls_client_certificate_bound_access_tokens is true, and this \
             authorization server's token endpoint is not on a TLS listener \
             (global.https is off), so there is no client certificate to bind \
             a token to. Its metadata advertises \
             tls_client_certificate_bound_access_tokens: false."
                .to_string(),
        ))
    }

    /// `registeredScopeProblem()`: a scope of this service's own is given
    /// by an administrator and never taken. A client that holds one keeps
    /// it through an update.
    fn scope_problem(
        &self,
        meta: &Meta,
        existing: Option<&str>,
    ) -> Option<MetadataRefusal> {
        let raw = meta.get("scope").filter(|v| !v.is_null())?;
        let Some(raw) = raw.as_str() else {
            return Some(metadata(
                codes::STS_REG_0173,
                "scope must be a string of space-separated scope values (RFC \
                 7591 section 2)."
                    .to_string(),
            ));
        };
        let held = existing
            .and_then(|id| self.applications.allowed_scopes_of(id))
            .unwrap_or_default();
        let protected = crate::scopes::protected_scopes(&self.settings);
        let mut wanted = crate::scopes::split(raw);
        wanted.retain(|one| protected.contains(one) && !held.contains(one));
        if wanted.is_empty() {
            return None;
        }
        let (that, scopes) = if wanted.len() == 1 {
            ("that is", "scope")
        } else {
            ("those are", "scopes")
        };
        Some(metadata(
            codes::STS_REG_0173,
            format!(
                "scope names \"{}\", and {that} this service's own protected \
                 {scopes}: a client is issued one only when an administrator \
                 declares it in the client's oauthAllowedScope, on the \
                 console or through POST /admin-api/applications/add. \
                 Register without it.",
                wanted.join("\", \"")
            ),
        ))
    }

    /// `pairwiseSubjects.sectorIdentifierProblem()` (OIDC Core section
    /// 8.1): the document at `sector_identifier_uri` lists every redirect
    /// URI the client registers.
    async fn sector_problem(&self, meta: &Meta) -> Option<MetadataRefusal> {
        let uri = string_of(meta.get("sector_identifier_uri"));
        let uri = uri.trim();
        if uri.is_empty() {
            return None;
        }
        let refusal = |why: String| {
            Some(metadata(
                codes::STS_REG_0169,
                format!(
                    "sector_identifier_uri: {why} (OIDC Core section 8.1)."
                ),
            ))
        };
        let fetched = match self.documents.fetch(uri, "application/json").await
        {
            Ok(body) => body,
            Err(why) => {
                return refusal(format!(
                    "\"{uri}\" could not be fetched: {why}"
                ));
            }
        };
        let listed: Vec<String> = match serde_json::from_slice::<Json>(&fetched)
        {
            Err(_) => {
                return refusal(format!("\"{uri}\" did not answer with JSON."));
            }
            Ok(read) => match serde_json::from_value(read) {
                Ok(listed) => listed,
                Err(_) => {
                    return refusal(format!(
                        "\"{uri}\" answered with something other than a \
                             JSON array of URI strings."
                    ));
                }
            },
        };
        let uris = meta.get("redirect_uris").and_then(Json::as_array);
        let missing: Vec<String> = uris
            .into_iter()
            .flatten()
            .map(|one| string_of(Some(one)))
            .filter(|one| !listed.contains(one))
            .map(|one| format!("\"{one}\""))
            .collect();
        if missing.is_empty() {
            return None;
        }
        refusal(format!(
            "the array \"{uri}\" serves does not list {}, and it must list \
             every redirect_uri this client registers.",
            missing.join(", ")
        ))
    }

    /// Everything a document is refused for, in Node's order.
    /// `existing` is the client an update is of.
    async fn problem(
        &self,
        meta: &Meta,
        existing: Option<&str>,
    ) -> Option<MetadataRefusal> {
        let uris = meta.get("redirect_uris");
        if crate::js::truthy(uris) && !uris.is_some_and(Json::is_array) {
            return Some(MetadataRefusal {
                code: codes::STS_OAUTH_0233,
                error: "invalid_redirect_uri",
                description: "redirect_uris must be an array.".to_string(),
            });
        }
        let with = self.with_keys(meta).await;
        let apps = &self.applications;
        let refusal = apps
            .registration_uri_problem(meta)
            .or_else(|| apps.introspection_registration_problem(meta))
            .or_else(|| apps.id_token_encryption_registration_problem(meta))
            .or_else(|| self.id_token_key(&with))
            .or_else(|| apps.userinfo_encryption_registration_problem(meta))
            .or_else(|| apps.jarm_registration_problem(meta))
            .or_else(|| Self::response_key(&with))
            .or_else(|| apps.request_object_registration_problem(meta))
            .or_else(|| apps.pushed_authorization_registration_problem(meta))
            .or_else(|| apps.oidc_subject_registration_problem(meta))
            .or_else(|| apps.ciba_registration_problem(meta))
            .or_else(|| apps.command_registration_problem(meta))
            .or_else(|| apps.oidc_registration_problem(meta))
            .or_else(|| apps.mtls_registration_problem(meta))
            .or_else(|| self.binding_problem(meta))
            .or_else(|| apps.authorization_details_registration_problem(meta))
            .or_else(|| self.scope_problem(meta, existing))
            .or_else(|| type_problem(meta));
        if refusal.is_some() {
            return refusal;
        }
        if let Some(refusal) = self.sector_problem(meta).await {
            return Some(refusal);
        }
        Reports {
            settings: &self.settings,
            mode: &self.mode,
        }
        .registration_refusal(meta)
    }

    // The document, bounded, with its statement applied.
    async fn read(
        &self,
        ask: &RegistrationAsk,
    ) -> Result<Result<Resolved, StatementRefusal>, Answer> {
        if let Err(why) = check_document(&ask.body, "registration") {
            return Err(Answer::refusal(
                codes::STS_OAUTH_0232,
                400,
                "invalid_client_metadata",
                &why,
            ));
        }
        Ok(self.statements.resolve(&ask.body, &ask.realm_base).await)
    }

    fn number(&self, key: &str) -> usize {
        let held = self.settings.value_of(key).as_int();
        usize::try_from(held).unwrap_or(0)
    }

    /// `clientRecord()`: the document with its defaults, and what the
    /// server assigns.
    fn record(&self, base: &str, meta: &Meta, client_id: &str) -> Meta {
        let mut out = with_defaults(meta);
        let issued_at = (self.now_s)();
        let bytes = self.number("oauth2.registeredSecretBytes");
        let days = self
            .settings
            .value_of("oauth2.clientSecretLifetimeDays")
            .as_int();
        let expires = if days > 0 {
            issued_at.saturating_add(days.saturating_mul(86_400))
        } else {
            0
        };
        out.insert("client_id".into(), Json::from(client_id));
        out.insert("client_id_issued_at".into(), Json::from(issued_at));
        if out["token_endpoint_auth_method"] == "none" {
            // What the document says of a secret is not one we issued.
            out.shift_remove("client_secret");
            out.shift_remove("client_secret_expires_at");
        } else {
            out.insert(
                "client_secret".into(),
                Json::from((self.random_id)(bytes)),
            );
            out.insert("client_secret_expires_at".into(), Json::from(expires));
        }
        out.insert(
            "registration_access_token".into(),
            Json::from((self.random_id)(bytes)),
        );
        out.insert(
            "registration_client_uri".into(),
            Json::from(format!("{base}/oauth2/register/{client_id}")),
        );
        out
    }

    /// `POST /oauth2/register` (RFC 7591 section 3).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn create(&self, ask: &RegistrationAsk) -> Answer {
        let open = self.open();
        if !open && !self.statements.opens_registration() {
            return self.closed(false);
        }
        let resolved = match self.read(ask).await {
            Ok(resolved) => resolved,
            Err(answer) => return answer,
        };
        let resolved = match resolved {
            Err(why) if open || ask.body.contains_key("software_statement") => {
                return statement_refused(&why);
            }
            Err(_) => return self.closed(true),
            Ok(resolved) => resolved,
        };
        let trusted = resolved.statement.as_ref().is_some_and(|s| s.trusted);
        if !open && !trusted {
            return self.closed(true);
        }
        let meta = resolved.metadata;
        if let Some(problem) = self.problem(&meta, None).await {
            return refused(&problem);
        }
        let prefix = self.settings.value_of("oauth2.registeredClientIdPrefix");
        let bytes = match self.number("oauth2.registeredClientIdBytes") {
            0 => 8,
            bytes => bytes,
        };
        let client_id =
            format!("{}{}", prefix.as_str(), (self.random_id)(bytes));
        let record = self.record(&ask.base, &meta, &client_id);
        let stored = self
            .register
            .register(client_id, record.clone(), resolved.statement)
            .await;
        match stored {
            Ok(true) => document(201, record),
            Ok(false) => Self::not_stored(),
            Err(why) => failed("the registration endpoint", &why),
        }
    }

    /// `registerFederatedClient()`: a client an OpenID Federation vouches
    /// for, held to everything a registration here is held to, and the
    /// record to store and to tell it. It gets a secret where its explicit
    /// registration asked for one, which ends with the registration, and
    /// nothing to manage the registration by: it registers again (OpenID
    /// Federation section 12.2.2).
    #[tracing::instrument(level = "debug", skip(self, meta))]
    pub async fn federated(
        &self,
        client_id: &str,
        meta: &Meta,
        ends_s: i64,
        secret: bool,
    ) -> Result<Meta, MetadataRefusal> {
        let uris = meta.get("redirect_uris").and_then(Json::as_array);
        if uris.is_none_or(Vec::is_empty) {
            return Err(MetadataRefusal {
                code: codes::STS_OIDFED_0052,
                error: "invalid_redirect_uri",
                description: "the relying party's resolved metadata \
                              registers no redirect_uris."
                    .to_string(),
            });
        }
        if let Some(problem) = self.problem(meta, None).await {
            return Err(problem);
        }
        let mut record = self.record("", meta, client_id);
        record.shift_remove("registration_access_token");
        record.shift_remove("registration_client_uri");
        if !secret {
            record.shift_remove("client_secret");
            record.shift_remove("client_secret_expires_at");
        } else if record.contains_key("client_secret") {
            record
                .insert("client_secret_expires_at".into(), Json::from(ends_s));
        }
        Ok(record)
    }

    fn not_stored() -> Answer {
        Answer::refusal(
            codes::STS_OAUTH_1003,
            400,
            "invalid_client_metadata",
            "the client metadata could not be registered.",
        )
    }

    /// `withRegisteredClient()`: the registration a request may manage.
    async fn registered(
        &self,
        ask: &RegistrationAsk,
        client_id: &str,
    ) -> Result<Meta, Answer> {
        let mut params = Map::new();
        params.insert("client_id".into(), Json::from(client_id));
        let named = crate::model::check("registered-client", &params, "params")
            .map_err(|e| {
                Answer::refusal(
                    codes::STS_OAUTH_0234,
                    400,
                    "invalid_request",
                    &e.detail,
                )
            })?;
        let client_id = string_of(named.get("client_id"));
        let token = bearer_of(&ask.authorization);
        let Some(record) = self.applications.registration_of(&client_id) else {
            if !token.is_empty() {
                let gone = self.register.withdraw(token.to_string()).await;
                if let Err(why) = gone {
                    return Err(failed(
                        "the client configuration endpoint",
                        &why,
                    ));
                }
            }
            return Err(unauthorized(
                codes::STS_OAUTH_0235,
                "Bearer error=\"invalid_token\"",
            ));
        };
        let expected = string_of(record.get("registration_access_token"));
        // Never against nothing: an entry without a token has no manager.
        if expected.is_empty()
            || !sts_crypto::secrets::constant_time_equals(
                token.as_bytes(),
                expected.as_bytes(),
            )
        {
            return Err(unauthorized(codes::STS_OAUTH_0236, "Bearer"));
        }
        Ok(record)
    }

    /// `GET /oauth2/register/{client_id}` (RFC 7592 section 2.1).
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub async fn show(&self, ask: &RegistrationAsk, client_id: &str) -> Answer {
        match self.registered(ask, client_id).await {
            Ok(record) => document(200, record),
            Err(answer) => answer,
        }
    }

    /// `DELETE /oauth2/register/{client_id}` (RFC 7592 section 2.3).
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub async fn delete(
        &self,
        ask: &RegistrationAsk,
        client_id: &str,
    ) -> Answer {
        let record = match self.registered(ask, client_id).await {
            Ok(record) => record,
            Err(answer) => return answer,
        };
        let id = string_of(record.get("client_id"));
        match self.register.forget(id).await {
            // One already gone is as gone as it was asked to be.
            Ok(_) => Answer::new(204, Body::Empty),
            Err(why) => failed("the client delete endpoint", &why),
        }
    }

    /// `PUT /oauth2/register/{client_id}` (RFC 7592 section 2.2).
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub async fn update(
        &self,
        ask: &RegistrationAsk,
        client_id: &str,
    ) -> Answer {
        let record = match self.registered(ask, client_id).await {
            Ok(record) => record,
            Err(answer) => return answer,
        };
        let id = string_of(record.get("client_id"));
        let resolved = match self.read(ask).await {
            Ok(Ok(resolved)) => resolved,
            Ok(Err(why)) => return statement_refused(&why),
            Err(answer) => return answer,
        };
        let held = self.applications.software_statement_facts_of(&id);
        let now = resolved.statement.as_ref();
        if let Some(why) = update_problem(held.as_ref(), now, self.open()) {
            return statement_refused(&why);
        }
        let meta = resolved.metadata;
        let invalid = |why: &str| {
            Answer::refusal(codes::STS_OAUTH_0595, 400, "invalid_request", why)
        };
        if string_of(meta.get("client_id")) != id {
            return invalid(&format!(
                "RFC 7592 section 2.2: the update must carry client_id, and \
                 it must be \"{id}\"."
            ));
        }
        if let Some(said) = meta.get("client_secret") {
            let held = string_of(record.get("client_secret"));
            let said = string_of(Some(said));
            if !sts_crypto::secrets::constant_time_equals(
                said.as_bytes(),
                held.as_bytes(),
            ) {
                return invalid(
                    "RFC 7592 section 2.2: a client_secret in the update must \
                     be the one this server issued.",
                );
            }
        }
        if let Some(problem) = self.problem(&meta, Some(&id)).await {
            return refused(&problem);
        }
        let mut updated = with_defaults(&meta);
        for name in [
            "client_id",
            "client_id_issued_at",
            "client_secret",
            "client_secret_expires_at",
            "registration_access_token",
            "registration_client_uri",
        ] {
            match record.get(name) {
                Some(value) => {
                    updated.insert(name.to_string(), value.clone());
                }
                // What was not assigned is not taken from the update.
                None => {
                    updated.shift_remove(name);
                }
            }
        }
        let stored = self
            .register
            .update(id, updated.clone(), resolved.statement)
            .await;
        match stored {
            Ok(true) => document(200, updated),
            Ok(false) => Self::not_stored(),
            Err(why) => failed("the client update endpoint", &why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_bearer_scheme_is_taken_off_in_any_case() {
        assert_eq!(bearer_of("Bearer a-token"), "a-token");
        assert_eq!(bearer_of("bEARER \t a-token"), "a-token");
        assert_eq!(bearer_of("Bearera-token"), "Bearera-token");
        assert_eq!(bearer_of("a-token"), "a-token");
        assert_eq!(bearer_of("éé Bearer"), "éé Bearer");
        assert_eq!(bearer_of(""), "");
    }

    #[test]
    fn a_client_that_says_nothing_is_a_web_client_of_the_code_flow() {
        let said = json!({ "client_name": "A test" });
        let said = said.as_object().cloned().unwrap_or_default();
        assert_eq!(
            Json::Object(with_defaults(&said)),
            json!({
                "client_name": "A test",
                "token_endpoint_auth_method": "client_secret_basic",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "application_type": "web",
            })
        );
    }
}
