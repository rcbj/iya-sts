// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `POST /oauth2/token` (`oauth2.ts`'s `tokenGrant()`), for the three grants
//! of the authorization server's core: `client_credentials`,
//! `authorization_code` and `refresh_token`.
//!
//! The checks before any grant run in Node's order, each with its error,
//! status and code: the model's validation of the form; a client assertion
//! naming no client, or several; a client nobody registered, in product
//! mode; the grant the authorization server advertises; RFC 9700 section
//! 2.5's client authentication in that mode (`checkClientAuthentication()`);
//! the scope the client may be issued (`scopeRefusal()`, rule 3au) and the
//! audience plan (RFC 9068 section 3); `token_endpoint_auth_signing_alg`;
//! the observed authentication; the grant types the client declared (RFC
//! 7591 section 2); and product mode's confidential-client and public-client
//! rules. Then the grant, and `issue()` → `tokenSet()`: the RFC 9068 access
//! token (`accessTokenUnsigned()`), its record in the token register, and a
//! refresh token where the grant and the client allow one.
//!
//! NOT HERE, each a later slice or a port, and what this runtime answers
//! meanwhile: every other grant is `unsupported_grant_type`
//! (`STS-OAUTH-0227`), as Node answers one it does not know; FAPI's checks,
//! OAuth 2.1's declaration refusals, client attestation, the secret rate
//! limit, RFC 9396 details, delegated permissions (rule 3bq), RFC 8707's
//! registered targets, the issuance gate's policy (rule 3v: an empty decider
//! issues) and Grant Management do not run; the DPoP proof is verified by
//! the caller, which hands its `jkt` in ([`TokenAsk::dpop_jkt`]); the ID
//! Token of an `openid` grant is the OIDC slice's ([`IdTokens`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_cluster::scheduler::release_unless_committed;
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;
use sts_crypto::signer::{
    CryptoThreads, SignatureScheme, SigningKey, SoftwareKey,
};
use sts_threads::crypto::{CryptoPool, PoolError};

use crate::answer::Answer;
use crate::assertion_grant::Profile;
use crate::authorization_details::{
    narrowed, with_identifiers, RichAuthorization,
};
use crate::authorize::IssuanceSubject;
use crate::bcp::{self, BcpMode, Question};
use crate::client_auth::{
    ClientAuth, Clock, MethodHints, PeerCertificate, Presented, Verified,
};
use crate::clients::Clients;
use crate::grant_signals::Act;
use crate::js;
use crate::jwt_access_token::{
    audience_plan, DetailAudience, PlannedScope, OIDC_SCOPES,
};
use crate::minted::{IssuedUnder, TokenRegister};

pub mod assertion;
pub mod ciba_grant;
pub mod device;
pub mod exchange;
mod exchange_assertion;
pub mod exchange_kerberos;
mod native_sso;
pub mod pre_authorized;
pub mod proxied;
pub mod uma;

/// What a token request is.
#[derive(Debug, Clone, Default)]
pub struct TokenAsk {
    /// `asBaseOf(req)`: the authorization server's base URL, the realm's
    /// prefix included.
    pub base: String,
    /// The `application/x-www-form-urlencoded` body.
    pub body: String,
    pub authorization: String,
    /// The `jkt` of a DPoP proof the caller verified.
    pub dpop_jkt: String,
    pub peer: Option<PeerCertificate>,
    /// The `DPoP` header, where one was sent.
    pub dpop: Option<String>,
    /// `dpop.htuOf(req)`: the token endpoint's URL as the proof names it.
    pub htu: String,
    /// `websecurity.addressOf(req)`: the client address the rate windows
    /// count by.
    pub address: String,
}

/// An access token about to be minted, for its place in the status list.
pub struct StatusEntry<'a> {
    pub jti: &'a str,
    /// `oauth` or `gnap`.
    pub kind: &'static str,
    /// Any base URL of the ambient realm.
    pub base: &'a str,
    pub expires_at_ms: i64,
}

/// Why a token has no place in the list, and so is not minted.
#[derive(Debug, Clone)]
pub struct StatusRefused {
    pub code: ErrorCode,
    pub why: String,
}

/// The realm's access-token status list (draft-ietf-oauth-status-list,
/// `access_token_status.ts`).
pub trait StatusList: Send + Sync {
    /// The `idx` and the `uri` the token carries. No two live tokens of a
    /// realm have one index, whichever nodes minted them.
    fn allocate<'a>(
        &'a self,
        wanted: StatusEntry<'a>,
    ) -> Awaited<'a, Result<(u64, String), StatusRefused>>;
}

/// The indexes of one process that publishes no list: counted up from a
/// random start. For a test of what a token says.
pub struct LocalStatusList(std::sync::atomic::AtomicU64);

impl Default for LocalStatusList {
    fn default() -> Self {
        let start = sts_crypto::random::or_stop(
            sts_crypto::random::random_int(1, 1 << 24),
        );
        LocalStatusList(std::sync::atomic::AtomicU64::new(start))
    }
}

impl StatusList for LocalStatusList {
    fn allocate<'a>(
        &'a self,
        wanted: StatusEntry<'a>,
    ) -> Awaited<'a, Result<(u64, String), StatusRefused>> {
        let idx = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let uri = format!("{}/status-lists/access-tokens", wanted.base);
        Box::pin(std::future::ready(Ok((idx, uri))))
    }
}

/// Work done on another thread and awaited.
pub type Awaited<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The realm's signer: a payload signed under the realm's key set with a
/// header Node's order (`alg`, `typ`, `kid`).
pub trait Signer: Send + Sync {
    fn sign<'a>(
        &'a self,
        payload: &'a Map<String, Json>,
        typ: &'a str,
        alg: &'a str,
    ) -> Awaited<'a, Result<String, String>>;
    /// Octets that are no JWS, signed with the realm's key for `alg`: the
    /// key's published `kid`, and the signature.
    fn sign_octets<'a>(
        &'a self,
        alg: &'a str,
        octets: &'a (dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync),
    ) -> Awaited<'a, Result<(String, Vec<u8>), String>>;
    /// The realm's refresh-token encryption keys
    /// (`refreshTokenEncKeys` of the key set).
    fn refresh_keys(&self) -> Json {
        Json::Null
    }
    /// `helpers.verifyOwnJws(token)`: the claims of a JWS this realm
    /// signed, or the verifier's sentence.
    fn verify_own(&self, _token: &str, _now_s: i64) -> Result<Json, String> {
        Err("no key verified it".into())
    }
    /// `helpers.verifyOwnCompactJws(token)`: the signature alone, with no
    /// claim checked — an expired ID Token is still an id_token_hint
    /// (RP-Initiated Logout 1.0 section 2). The keys are those in force
    /// at `now_s`.
    fn verify_own_signature(
        &self,
        token: &str,
        now_s: i64,
    ) -> Result<Json, String> {
        self.verify_own(token, now_s)
    }
}

/// The OIDC slice's ID Token (`idToken()`), not minted here.
pub trait IdTokens: Send + Sync {
    fn id_token<'a>(
        &'a self,
        base: &'a str,
        issuing: &'a Json,
        caps: &'a crate::issuance::Caps,
    ) -> Awaited<'a, Option<String>>;
}

/// `accessTokenPlan(base, scope, clientId, explicit, details, req)`: the
/// audiences and the scope claim (RFC 9068 section 3, through
/// `audiencePlan()`), a scope naming a delegated permission or an
/// application read as an audience, and an audience naming nothing
/// registered refused (`STS-OAUTH-0986`). The details of RFC 9396 add the
/// resource server their types belong to.
#[tracing::instrument(level = "debug", skip(clients, settings, policy))]
#[allow(clippy::too_many_arguments)]
pub fn plan_for(
    clients: &dyn Clients,
    settings: &Settings,
    policy: &crate::scopes::ScopePolicy,
    base: &str,
    scope: &str,
    client_id: &str,
    explicit: &[String],
    details: &DetailAudience,
) -> crate::jwt_access_token::AudiencePlan {
    let reserved =
        crate::scopes::protocol_scopes(settings, &policy.credential_scopes);
    let named =
        crate::scopes::audience_scopes(clients, &reserved, scope, client_id);
    let mut seen: Vec<String> = Vec::new();
    let mut scopes = Vec::new();
    for one in scope.split_whitespace() {
        if seen.iter().any(|s| s == one) {
            continue;
        }
        seen.push(one.to_string());
        if let Some(p) = named.permissions.iter().find(|p| p.scope == one) {
            scopes.push(PlannedScope::Permission {
                value: one.to_string(),
                name: p.permission.clone(),
                audience: p.audience.clone(),
            });
        } else if named.applications.iter().any(|a| a == one) {
            scopes.push(PlannedScope::Audience(one.to_string()));
        } else if OIDC_SCOPES.contains(&one) {
            scopes.push(PlannedScope::Oidc(one.to_string()));
        } else {
            scopes.push(PlannedScope::Ordinary(one.to_string()));
        }
    }
    let mut plan = audience_plan(
        &crate::jwt_access_token::JwtAccessTokens::default_audience_for(base),
        explicit,
        &scopes,
        details,
    );
    plan.derived = named.audiences.clone();
    if plan.refusal.is_none() {
        let own = clients.client_audience_names(client_id);
        let others: Vec<String> = plan
            .audiences
            .iter()
            // An audience that the resource declaring a detail's type
            // answers to is held by that application's own object.
            .filter(|a| !own.contains(a) && !details.identifiers.contains(a))
            .cloned()
            .collect();
        let targets = crate::scopes::RegisteredTargets { clients, settings };
        let strangers = targets.unregistered(&others, &[base.to_string()]);
        if !strangers.is_empty() {
            plan.refusal = Some(crate::jwt_access_token::Refusal {
                error: "invalid_target",
                code: codes::STS_OAUTH_0986,
                description: format!(
                    "The access token would be addressed to {}",
                    crate::scopes::describe_unregistered(&strangers)
                ),
            });
        }
    }
    plan
}

/// The token endpoint's dependencies.
pub struct TokenEndpoint {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub clients: Arc<dyn Clients>,
    pub auth: Arc<ClientAuth>,
    pub register: Arc<TokenRegister>,
    pub status: Arc<dyn StatusList>,
    pub signer: Arc<dyn Signer>,
    /// The threads a CIBA user code is hashed on.
    pub crypto: Arc<CryptoPool>,
    pub clock: Arc<dyn Clock>,
    pub id_tokens: Option<Arc<dyn IdTokens>>,
    /// The scope policy (rule 3au), which also holds `credentialScopes()`.
    pub scopes: Arc<crate::scopes::ScopePolicy>,
    /// The codes, transactions and refresh families.
    pub grants: Arc<crate::grants::GrantStores>,
    /// The cluster's claims: a code, a refresh token and a family spent
    /// once across every node.
    pub claims: Arc<dyn sts_cluster::scheduler::Claims>,
    /// DPoP's nonces and replay history.
    pub dpop: Arc<crate::dpop_stores::DpopStores>,
    /// The scopes a resource gates by role.
    pub gated: Arc<dyn crate::authorize::GatedScopes>,
    /// Whether each token may be issued at all (`gate.check()`).
    pub issuance: Arc<dyn crate::issuance::IssuanceGate>,
    /// The people a grant is issued for.
    pub people: Arc<dyn People>,
    /// The sign-on sessions a grant lasts as long as.
    pub sessions: Arc<dyn GrantSessions>,
    /// The shared rate windows: the failed-client-secret limit and the
    /// password grant's budget (`websecurity`'s shared half); `None`
    /// counts nothing.
    pub limits: Option<Arc<crate::secret_limit::SharedLimits>>,
    /// The password grant's credential checks (RFC 6749 section 4.3);
    /// `None` refuses the grant as unsupported.
    pub passwords: Option<Arc<dyn PasswordChecks>>,
    /// The shared used-assertion history (`common/used_assertions.js`);
    /// `None` leaves the client-assertion verifier to its own.
    pub used: Option<Arc<crate::used_assertions::UsedAssertions>>,
    /// `stats.recordAuthentication()`: the identity funnel the sign-on
    /// session records through, told of a password grant before its
    /// subject is asked for, so the directory creates the person where
    /// this service creates people; `None` records nothing.
    pub records: Option<Arc<dyn sts_authn::ports::Records>>,
    /// OIDC Core 5.5's claims request (`requestedClaimsOf()`), answered
    /// into the ID Token; `None` answers no claims request.
    pub requested: Option<Arc<crate::requested_claims::RequestedClaims>>,
    /// The realm's claim sets, which every token is given.
    pub custom: Option<Arc<dyn crate::custom_claims::CustomClaims>>,
    /// Who may act for whom (rule 3az): the token exchange's decision and
    /// every access token's `may_act`; `None` decides over an empty
    /// directory.
    pub delegation: Option<Arc<crate::delegation_policy::DelegationPolicy>>,
    /// The delegation register an exchange is written to; `None` records
    /// nothing.
    pub acts: Option<Arc<crate::delegation_acts::DelegationActs>>,
    /// RFC 8628's device codes; `None` answers the grant as Node does
    /// with the device flow off.
    pub devices: Option<Arc<crate::device_authorization::DeviceCodes>>,
    /// CIBA's backchannel requests (#131); `None` answers the grant as
    /// Node does with CIBA off.
    pub ciba: Option<Arc<crate::ciba::CibaRequests>>,
    /// The consents a refresh is held against, and that a withdrawal takes
    /// away (#172); `None` holds a refresh against none.
    pub consents: Option<Arc<crate::consent::ConsentRegister>>,
    /// OpenID4VCI's Credential Offers, which the family that makes them
    /// fills in after this endpoint exists. Empty, the pre-authorized code
    /// grant is neither advertised nor answered.
    pub offers: Arc<pre_authorized::OffersSlot>,
    /// Kerberos tokens in the token exchange, filled as the Kerberos family
    /// starts. Empty, their types are refused.
    pub kerberos: Arc<exchange_kerberos::KerberosSlot>,
    /// User-Managed Access, which its family fills in likewise.
    pub uma: Arc<uma::UmaSlot>,
    /// The policies of the applications that enforce fine-grained
    /// authorization; empty, a detail one governs is refused.
    pub fine: Arc<crate::fine_grained::FineGrainedSlot>,
    /// Where the clients seen here are written; empty, nowhere.
    /// The named authorization servers, whose tokens may be signed with an
    /// algorithm of their own.
    pub servers:
        Option<Arc<crate::authorization_servers::AuthorizationServers>>,
    pub sightings: crate::sightings::SightingsSlot,
    /// The register of devices; `None` recognises none, and Native SSO is
    /// then refused.
    pub registered: Option<Arc<crate::registered_devices::RegisteredDevices>>,
}

/// `credentials.verifyAsync()` and `mechanismsFor()` for the password
/// grant (`door: 'ropc'`).
pub trait PasswordChecks: Send + Sync {
    /// `{ ok, reason, detail }`: `Ok(reason)` where the password is
    /// accepted (`verified`, or development's `unchecked`), `Err((reason,
    /// detail))` otherwise. The outer `Err` is a password that was not
    /// checked: no thread to hash it on.
    #[allow(clippy::type_complexity)]
    fn verify<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
    ) -> Awaited<'a, Result<Result<String, (String, String)>, PoolError>>;
    /// `mechanismsFor(username).secondFactor` where `mfaRequired`, else
    /// ''.
    fn second_factor(&self, username: &str) -> String;
}

/// The person a token is issued for (`userFor()`, `nameForSubject()`).
pub trait People: Send + Sync {
    /// `userFor(username)`: the person object, `{ username, sub, … }`.
    fn user_for(&self, username: &str) -> Json;
    /// `nameForSubject(sub)`: the username a `urn:uuid:` subject names now.
    fn name_for_subject(&self, sub: &str) -> Option<String>;
    /// `subjectIsGone(sub)`: a `urn:uuid:` subject that names nobody now
    /// is a person who was deleted. A subject of another shape is not this
    /// question's, nor is any while no directory answers subjects.
    // One look-up, traced by the directory: no span of its own.
    fn subject_is_gone(&self, sub: &str) -> bool {
        let text = sub.trim();
        text.get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("urn:uuid:"))
            && self.has_subject_resolver()
            && self.name_for_subject(text).is_none()
    }
    /// `hasSubjectResolver()`: the directory answers subjects.
    fn has_subject_resolver(&self) -> bool;
}

/// The sessions a refresh asks about (`authn.sessionById()`,
/// `sessionEnded()`).
pub trait GrantSessions: Send + Sync {
    /// '' while the session is live, else why it is not (`ended` when it
    /// is gone).
    fn ended(&self, sid: &str) -> String;
    /// What is issued on the session is kept only where it is still there
    /// when the request ends.
    fn act_while_live(&self, sid: &str);
}

impl GrantSessions for sts_authn::Sessions {
    fn ended(&self, sid: &str) -> String {
        match self.session_by_id(sid) {
            None => "ended".to_string(),
            Some(held) => self.session_ended(Some(&held), 0.0),
        }
    }

    fn act_while_live(&self, sid: &str) {
        sts_authn::Sessions::act_while_live(self, sid);
    }
}

fn s(v: Option<&Json>) -> String {
    crate::js::string_of(v)
}

/// `clientFrom(req, body)`.
#[derive(Debug, Clone, Default)]
pub struct ClientPresented {
    pub client_id: String,
    pub client_secret: String,
    pub assertion: String,
    pub assertion_type: String,
    pub basic: bool,
}

fn decode_part(text: &str) -> String {
    url::form_urlencoded::parse(
        format!("x={}", text.replace('+', "%2B")).as_bytes(),
    )
    .next()
    .map(|(_, v)| v.into_owned())
    .unwrap_or_else(|| text.to_string())
}

/// `presentedClientIds()`: every client identifier a request carries — the
/// Basic header's, the `client_id` parameter and the assertion's `sub`.
fn presented_client_ids(
    authorization: &str,
    body: &Map<String, Json>,
) -> Vec<String> {
    let mut out = Vec::new();
    // An unreadable header names nothing here; `client_from()` reports it.
    let basic = client_from(authorization, &Map::new());
    if basic.basic {
        out.push(basic.client_id);
    }
    out.push(s(body.get("client_id")));
    let assertion = s(body.get("client_assertion"));
    if assertion.split('.').count() == 3 {
        let claims = crate::js::segment_json(&assertion, 1);
        out.extend(claims.ok().map(|claims| s(claims.get("sub"))));
    }
    out
}

/// `clientFrom()`: an `Authorization: Basic` credential, else the body's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn client_from(
    authorization: &str,
    body: &Map<String, Json>,
) -> ClientPresented {
    let lower = authorization.to_ascii_lowercase();
    if lower.starts_with("basic ") || lower.starts_with("basic\t") {
        let raw = authorization[6..].trim();
        let decoded = sts_crypto::b64::decode_as_node(raw);
        let text = String::from_utf8_lossy(&decoded).to_string();
        let (id, secret) = match text.find(':') {
            Some(i) => (decode_part(&text[..i]), decode_part(&text[i + 1..])),
            None => (decode_part(&text), String::new()),
        };
        return ClientPresented {
            client_id: id,
            client_secret: secret,
            basic: true,
            ..ClientPresented::default()
        };
    }
    let mut asserted = String::new();
    let assertion = s(body.get("client_assertion"));
    if !assertion.is_empty() && s(body.get("client_id")).is_empty() {
        // Which document it is, its declared type says.
        if s(body.get("client_assertion_type"))
            == crate::client_auth::SAML_ASSERTION_TYPE
        {
            asserted = crate::saml_assertion::unverified_subject(&assertion);
        } else if let Ok(claims) = crate::js::segment_json(&assertion, 1) {
            asserted = s(claims.get("sub"));
        }
    }
    let id = s(body.get("client_id"));
    ClientPresented {
        client_id: if id.is_empty() { asserted } else { id },
        client_secret: s(body.get("client_secret")),
        assertion,
        assertion_type: s(body.get("client_assertion_type")),
        basic: false,
    }
}

impl TokenEndpoint {
    fn bcp_mode(&self) -> BcpMode {
        BcpMode {
            enabled: bcp::enabled(&self.settings, &self.mode),
        }
    }

    /// `capabilityFor(req, member)`: a list the document of this request's
    /// authorization server publishes, its profile applied. `None` where it
    /// says nothing, and the check does not run: a client cannot learn from
    /// an absent member that something is refused.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn capability(
        &self,
        base: &str,
        member: &str,
    ) -> Option<Vec<String>> {
        let id = crate::authorization_servers::current();
        let own = crate::authorization_servers::path_of(&id);
        let built =
            crate::metadata::as_metadata(&crate::metadata::MetadataInputs {
                settings: &self.settings,
                mode: &self.mode,
                base,
                ui_locales: Vec::new(),
                grant_types: self.grant_types_supported(),
                details_types: Vec::new(),
                mtls_available: self
                    .settings
                    .value_of("global.https")
                    .as_bool(),
                realm_base: base.strip_suffix(own.as_str()).unwrap_or(base),
            });
        let document = match &self.servers {
            Some(servers) => servers.capabilities_of(&id, built, "oauth"),
            None => built,
        };
        let list = document.get(member)?.as_array()?;
        Some(list.iter().map(|one| s(Some(one))).collect())
    }

    /// The authentication method a client is configured for, where the
    /// document of this authorization server does not offer it: refused
    /// before the credential is read, so that the sentence is about the
    /// server and not about the credential.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn method_not_offered(
        &self,
        base: &str,
        member: &str,
        method: &str,
    ) -> Option<String> {
        let offered = self.capability(base, member)?;
        if method.is_empty() || offered.iter().any(|one| one == method) {
            return None;
        }
        Some(format!(
            "The \"{}\" authorization server advertises {member} {}, and this \
             client is configured for \"{method}\". A client may use any \
             authorization server here, but only in a way that server offers.",
            crate::authorization_servers::current(),
            json!(offered)
        ))
    }

    /// `grant_types_supported` as the default authorization server
    /// advertises it (`asMetadata()`, then `bcp.applyToMetadata()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn grant_types_supported(&self) -> Vec<String> {
        let mut out: Vec<String> = [
            "authorization_code",
            "implicit",
            "refresh_token",
            "client_credentials",
            "password",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ]
        .iter()
        .map(|one| one.to_string())
        .collect();
        if self.offers.get().is_some() {
            out.push(pre_authorized::GRANT.into());
        }
        let not_false = |k: &str| {
            !matches!(
                self.settings.value_of(k),
                sts_core::settings::SettingValue::Bool(false)
            )
        };
        if not_false("oauth2.jwtBearerGrant") {
            out.push("urn:ietf:params:oauth:grant-type:jwt-bearer".into());
        }
        if not_false("oauth2.saml2BearerGrant") {
            out.push("urn:ietf:params:oauth:grant-type:saml2-bearer".into());
        }
        if self.settings.value_of("oauth2.ciba").as_bool() {
            out.push("urn:openid:params:grant-type:ciba".into());
        }
        if self
            .settings
            .value_of("oauth2.deviceAuthorization")
            .as_bool()
        {
            out.push("urn:ietf:params:oauth:grant-type:device_code".into());
        }
        if self.offers_uma() {
            out.push(uma::GRANT.into());
        }
        if self.bcp_mode().enabled {
            // The response types left after the mode drops `token` still
            // name an ID Token from the authorization endpoint, so
            // `implicit` stays (`impliesImplicitGrant()`).
            out.retain(|g| g != "password");
        }
        out
    }

    /// `secretLockout(res, clientId, lockedOut)`: 429 with `Retry-After`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn secret_lockout(
        &self,
        client_id: &str,
        locked: &crate::secret_limit::LimitRefusal,
    ) -> Answer {
        let mut a = self.refusal(
            codes::STS_OAUTH_0284,
            429,
            "invalid_client",
            &crate::secret_limit::lockout_description(
                client_id,
                &locked.detail,
            ),
        );
        a.set("Retry-After", &locked.retry_after_s.to_string());
        a
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn refusal(
        &self,
        code: sts_core::errors::ErrorCode,
        status: u16,
        error: &str,
        description: &str,
    ) -> Answer {
        Answer::refusal(code, status, error, description)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn with_basic_challenge(
        &self,
        mut answer: Answer,
        basic: bool,
    ) -> Answer {
        if basic {
            let realm = self
                .settings
                .value_of("oauth2.basicAuthRealm")
                .as_str()
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            answer
                .set("WWW-Authenticate", &format!("Basic realm=\"{}\"", realm));
        }
        answer
    }

    /// What this request's authorization server signs and seals with.
    // A hot path (an accessor), so it carries no span.
    pub fn algorithms(&self) -> crate::token_algorithms::TokenAlgorithms<'_> {
        crate::token_algorithms::TokenAlgorithms {
            settings: &self.settings,
            mode: &self.mode,
            servers: self.servers.as_ref(),
        }
    }

    /// The token endpoint. A `client_assertion`'s `jti` is claimed in
    /// the shared used-assertion history on arrival, and the claim is
    /// settled by the answer: kept for a 2xx the verifier accepted it for,
    /// released otherwise (`bindToResponse()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn answer(&self, ask: &TokenAsk) -> Answer {
        let Some(used) = self.used.as_ref() else {
            return self.answer_inner(ask).await;
        };
        let folded = crate::js::fold(&crate::js::form_decode(&ask.body));
        let client_id = client_from(&ask.authorization, &folded).client_id;
        let arrival = crate::used_assertions::reserve_for_token(
            used, &folded, &client_id,
        )
        .await;
        let answer = crate::used_assertions::ARRIVAL
            .scope(arrival.clone(), self.answer_inner(ask))
            .await;
        arrival.settle(used, answer.status, 300).await;
        answer
    }

    async fn answer_inner(&self, ask: &TokenAsk) -> Answer {
        let pairs = crate::js::form_decode(&ask.body);
        // `parseBody()`: of a name given twice the last value is read, and
        // `bodyValues()` finds every one of those a grant may repeat.
        let last: Map<String, Json> = pairs
            .iter()
            .map(|(name, value)| (name.clone(), json!(value)))
            .collect();
        let spent = self.spend_presented_code(&last).await;
        let body = match crate::model::check("token", &last, "body") {
            Ok(mut read) => {
                let every = crate::js::fold(&pairs);
                for name in ["audience", "resource", "exchange_semantics"] {
                    if let Some(all @ Json::Array(_)) = every.get(name) {
                        read.insert(name.to_string(), all.clone());
                    }
                }
                read
            }
            Err(r) => {
                let mut a = self.refusal(
                    codes::STS_OAUTH_0196,
                    400,
                    "invalid_request",
                    &r.detail,
                );
                a.set("Cache-Control", "no-store");
                return a;
            }
        };
        let client = client_from(&ask.authorization, &body);
        let grant = s(body.get("grant_type"));
        if !client.assertion.is_empty() && client.client_id.is_empty() {
            return self.refusal(codes::STS_OAUTH_0675, 401, "invalid_client", "The client_assertion names no client: it carries no sub, and the request no client_id (RFC 7523 section 3).");
        }
        if client.assertion.split('.').count() == 3 {
            if let Ok(claims) = crate::js::segment_json(&client.assertion, 1) {
                let named: Vec<String> = [
                    s(claims.get("iss")),
                    s(claims.get("sub")),
                    s(body.get("client_id")),
                ]
                .into_iter()
                .filter(|n| !n.is_empty())
                .collect();
                if named.iter().any(|n| *n != named[0]) {
                    let client_id = s(body.get("client_id"));
                    return self.refusal(codes::STS_OAUTH_0677, 401, "invalid_client", &format!(
                        "The client_assertion names more than one client: iss \"{}\", sub \"{}\"{}. For client authentication each MUST be the client_id (RFC 7523 section 3, OpenID Connect Core section 9).",
                        s(claims.get("iss")), s(claims.get("sub")),
                        if client_id.is_empty() { String::new() } else { format!(", and the request's client_id \"{}\"", client_id) }));
                }
            }
        }
        let registered = self.clients.client_config_of(&client.client_id);
        let known = registered.get("known") == Some(&Json::Bool(true));
        if !client.client_id.is_empty()
            && !self.mode.issues_to_unregistered_applications()
            && !known
        {
            let a = self.refusal(codes::STS_OAUTH_0949, 401, "invalid_client", &format!(
                "The client \"{}\" is not registered in this realm. In product mode this authorization server serves only a client registered ahead of time (the console, /admin-api, RFC 7591, an LDAP add under ou=applications or an OpenID Federation); one that was only seen is not registered.",
                client.client_id.trim()));
            return self.with_basic_challenge(a, client.basic);
        }
        // FAPI (#138): one client, however many ways the request names it.
        let fapi = crate::fapi::Fapi::of(&self.settings);
        let ids = presented_client_ids(&ask.authorization, &body);
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        if let Some(no) = fapi.identifier_refusal(&ids) {
            let a = self.refusal(no.code, 401, no.error, &no.description);
            return self.with_basic_challenge(a, client.basic);
        }
        // OAUTH 2.1 — THE SHAPE OF THE REQUEST, before anything in it is
        // believed: a repeated parameter (sections 3.1 and 3.2; product
        // refuses it too, ASVS 5.0.0 15.3.7) and more than one client
        // authentication method (section 2.4).
        let oauth21 = self.settings.value_of("oauth2.oauth21").as_bool();
        if oauth21 || self.mode.refuses_repeated_token_parameters() {
            if let Some((code, description)) = crate::oauth21::repeated_refusal(
                &crate::oauth21::repeated_names(&ask.body),
                "token request",
            ) {
                return self.refusal(
                    code,
                    400,
                    "invalid_request",
                    &description,
                );
            }
        }
        if oauth21 {
            let bod_secret = body.contains_key("client_secret");
            if let Some((code, description)) =
                crate::oauth21::multiple_methods_refusal(
                    client.basic,
                    bod_secret,
                    !s(body.get("client_assertion")).is_empty(),
                )
            {
                return self.refusal(
                    code,
                    400,
                    "invalid_request",
                    &description,
                );
            }
        }
        // THE SECRET RATE LIMIT'S FIRST HALF (`secretLimitKey()`): a client
        // and address past the limit is answered before its secret is
        // looked at.
        let secret_presented = crate::secret_limit::secret_presented(
            client.basic,
            !s(body.get("client_secret")).is_empty(),
            !client.assertion.is_empty(),
            &registered,
        );
        let secret_key = self.limits.as_ref().and_then(|l| {
            (!client.client_id.is_empty() && secret_presented).then(|| {
                l.secret_key(
                    &sts_core::realm::current_id(),
                    &client.client_id,
                    &ask.address,
                )
            })
        });
        if let (Some(l), Some((what, id))) = (&self.limits, &secret_key) {
            if let Some(locked) = l.blocked(what, &ask.address, id).await {
                return self.secret_lockout(&client.client_id, &locked);
            }
        }
        // THE DPoP PROOF (RFC 9449 section 4.3), verified here against the
        // nonce store and the replay history, the jti reserved across the
        // cluster first.
        let mut dpop_jkt = ask.dpop_jkt.clone();
        let mut dpop_jwk = Json::Null;
        let mut dpop_claims = Json::Null;
        if let Some(header) = ask.dpop.as_deref() {
            let skew = sts_oauth_dpop_skew(&self.dpop);
            let reservation = crate::dpop_reservation::Reservation::reserve(
                self.claims.as_ref(),
                Some(header),
                skew,
            )
            .await;
            // The proof's context is dropped before the reservation is
            // settled, so nothing held across the await is shared.
            let checked = {
                let ctx = crate::dpop_reservation::Reserved {
                    local: self.dpop.as_ref(),
                    reservation: reservation.as_ref(),
                };
                crate::dpop::verify_proof(
                    Some(header),
                    &crate::dpop::ProofRequest {
                        htm: "POST",
                        htu: &ask.htu,
                        access_token: None,
                        expected_jkt: None,
                        now: self.clock.now_s(),
                    },
                    &ctx,
                )
            };
            if let Some(r) = &reservation {
                r.settle(self.claims.as_ref()).await;
            }
            match checked {
                Ok(proof) => {
                    dpop_jkt = proof.jkt;
                    dpop_jwk = proof.jwk;
                    dpop_claims = Json::Object(proof.claims);
                }
                Err(f) if f.need_nonce => {
                    let mut a = self.refusal(
                        f.code,
                        400,
                        "use_dpop_nonce",
                        "Authorization server requires nonce in DPoP proof",
                    );
                    if let Ok(n) = self.dpop.issue_nonce() {
                        a.set("DPoP-Nonce", &n);
                    }
                    return a;
                }
                Err(f) => {
                    return self.refusal(
                        f.code,
                        400,
                        "invalid_dpop_proof",
                        &f.description,
                    );
                }
            }
        }
        let advertised = self
            .capability(&ask.base, "grant_types_supported")
            .filter(|all| !grant.is_empty() && !all.contains(&grant));
        if let Some(advertised) = advertised {
            return self.refusal(codes::STS_OAUTH_0197, 400, "unsupported_grant_type", &format!(
                "The \"{}\" authorization server advertises grant_types_supported {} and this request asks for \"{}\". What its metadata says is what it does.",
                crate::authorization_servers::current(), json!(advertised), grant));
        }
        let audiences = vec![
            format!("{}/oauth2/token", ask.base),
            crate::jwt_access_token::JwtAccessTokens::new(
                self.settings.clone(),
            )
            .issuer_for(&ask.base),
            ask.base.clone(),
        ];
        let presented = Presented {
            client_id: client.client_id.clone(),
            presented_secret: client.client_secret.clone(),
            assertion: client.assertion.clone(),
            assertion_type: client.assertion_type.clone(),
            audiences,
            issuer: ask.base.clone(),
            peer: ask.peer.clone(),
            // `oauth21.strictClientAssertionAudience()`: the issuer as the
            // assertion's SOLE audience in OAuth 2.1 mode, and under FAPI
            // 2.0.
            strict_audience: if oauth21 || fapi.second() {
                crate::jwt_access_token::JwtAccessTokens::new(
                    self.settings.clone(),
                )
                .issuer_for(&ask.base)
            } else {
                String::new()
            },
            ..Presented::default()
        };
        let hints = MethodHints {
            assertion: client.assertion.clone(),
            assertion_type: client.assertion_type.clone(),
            client_secret: client.client_secret.clone(),
            basic: client.basic,
            certificate_self_issued: ask.peer.as_ref().map(|p| p.self_issued),
            ..MethodHints::default()
        };
        // The two hosted public clients are served under a profile that
        // offers no `none`, or their exemption would exempt nothing.
        let method = ClientAuth::method_for(&registered, &hints);
        if !crate::fapi::public_client_exempt(&client.client_id, &method) {
            let member = "token_endpoint_auth_methods_supported";
            if let Some(why) =
                self.method_not_offered(&ask.base, member, &method)
            {
                return self.refusal(
                    codes::STS_OAUTH_0198,
                    400,
                    "invalid_client",
                    &why,
                );
            }
        }
        let q = Question {
            presented: &presented,
            hints: &hints,
            registered: &registered,
        };
        let memo = Verified::default();
        if let Err(r) = bcp::check_client_authentication(
            self.bcp_mode(),
            &self.auth,
            &q,
            &memo,
        )
        .await
        {
            // `countSecretFailure()`: a failure whose increment took the
            // bucket PAST the limit is answered with the lockout.
            if let (Some(l), Some((what, id))) = (&self.limits, &secret_key) {
                if let Some(over) = l.failed(what, &ask.address, id).await {
                    let a = self.secret_lockout(&client.client_id, &over);
                    return self.with_basic_challenge(a, client.basic);
                }
            }
            let a = self.refusal(r.code, r.status, &r.error, &r.description);
            return self.with_basic_challenge(a, client.basic);
        }
        if let Some((code, description)) =
            crate::oauth21::token_client_declaration_refusal(
                oauth21,
                &grant,
                &client.client_id,
                &registered,
                &client.assertion_type,
            )
            .or_else(|| {
                crate::oauth21::assertion_client_refusal(
                    oauth21,
                    &grant,
                    &client.client_id,
                    &registered,
                )
            })
        {
            let a = self.refusal(code, 401, "invalid_client", &description);
            return self.with_basic_challenge(a, client.basic);
        }
        let scope = s(body.get("scope"));
        // NOT counted: the authorization endpoint counted it, or nobody
        // signed in. The grant is what it used, never what it may use.
        let mut seen = json!({
            "kind": "oauth2-client", "counts": false,
            "note": "presented a Token Request",
            "fields": { "oauthGrantTypeObserved": grant },
        });
        if !scope.trim().is_empty() {
            seen["fields"]["oauthScope"] =
                json!(scope.split_whitespace().collect::<Vec<_>>());
        }
        self.saw(&client.client_id, seen).await;
        let resources = match crate::scopes::parse_resource_indicators(
            &values_of(body.get("resource")),
        ) {
            Ok(r) => r,
            Err(e) => {
                return self.refusal(
                    codes::STS_OAUTH_0154,
                    400,
                    "invalid_target",
                    &e,
                )
            }
        };
        {
            let targets = crate::scopes::RegisteredTargets {
                clients: self.clients.as_ref(),
                settings: &self.settings,
            };
            // Not for the token exchange, whose `resource` and `audience`
            // are RFC 8693's targets, resolved and refused by the
            // delegation policy in its branch.
            let strangers = if grant == exchange::GRANT {
                Vec::new()
            } else {
                targets
                    .unregistered(&resources, std::slice::from_ref(&ask.base))
            };
            if !strangers.is_empty() {
                return self.refusal(
                    codes::STS_OAUTH_0951,
                    400,
                    "invalid_target",
                    &format!(
                        "RFC 8707 section 2: the resource {}",
                        crate::scopes::describe_unregistered(&strangers)
                    ),
                );
            }
        }
        if !scope.is_empty() {
            let reserved = crate::scopes::protocol_scopes(
                &self.settings,
                &self.scopes.credential_scopes,
            );
            let found = crate::scopes::audience_scopes(
                self.clients.as_ref(),
                &reserved,
                &scope,
                &client.client_id,
            );
            let refused = crate::scopes::permission_refusal(
                &found,
                &self.settings,
                &self.mode,
                &client.client_id,
                &grant,
            );
            if !refused.is_empty() {
                return self.refusal(
                    codes::STS_OAUTH_0155,
                    400,
                    "invalid_scope",
                    &refused,
                );
            }
            if let Some(r) = self.scopes.refusal(&scope, &client.client_id) {
                return self.refusal(
                    r.code,
                    400,
                    "invalid_scope",
                    &r.description,
                );
            }
        }
        // RFC 9396 section 6: every grant may carry them. A Credential
        // Offer bounds its own, below.
        let details = if grant == pre_authorized::GRANT {
            None
        } else {
            match self
                .rich()
                .parse(body.get("authorization_details"), &client.client_id)
            {
                Ok(details) => details,
                Err((code, why)) => return self.details_refused(code, &why),
            }
        };
        // RFC 9068 section 3, NOT for the token exchange, whose audience is
        // assembled inside its branch; tokenSet()'s plan is its backstop.
        if grant != exchange::GRANT
            && (!scope.is_empty() || !resources.is_empty() || details.is_some())
        {
            let plan = plan_for(
                self.clients.as_ref(),
                &self.settings,
                &self.scopes,
                &ask.base,
                &scope,
                &client.client_id,
                &resources,
                &self.rich().audience_for(&json!(details)),
            );
            if let Some(r) = plan.refusal {
                return self.refusal(r.code, 400, r.error, &r.description);
            }
        }
        let pinned = s(registered.get("token_endpoint_auth_signing_alg"));
        if !pinned.is_empty() && !client.assertion.is_empty() {
            let alg = crate::js::header_member(&client.assertion, "alg");
            if alg != pinned {
                return self.refusal(codes::STS_OAUTH_0570, 401, "invalid_client", &format!(
                    "Client \"{}\" registered token_endpoint_auth_signing_alg \"{}\", and its client_assertion is signed with \"{}\". OIDC Core section 9: an assertion signed with any other algorithm is rejected.",
                    client.client_id, pinned, if alg.is_empty() { "(none)" } else { &alg }));
            }
        }
        let observed =
            bcp::observe_client_authentication(&self.auth, &q, &memo).await;
        // THE SECRET RATE LIMIT'S LAST HALF (`settleSecretSuccess()`): a
        // success clears this client's bucket at this address, the address
        // bucket left alone — and a verified secret past the limit is
        // refused like the failures that spent it.
        if observed.authenticated {
            if let (Some(l), Some((what, id))) = (&self.limits, &secret_key) {
                if let Some(raced) =
                    l.succeeded(what, &ask.address, id, true, true).await
                {
                    return self.secret_lockout(&client.client_id, &raced);
                }
            }
        }
        // FAPI (#138): a confidential client authenticates with mutual TLS or
        // a signed assertion, never a plain secret.
        if let Some(no) =
            fapi.authentication_refusal(&observed.method, &client.client_id)
        {
            let a = self.refusal(no.code, 401, no.error, &no.description);
            return self.with_basic_challenge(a, client.basic);
        }
        let flows = if client.client_id.is_empty() {
            None
        } else {
            self.clients.declared_flows_of(&client.client_id)
        };
        let declared_grants: Option<Vec<String>> = flows
            .as_ref()
            .and_then(|f| f.get("grant_types"))
            .and_then(Json::as_array)
            .map(|l| l.iter().map(|g| s(Some(g))).collect());
        if !client.client_id.is_empty()
            && declared_grants.is_none()
            && self.mode.narrows_undeclared_grants()
            && grant != "authorization_code"
            && grant != "refresh_token"
        {
            return self.refusal(codes::STS_OAUTH_0598, 400, "unauthorized_client", &format!(
                "Client \"{}\" declares no grant_types, so it may use authorization_code and refresh_token alone.", client.client_id));
        }
        if let Some(list) = &declared_grants {
            if !list.contains(&grant) {
                return self.refusal(codes::STS_OAUTH_0598, 400, "unauthorized_client", &format!(
                    "Client \"{}\" declares grant_types {}, and this request is the {} grant (RFC 7591 section 2).",
                    client.client_id, json!(list), grant));
            }
        }
        // FAPI 2.0 section 5.3.2.1 item 13, and section 5.4.1 and Advanced's
        // 8.6: when the client's assertion is dated, and its algorithm,
        // whatever the client registered.
        if !client.assertion.is_empty() {
            let what = "the client assertion";
            let claims = crate::js::segment_json(&client.assertion, 1)
                .unwrap_or_default();
            let now_s = self.clock.now_s();
            if let Some(no) = fapi.future_refusal(&claims, what, now_s) {
                return self.refusal(no.code, 400, no.error, &no.description);
            }
            let alg = crate::js::header_member(&client.assertion, "alg");
            if let Some(no) = fapi.algorithm_refusal(&alg, what) {
                return self.refusal(
                    no.code,
                    401,
                    "invalid_client",
                    &no.description,
                );
            }
        }
        // FAPI (#139): every access token is bound to a key the request
        // showed, asked before any grant is spent.
        let unbound = crate::sender_constraints::fapi_refusal(
            &self.settings,
            &crate::sender_constraints::Proved {
                grant: &grant,
                dpop_jkt: &dpop_jkt,
                certificate: ask.peer.is_some(),
                certificate_verified: ask
                    .peer
                    .as_ref()
                    .is_some_and(|p| p.verified),
                mtls_available: self
                    .settings
                    .value_of("global.https")
                    .as_bool(),
                client_id: &client.client_id,
            },
            &observed.method,
        );
        if let Some(r) = unbound {
            return self.refusal(r.code, 400, r.error, &r.description);
        }
        if let Some((code, description)) =
            crate::oauth21::token_client_authentication_refusal(
                oauth21,
                &grant,
                observed.authenticated,
                &observed.why,
                client.basic
                    || body.contains_key("client_secret")
                    || !client.assertion.is_empty(),
            )
        {
            let a = self.refusal(code, 401, "invalid_client", &description);
            return self.with_basic_challenge(a, client.basic);
        }
        if let Some(r) = crate::mtls::declared_refusal(
            &registered,
            &observed,
            ask.peer.is_some(),
        ) {
            let status = if r.error == "invalid_client" {
                401
            } else {
                400
            };
            return self.refusal(r.code, status, r.error, &r.description);
        }
        // What stands alone where no client is named: an assertion (RFC
        // 7521 section 4.1), and a Credential Offer's code (OpenID4VCI
        // section 6.1). A client that is named is judged.
        let stands_alone = client.client_id.is_empty()
            && [
                crate::assertion_grant::JWT_GRANT,
                crate::assertion_grant::SAML_GRANT,
                pre_authorized::GRANT,
            ]
            .contains(&grant.as_str());
        if self.mode.requires_confidential_client_authentication()
            && !stands_alone
            && !bcp::declared_public(&registered)
            && !observed.authenticated
        {
            tracing::info!("oauth2: product mode refused the token request from \"{}\": {}", if client.client_id.is_empty() { "(unnamed)" } else { &client.client_id }, observed.why);
            let description = format!("This service is in product mode, where an application that registered a token_endpoint_auth_method other than \"none\" must present that credential and it must verify. A client registered token_endpoint_auth_method=\"none\" is public, is allowed, and is held to PKCE instead. {}", observed.why);
            let a = self.refusal(
                observed.code.unwrap_or(codes::STS_OAUTH_0192),
                401,
                "invalid_client",
                &description,
            );
            return self.with_basic_challenge(a, client.basic);
        }
        if self.mode.requires_confidential_client_authentication()
            && bcp::declared_public(&registered)
            && grant == "client_credentials"
        {
            return self.refusal(codes::STS_OAUTH_0552, 400, "unauthorized_client", "This client is PUBLIC (token_endpoint_auth_method=\"none\"), and in product mode a public client may use the authorization code and refresh grants only. RFC 6749 section 4.4 defines the client credentials grant for a client that HAS credentials, and OAuth 2.1 section 4.2 limits it to confidential clients outright; a public client using it would mint a token for anybody who knows the client_id. Register this client with a confidential token_endpoint_auth_method and a credential to use it.");
        }
        let issuing = Issuing {
            ask,
            client: &client,
            body: &body,
            grant: grant.clone(),
            observed_authenticated: observed.authenticated,
            observed_method: observed.method.clone(),
            dpop_jkt,
            x5t: ask
                .peer
                .as_ref()
                .map(|p| crate::mtls::certificate_thumbprint(&p.der))
                .unwrap_or_default(),
            dpop_jwk,
            dpop_claims,
            flows,
            resources: resources.clone(),
            details,
        };
        match grant.as_str() {
            "client_credentials" => {
                self.client_credentials(&issuing, &scope, &resources).await
            }
            "authorization_code" => {
                Box::pin(self.authorization_code(&issuing, spent)).await
            }
            "refresh_token" => Box::pin(self.refresh_grant(&issuing)).await,
            exchange::GRANT => Box::pin(self.token_exchange(&issuing)).await,
            crate::ciba::GRANT_TYPE => self.ciba_grant(&issuing).await,
            crate::device_authorization::GRANT_TYPE => {
                self.device_grant(&issuing).await
            }
            crate::assertion_grant::JWT_GRANT => {
                self.assertion_grant(&issuing, Profile::Jwt, &resources)
                    .await
            }
            crate::assertion_grant::SAML_GRANT => {
                self.assertion_grant(&issuing, Profile::Saml, &resources)
                    .await
            }
            pre_authorized::GRANT => {
                self.pre_authorized_grant(&issuing, &resources).await
            }
            uma::GRANT => Box::pin(self.uma_grant(&issuing)).await,
            "password" if self.passwords.is_some() => {
                self.password_grant(&issuing, &scope, &resources).await
            }
            _ => self.refusal(
                codes::STS_OAUTH_0227,
                400,
                "unsupported_grant_type",
                &format!("grant_type \"{}\" is not supported.", grant),
            ),
        }
    }

    /// THE CLIENT AT `/oauth2/par` (`parRequest()`'s authentication, RFC
    /// 9126 section 2): authenticated as at the token endpoint — RFC 9700
    /// mode's policy, then the observation, and product mode's rule that a
    /// confidential client must authenticate. `(authenticated, method)`,
    /// or the refusal (401).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn authenticate_push(
        &self,
        base: &str,
        authorization: &str,
        body: &Map<String, Json>,
        peer: Option<PeerCertificate>,
    ) -> Result<(bool, String), Answer> {
        let client = client_from(authorization, body);
        let registered = self.clients.client_config_of(&client.client_id);
        // FAPI (#138): one client, however many ways the request names it.
        let fapi = crate::fapi::Fapi::of(&self.settings);
        let ids = presented_client_ids(authorization, body);
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        if let Some(no) = fapi.identifier_refusal(&ids) {
            let a = self.refusal(no.code, 401, no.error, &no.description);
            return Err(self.with_basic_challenge(a, client.basic));
        }
        let issuer = crate::jwt_access_token::JwtAccessTokens::new(
            self.settings.clone(),
        )
        .issuer_for(base);
        let presented = Presented {
            client_id: client.client_id.clone(),
            presented_secret: client.client_secret.clone(),
            assertion: client.assertion.clone(),
            assertion_type: client.assertion_type.clone(),
            audiences: vec![
                issuer.clone(),
                format!("{}/oauth2/token", base),
                format!("{}/oauth2/par", base),
                base.to_string(),
            ],
            issuer: base.to_string(),
            peer: peer.clone(),
            strict_audience: if self
                .settings
                .value_of("oauth2.oauth21")
                .as_bool()
                || crate::fapi::Fapi::of(&self.settings).second()
            {
                issuer.clone()
            } else {
                String::new()
            },
            ..Presented::default()
        };
        let hints = MethodHints {
            assertion: client.assertion.clone(),
            assertion_type: client.assertion_type.clone(),
            client_secret: client.client_secret.clone(),
            basic: client.basic,
            certificate_self_issued: peer.as_ref().map(|p| p.self_issued),
            ..MethodHints::default()
        };
        // As at the token endpoint, the hosted public clients excepted.
        let method = ClientAuth::method_for(&registered, &hints);
        if !crate::fapi::public_client_exempt(&client.client_id, &method) {
            let member = "token_endpoint_auth_methods_supported";
            if let Some(why) = self.method_not_offered(base, member, &method) {
                let code = codes::STS_OAUTH_0421;
                return Err(self.refusal(code, 400, "invalid_client", &why));
            }
        }
        let q = Question {
            presented: &presented,
            hints: &hints,
            registered: &registered,
        };
        let memo = Verified::default();
        if let Err(r) = bcp::check_client_authentication(
            self.bcp_mode(),
            &self.auth,
            &q,
            &memo,
        )
        .await
        {
            let a = self.refusal(r.code, r.status, &r.error, &r.description);
            return Err(self.with_basic_challenge(a, client.basic));
        }
        let observed =
            bcp::observe_client_authentication(&self.auth, &q, &memo).await;
        // FAPI (#138, #140): the methods it allows; a push authenticates its
        // client, this service's own public clients excepted; and the
        // assertion is not from the future.
        if let Some(no) =
            fapi.authentication_refusal(&observed.method, &client.client_id)
        {
            let a = self.refusal(no.code, 401, no.error, &no.description);
            return Err(self.with_basic_challenge(a, client.basic));
        }
        let declared = s(registered.get("token_endpoint_auth_method"));
        let who = &client.client_id;
        if let Some(no) = fapi.push_refusal(
            observed.authenticated
                || crate::fapi::public_client_exempt(who, &declared),
        ) {
            return Err(self.refusal(no.code, 401, no.error, &no.description));
        }
        if !client.assertion.is_empty() {
            let claims = crate::js::segment_json(&client.assertion, 1)
                .unwrap_or_default();
            if let Some(no) = fapi.future_refusal(
                &claims,
                "the client assertion",
                self.clock.now_s(),
            ) {
                return Err(self.refusal(
                    no.code,
                    400,
                    no.error,
                    &no.description,
                ));
            }
        }
        // Nothing is issued here, so the bound tokens wait for the token
        // endpoint.
        if let Some(r) = crate::mtls::declared_refusal(
            &registered,
            &observed,
            peer.is_some(),
        )
        .filter(|r| r.error == "invalid_client")
        {
            return Err(self.refusal(r.code, 401, r.error, &r.description));
        }
        if self.mode.requires_confidential_client_authentication()
            && !bcp::declared_public(&registered)
            && !observed.authenticated
        {
            let a = self.refusal(
                observed.code.unwrap_or(codes::STS_OAUTH_0423),
                401,
                "invalid_client",
                &format!(
                    "This service is in product mode, where an application \
                     that registered a confidential token_endpoint_auth_method \
                     must authenticate — at the pushed authorization request \
                     endpoint as at the token endpoint (RFC 9126 section 2). \
                     A public client may push without one. {}",
                    observed.why
                ),
            );
            return Err(self.with_basic_challenge(a, client.basic));
        }
        Ok((
            observed.authenticated,
            if observed.authenticated {
                observed.method
            } else {
                String::new()
            },
        ))
    }

    /// THE TOKENS OF AN IMPLICIT OR HYBRID RESPONSE
    /// (`issueAuthorizationResponse()`'s `token` and `id_token` branches):
    /// an access token as the token endpoint mints one, recorded in the
    /// register, no refresh token; and the ID Token, with `c_hash`,
    /// `at_hash` and `s_hash`, and the section 5.4 claims where it is the
    /// only thing issued (`response_type=id_token`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn front_channel(
        &self,
        base: &str,
        f: &FrontChannel,
    ) -> Result<FrontTokens, Answer> {
        let set_id = sts_crypto::b64::encode(&sts_crypto::random::or_stop(
            sts_crypto::random::random_bytes(12),
        ));
        let mut out = FrontTokens::default();
        if f.with_access {
            let opts = Mint {
                sub: s(f.user.get("sub")),
                username: s(f.user.get("username")),
                user: f.user.clone(),
                client_id: f.client_id.clone(),
                scope: f.scope.clone(),
                audience: f.resources.clone(),
                resources: f.resources.clone(),
                details: f.details.clone(),
                grant: f.grant.clone(),
                session_id: f.session_id.clone(),
                nobody_signed_in: !f.session_authenticated,
                nonce: f.nonce.clone(),
                auth_time: f.auth_time,
                amr: f.amr.clone(),
                acr: f.acr.clone(),
                claims: f.claims.clone(),
                claims_locales: f.claims_locales.clone(),
                caps: f.caps.clone(),
                with_refresh: false,
                ..Mint::default()
            };
            let plan = plan_for(
                self.clients.as_ref(),
                &self.settings,
                &self.scopes,
                base,
                &f.scope,
                &f.client_id,
                &f.resources,
                &self.rich().audience_for(&f.details),
            );
            if let Some(r) = plan.refusal {
                return Err(self.refusal(r.code, 400, r.error, &r.description));
            }
            // The front channel proves no key, so what it carries is a
            // bearer token.
            let most_s = self
                .rich()
                .token_rules(
                    &f.details,
                    false,
                    &json!({ "acr": f.acr, "amr": f.amr }),
                )
                .map_err(|(code, why)| self.details_refused(code, &why))?;
            // Decided, and recorded, at the authorization endpoint; asked
            // again so that nothing is minted here undecided.
            self.fine_grained(
                &f.details,
                &crate::fine_grained::Asked {
                    stage: "authorize",
                    client: &f.client_id,
                    subject: &opts.username,
                    subject_kind: "user",
                    grant_type: if f.code.is_empty() {
                        "implicit"
                    } else {
                        "authorization_code"
                    },
                    is_dry_run: true,
                },
            )?;
            let opts = Mint { most_s, ..opts };
            let under = IssuedUnder {
                grant: f.grant.clone(),
                session_id: f.session_id.clone(),
                session_authenticated: f.session_authenticated,
                set_id: set_id.clone(),
                grant_id: set_id.clone(),
                ..IssuedUnder::default()
            };
            let (access, payload) = self
                .access_token(base, &opts, &plan.scope, &plan.audiences, &under)
                .await?;
            let expires = js::to_number(&payload["exp"]) as i64
                - js::to_number(&payload["iat"]) as i64;
            out.access_token = access;
            out.expires_in = expires;
            out.scope = plan.scope.clone();
        }
        if f.with_id {
            if let Some(ids) = &self.id_tokens {
                let mut facts = json!({
                    "user": f.user, "client_id": f.client_id,
                    "nonce": f.nonce, "auth_time": f.auth_time,
                    "amr": f.amr, "acr": f.acr,
                    "session_id": f.session_id, "grant": f.grant,
                    "set_id": set_id, "access_token": out.access_token,
                    "code": f.code, "scope": f.scope,
                    "claims_locales": f.claims_locales,
                    "session_authenticated": f.session_authenticated,
                    "device_id": self.device_claim(&Mint {
                        client_id: f.client_id.clone(),
                        username: s(f.user.get("username")),
                        session_id: f.session_id.clone(),
                        grant: f.grant.clone(),
                        ..Mint::default()
                    }),
                });
                if let Some(state) = &f.state {
                    facts["state"] = json!(state);
                }
                if let (Some(r), true) = (&self.requested, f.claims.is_object())
                {
                    let who = s(f.user.get("username"));
                    let of = Some(&f.claims);
                    facts["requested_claims"] =
                        Json::Object(r.answer(of, "id_token", &who, &f.user));
                }
                if f.scope_claims {
                    facts["scope_claims"] =
                        Json::Object(scope_claims_of(&f.user, &f.scope));
                }
                match ids.id_token(base, &facts, &f.caps).await {
                    Some(id) => out.id_token = id,
                    None => {
                        return Err(self.refusal(
                            codes::STS_OAUTH_0169,
                            500,
                            "server_error",
                            "The ID Token could not be issued for this \
                             client: its registered signing algorithm or \
                             subject type cannot be honoured.",
                        ))
                    }
                }
            }
        }
        Ok(out)
    }

    async fn client_credentials(
        &self,
        issuing: &Issuing<'_>,
        scope: &str,
        resources: &[String],
    ) -> Answer {
        let id = if issuing.client.client_id.is_empty() {
            "unknown-client".to_string()
        } else {
            issuing.client.client_id.clone()
        };
        // Recorded as a client rather than a person: these tokens have a
        // subject and are in the token register, so the page of who signed
        // in knows the name as well.
        if let Some(records) = &self.records {
            let proved = if issuing.observed_authenticated {
                let method = match issuing.observed_method.as_str() {
                    "" => "client authentication",
                    method => method,
                };
                format!("its credential ({method}) was verified.")
            } else {
                "no client credential was verified.".to_string()
            };
            records.record_authentication(
                &json!({
                    "presented": id, "protocol": "OAuth 2.0",
                    "method": "client_credentials", "isClient": true,
                    "sub": id, "client_id": issuing.client.client_id,
                    "note": format!("A client authenticating as itself. No \
                        human and no browser is behind this token, and \
                        {proved}"),
                }),
                None,
            );
        }
        let subject = if self.bcp_mode().enabled {
            format!("urn:sts:client:{}", id)
        } else {
            id.clone()
        };
        let protected = crate::scopes::protected_scopes(&self.settings);
        let reserved = crate::scopes::protocol_scopes(
            &self.settings,
            &self.scopes.credential_scopes,
        );
        let audience: Vec<String> = if !resources.is_empty() {
            resources.to_vec()
        } else if issuing.details.is_some() {
            // The details name their own resource.
            Vec::new()
        } else {
            // `clientCredentialsAudience()`: a scope of this service's own,
            // or one naming its resource, says the audience itself.
            let client_id = &issuing.client.client_id;
            let asked: Vec<&str> = scope.split_whitespace().collect();
            let own_server = asked.iter().any(|one| {
                protected.iter().any(|p| p == one)
                    || reserved.iter().any(|r| r == one)
            });
            let named = crate::scopes::audience_scopes(
                self.clients.as_ref(),
                &reserved,
                scope,
                client_id,
            );
            if own_server || !named.audiences.is_empty() {
                Vec::new()
            } else {
                let mut own = self.clients.declared_audiences(client_id);
                if own.is_empty() && !client_id.is_empty() {
                    own.push(client_id.clone());
                }
                own
            }
        };
        let opts = Mint {
            sub: subject,
            client_id: issuing.client.client_id.clone(),
            scope: scope.to_string(),
            audience,
            grant: "client_credentials".into(),
            jkt: issuing.dpop_jkt.clone(),
            with_refresh: false,
            ..Mint::default()
        };
        self.respond(self.issue(issuing, opts).await)
    }

    // -------------------------------------------------------------------
    // RFC 6749 section 4.3, the resource owner password credentials grant
    // (`tokenGrant()`'s `grant === 'password'` branch). RFC 9700 mode,
    // and so product mode, does not advertise it, and the check above
    // refused it before this is reached.
    // -------------------------------------------------------------------

    /// THE PASSWORD IS VERIFIED THROUGH THE CREDENTIAL STORE in every mode
    /// (`credentials.verifyAsync(…, { door: 'ropc' })`), which in
    /// development refuses the reserved password `invalid` and accepts the
    /// rest. Where credentials are verified (`mode.verifiesCredentials()`)
    /// three refusals sit around it, none reachable in development: the
    /// sign-in screen's own shared budget, a person holding a second factor
    /// (the grant has nowhere to carry one), and every refusal the ONE
    /// answer, `invalid_grant`, "Authentication failed for user X.", the
    /// reason left to the log.
    async fn password_grant(
        &self,
        issuing: &Issuing<'_>,
        scope: &str,
        resources: &[String],
    ) -> Answer {
        let Some(checks) = self.passwords.as_ref() else {
            return self.refusal(
                codes::STS_OAUTH_0227,
                400,
                "unsupported_grant_type",
                "grant_type \"password\" is not supported.",
            );
        };
        let username = s(issuing.body.get("username"));
        let password = s(issuing.body.get("password"));
        if username.is_empty() || password.is_empty() {
            return self.refusal(
                codes::STS_OAUTH_0218,
                400,
                "invalid_request",
                "username and password are required.",
            );
        }
        let verifies = self.mode.verifies_credentials();
        let address = issuing.ask.address.as_str();
        if verifies {
            if let Some(limits) = &self.limits {
                if let Some(r) =
                    limits.attempt("sign-in", address, &username).await
                {
                    tracing::warn!(
                        "oauth2: too many password-grant attempts for \"{}\" ({} bucket). Refusing for {}s.",
                        username, r.kind, r.retry_after_s);
                    let mut a = self.refusal(
                        codes::STS_OAUTH_0219,
                        400,
                        "invalid_grant",
                        &r.detail,
                    );
                    a.set("Retry-After", &r.retry_after_s.to_string());
                    return a;
                }
            }
        }
        let checked = match checks.verify(&username, &password).await {
            Ok(checked) => checked,
            Err(e) => return self.not_done(e),
        };
        let verified = match checked {
            Ok(reason) => reason,
            Err((reason, detail)) => {
                tracing::info!(
                    "oauth2: the password grant for \"{}\" was refused ({}): {}",
                    username,
                    reason,
                    detail
                );
                return self.refusal(
                    codes::STS_OAUTH_0220,
                    400,
                    "invalid_grant",
                    &format!("Authentication failed for user {}.", username),
                );
            }
        };
        if verifies {
            let second = checks.second_factor(&username);
            if !second.is_empty() {
                tracing::warn!(
                    "oauth2: the password grant for \"{}\" was refused: that person holds a second factor ({}) and the password grant cannot carry one.",
                    username, second);
                return self.refusal(codes::STS_OAUTH_0221, 400, "invalid_grant", &format!(
                    "Authentication failed for user {}. This account requires a second factor, which the password grant cannot carry; use the authorization code flow, whose sign-in screen asks for it.",
                    username));
            }
            if let Some(limits) = &self.limits {
                limits
                    .succeeded("sign-in", address, &username, false, false)
                    .await;
            }
        }
        // A password grant is an authentication: recorded, and the
        // directory told first, before the subject is asked for. No
        // session is created — the tokens belong to a person and to no
        // session.
        if let Some(records) = &self.records {
            records.record_authentication(
                &json!({
                    "presented": username, "protocol": "OAuth 2.0",
                    "method": "password grant (RFC 6749 section 4.3)",
                    "client_id": issuing.client.client_id,
                    "note": if verified == "verified" {
                        "The password was verified against the stored userPassword. A password grant creates no browser session."
                    } else {
                        "No password is checked here either, except the reserved string \"invalid\". A password grant creates no browser session."
                    },
                }),
                None,
            );
        }
        // `provisionedPerson(username)`: no entry, no subject.
        let user = self.people.user_for(&username);
        if s(user.get("sub")).is_empty() && self.people.has_subject_resolver() {
            return self.refusal(codes::STS_OAUTH_0510, 400, "invalid_grant", &format!(
                "There is no directory entry for {}, so there is no subject to issue a token about; the person has to be provisioned first.",
                username));
        }
        let opts = Mint {
            sub: s(user.get("sub")),
            username: s(user.get("username")),
            user: user.clone(),
            client_id: issuing.client.client_id.clone(),
            scope: if scope.is_empty() {
                "openid".to_string()
            } else {
                scope.to_string()
            },
            audience: resources.to_vec(),
            resources: resources.to_vec(),
            grant: "password".into(),
            jkt: issuing.dpop_jkt.clone(),
            with_refresh: true,
            ..Mint::default()
        };
        self.respond(self.issue(issuing, opts).await)
    }

    /// Rich authorization requests, over this endpoint's own parts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn rich(&self) -> RichAuthorization {
        RichAuthorization {
            settings: self.settings.clone(),
            clients: self.clients.clone(),
            offers: self.offers.clone(),
            servers: self.servers.clone(),
            fine: self.fine.clone(),
        }
    }

    /// Details that are not granted.
    fn details_refused(
        &self,
        code: sts_core::errors::ErrorCode,
        why: &str,
    ) -> Answer {
        self.refusal(code, 400, "invalid_authorization_details", why)
    }

    fn fine_grained(
        &self,
        details: &Json,
        asked: &crate::fine_grained::Asked<'_>,
    ) -> Result<(), Answer> {
        self.rich().fine_grained(details, asked).map_err(|no| {
            let (status, error) = no.at_the_back();
            self.refusal(no.code, status, error, &no.why)
        })
    }

    /// What a code or a refresh token authorized, narrowed to what this
    /// request asks for; the grant's own where it asks for nothing.
    fn details_of(
        &self,
        issuing: &Issuing<'_>,
        granted: Option<&Json>,
        sub: &str,
    ) -> Result<(Json, Json), Answer> {
        let whole = match granted.and_then(Json::as_array) {
            Some(all) => json!(with_identifiers(all.clone(), sub)),
            None => Json::Null,
        };
        let Some(asked) = &issuing.details else {
            return Ok((whole.clone(), whole));
        };
        let some = narrowed(asked, &whole)
            .map_err(|(code, why)| self.details_refused(code, &why))?;
        Ok((json!(some), whole))
    }

    /// The scopes a token carries: the client's declaration narrows what
    /// was asked, and what a Credential Offer names is kept for a wallet
    /// that names no client, whose authorization the offer is.
    fn scopes_of(&self, opts: &Mint) -> String {
        let narrowed = |scope: &str| {
            self.scopes.narrow(scope, &opts.client_id, &opts.grant)
        };
        if opts.offer_scopes.is_empty() || !opts.client_id.is_empty() {
            return narrowed(&opts.scope);
        }
        let offered = |one: &str| opts.offer_scopes.iter().any(|o| o == one);
        let words: Vec<&str> = opts.scope.split_whitespace().collect();
        let rest: Vec<&str> =
            words.iter().copied().filter(|one| !offered(one)).collect();
        let rest = narrowed(&rest.join(" "));
        let kept: Vec<&str> = words
            .into_iter()
            .filter(|one| offered(one) || rest.split(' ').any(|r| r == *one))
            .collect();
        kept.join(" ")
    }

    /// The crypto threads did not do the work: RFC 6749 section 4.1.2.1's
    /// `temporarily_unavailable`, or `server_error` where it failed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn not_done(&self, why: PoolError) -> Answer {
        let (status, error) = if why.is_refusal() {
            (503, "temporarily_unavailable")
        } else {
            (500, "server_error")
        };
        self.refusal(why.code(), status, error, &why.to_string())
    }

    fn respond(&self, built: Result<Json, Answer>) -> Answer {
        match built {
            Ok(payload) => {
                let mut a = Answer::json(payload);
                a.set("Cache-Control", "no-store");
                a
            }
            Err(a) => a,
        }
    }

    // -------------------------------------------------------------------
    // The authorization code grant.
    // -------------------------------------------------------------------

    /// `spendPresentedCode(raw)`: before anything else is read, a code
    /// presented is taken out of the store and claimed across the cluster,
    /// so it can be presented once whatever the request's outcome (#46).
    async fn spend_presented_code(
        &self,
        raw: &Map<String, Json>,
    ) -> Option<Spent> {
        let code = match raw.get("code") {
            Some(Json::String(c)) => c.clone(),
            _ => String::new(),
        };
        if s(raw.get("grant_type")) != "authorization_code"
            || code.is_empty()
            || self.code_redemption_relaxed()
        {
            return None;
        }
        let key =
            sts_crypto::secrets::credential_digest(&code).unwrap_or_default();
        // A SAVEPOINT: a presentation another one won writes nothing. What it
        // wrote stayed in its own write set otherwise, and hid from it the
        // redemption it waits to be answered as a replay of.
        let spent = sts_core::unit::savepoint(async {
            let spent = self.spend_held_code(code, &key).await;
            match &spent.claim {
                Some(Err(_)) => Err(spent),
                _ => Ok(spent),
            }
        });
        Some(match spent.await {
            Ok(spent) | Err(spent) => spent,
        })
    }

    async fn spend_held_code(&self, code: String, key: &str) -> Spent {
        let Some(record) = self.grants.codes.get(key) else {
            return Spent {
                code,
                record: None,
                claim: None,
            };
        };
        // CLAIMED FIRST, AND ONLY THE WINNER WRITES. A loser that took the
        // code's row away before it asked could be stored before the winner,
        // whose own commit then found the row changed and was undone: the
        // code was spent and nobody had anything for it.
        let claim = self
            .claims
            .claim(
                "oauth.code",
                &code,
                &sts_core::realm::current_id(),
                self.code_claim_ttl_ms(&record),
            )
            .await;
        let Ok(won) = &claim else {
            return Spent {
                code,
                record: Some(record),
                claim: Some(claim),
            };
        };
        release_unless_committed(&self.claims, won);
        self.grants.codes.delete(key);
        if !self.grants.redeemed.has(key) {
            self.make_room_for_redemption();
            let expires = js::to_number(&record["expires"]);
            let ttl = ttl_of(&record);
            self.grants.redeemed.set(
                key,
                json!({
                    "when": self.clock.now_ms(), "expires": record["expires"],
                    "forget": expires + ttl, "ttlMs": ttl,
                    "client_id": s(record.get("client_id")),
                    "fingerprint": null, "jtis": null,
                }),
            );
        }
        Spent {
            code,
            record: Some(record),
            claim: Some(claim),
        }
    }

    fn code_redemption_relaxed(&self) -> bool {
        !self.bcp_mode().enabled
            && self
                .settings
                .value_of("oauth2.codeReplayIdempotent")
                .as_bool()
    }

    fn code_claim_ttl_ms(&self, record: &Json) -> f64 {
        let rest = (js::to_number(&record["expires"])
            - self.clock.now_ms() as f64)
            .max(0.0);
        rest + self.settings.value_of("oauth2.clockSkewS").as_int() as f64
            * 1000.0
    }

    /// `cacheRegistry.makeRoom(redeemedCodes, oauth2.redeemedCodeCacheSize)`:
    /// the oldest redemption forgotten at the bound.
    fn make_room_for_redemption(&self) {
        let now = self.clock.now_ms() as f64;
        self.grants
            .redeemed
            .in_realm(&sts_core::realm::current_id())
            .retain(|_, v| js::to_number(&v["forget"]) >= now);
        let cap = self
            .settings
            .value_of("oauth2.redeemedCodeCacheSize")
            .as_int();
        if cap > 0 {
            let keys = self.grants.redeemed.keys();
            let over = keys.len() as i64 - cap + 1;
            for key in keys.iter().take(over.max(0) as usize) {
                self.grants.redeemed.evict(key);
            }
        }
    }

    fn fingerprint(&self, issuing: &Issuing<'_>) -> Json {
        let verifier = s(issuing.body.get("code_verifier"));
        json!({
            "client_id": issuing.client.client_id,
            "redirect_uri": s(issuing.body.get("redirect_uri")),
            "code_verifier": if verifier.is_empty() { String::new() }
                else { sts_crypto::secrets::credential_digest(&verifier).unwrap_or_default() },
            "dpop_jkt": issuing.dpop_jkt,
        })
    }

    fn uptime(&self) -> String {
        let seconds = ((self.clock.now_ms() - started_at_ms()) / 1000).max(0);
        if seconds < 120 {
            format!("{} second(s)", seconds)
        } else if seconds < 7200 {
            format!("{} minute(s)", (seconds as f64 / 60.0).round())
        } else {
            format!("{} hour(s)", (seconds as f64 / 3600.0).round())
        }
    }

    fn revoke(&self, jti: &str, via: &str, act: Act<'_>) {
        let realm = sts_core::realm::current_id();
        let now = self.clock.now_ms();
        self.register.revoke(&realm, jti, via, act, now);
    }

    /// `replayOrRefuseRedemption()`: a code with no record is unknown, or
    /// was presented before; a repeat is refused and what the code bought
    /// revoked (RFC 6749 section 10.5).
    async fn replay_or_refuse(&self, key: &str) -> Answer {
        let now = self.clock.now_ms() as f64;
        let done = self
            .grants
            .redeemed
            .get(key)
            .filter(|d| js::to_number(&d["forget"]) >= now);
        let Some(mut done) = done else {
            return self.refusal(codes::STS_OAUTH_0187, 400, "invalid_grant", &format!(
                "Unknown or already-used authorization code. Nothing is held here under that value and nothing was redeemed under it recently: this service keeps authorization codes in memory only, so a code issued before it was last restarted (it has been up {}) went with them, as did one issued by a different authorization server.",
                self.uptime()));
        };
        let ago = ((now - js::to_number(&done["when"])) / 1000.0)
            .round()
            .max(0.0) as i64;
        let client = s(done.get("client_id"));
        if done.get("jtis").is_none_or(Json::is_null) {
            done["presentedAgainAt"] = json!(now as i64);
            self.grants.redeemed.set(key, done);
            return self.refusal(codes::STS_OAUTH_0789, 400, "invalid_grant", &format!(
                "This authorization code was already presented {} second(s) ago{}, and that Token Request did not redeem it. An authorization code may be presented once, whatever that request's outcome (RFC 6749 section 4.1.2): start a new authorization request.",
                ago, if client.is_empty() { String::new() } else { format!(" for client \"{}\"", client) }));
        }
        let jtis: Vec<String> = done["jtis"]
            .as_array()
            .map(|l| {
                l.iter()
                    .map(|v| s(Some(v)))
                    .filter(|j| !j.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        tracing::warn!(
            "RFC 6749 section 4.1.2, RFC 9700 section 4.5: authorization code presented a second time by client \"{}\", {} second(s) after it was redeemed. Refusing it, and revoking the {} token(s) it bought (RFC 6749 section 10.5).",
            if client.is_empty() { "(none)" } else { &client }, ago, jtis.len());
        let family = s(done.get("family"));
        if !family.is_empty() {
            for jti in self.grants.grant_members_of(&family, "") {
                self.revoke(&jti, "RFC 9700 section 4.5: an authorization code was presented twice", Act::replayed("authorization-code-replay"));
            }
            self.revoke_family(&family, &client).await;
        }
        for jti in &jtis {
            self.revoke(jti, "RFC 9700 section 4.5: an authorization code was presented twice", Act::replayed("authorization-code-replay"));
        }
        self.refusal(codes::STS_OAUTH_0143, 400, "invalid_grant", &format!(
            "RFC 6749 section 4.1.2 and RFC 9700 section 4.5: an authorization code is single use. This one was redeemed {} second(s) ago by client \"{}\". A code presented twice means two holders and this server cannot tell which of them is the client, so the {} token(s) it bought have been revoked as well (RFC 6749 section 10.5). Start a new authorization request.",
            ago, if client.is_empty() { "(none)" } else { &client }, jtis.len()))
    }

    /// `bcp.revokeFamily(familyId, clientId)`: the family claimed as revoked
    /// across the cluster, for as long as a member of it could live.
    /// `stats.revoke(jti, via, how, exp)`: true where the jti was newly
    /// revoked.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn revoke_jti(&self, jti: &str, via: &str, exp: i64) -> bool {
        let _ = exp;
        self.register.revoke(
            &sts_core::realm::current_id(),
            jti,
            via,
            Act::by("user"),
            self.clock.now_ms(),
        )
    }

    /// `bcp.revokeFamily(familyId, clientId)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) async fn revoke_family_by_id(
        &self,
        family: &str,
        client_id: &str,
    ) -> bool {
        self.revoke_family(family, client_id).await
    }

    /// A code this service could not make at random: refused, never made
    /// of anything else.
    fn not_made(
        &self,
        what: &str,
        why: &sts_crypto::error::CryptoError,
    ) -> Answer {
        tracing::error!(
            "{}oauth2: a {} could not be made ({}). Refused.",
            sts_core::log::tag(codes::STS_HTTP_0001),
            what,
            why
        );
        self.refusal(
            codes::STS_HTTP_0001,
            500,
            "server_error",
            "The authorization server could not answer this request.",
        )
    }

    async fn revoke_family(&self, family: &str, client_id: &str) -> bool {
        if family.is_empty() {
            return false;
        }
        let per_client = self
            .clients
            .setting_for(client_id, "oauth2.refreshTokenTtlS")
            .map(|v| js::to_number(&v))
            .unwrap_or(f64::NAN);
        let ttl = self.grants.family_revocation_ttl_ms(per_client);
        match self
            .claims
            .claim(
                "oauth.refresh-family-revoked",
                family,
                &sts_core::realm::current_id(),
                ttl,
            )
            .await
        {
            Ok(_) | Err(sts_cluster::scheduler::ClaimRefused::Held) => true,
            Err(sts_cluster::scheduler::ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}RFC 9700 mode: refresh family {} could not be revoked by id, because the claim store could not be asked ({}). The members this node knows are revoked; one minted on another node at the same moment may not be.",
                    sts_core::log::tag(codes::STS_OAUTH_0518), family, why);
                false
            }
        }
    }

    /// `grant === 'authorization_code'`.
    async fn authorization_code(
        &self,
        issuing: &Issuing<'_>,
        spent: Option<Spent>,
    ) -> Answer {
        let body = issuing.body;
        let code = s(body.get("code"));
        let key =
            sts_crypto::secrets::credential_digest(&code).unwrap_or_default();
        let ours = spent.filter(|sp| sp.code == code);
        let held_claim = ours.as_ref().and_then(|sp| sp.claim.clone());
        let record = match &ours {
            Some(sp) => sp.record.clone(),
            None => self.grants.codes.get(&key),
        };
        if let Some(Err(refused)) = &held_claim {
            return self.refuse_concurrent(&key, refused).await;
        }
        let Some(record) = record else {
            return self.replay_or_refuse(&key).await;
        };
        // THE SIGN-OUT ENDED IT, whichever door that came through and
        // whether or not it saw this code: what the code buys belongs to
        // the session, and would outlive it.
        let session = s(record.get("session_id"));
        if !session.is_empty() {
            if self.sessions.ended(&session) == "ended" {
                self.grants.codes.delete(&key);
                return self.replay_or_refuse(&key).await;
            }
            self.sessions.act_while_live(&session);
        }
        if js::to_number(&record["expires"]) < self.clock.now_ms() as f64 {
            self.grants.codes.delete(&key);
            return self.refusal(
                codes::STS_OAUTH_0199,
                400,
                "invalid_grant",
                "The authorization code has expired.",
            );
        }
        let server = match s(record.get("authorization_server")) {
            a if a.is_empty() => "default".to_string(),
            a => a,
        };
        let here = crate::authorization_servers::current();
        if server != here {
            return self.refusal(codes::STS_OAUTH_0200, 400, "invalid_grant", &format!(
                "This authorization code was issued by the \"{}\" authorization server and is being redeemed at the \"{}\" one. They are separate authorization servers that happen to share a process: they publish different capabilities and a credential does not cross between them. Redeem it at {}/oauth2/token.",
                server, here, crate::authorization_servers::path_of(&server)));
        }
        let asked_redirect = s(body.get("redirect_uri"));
        if !asked_redirect.is_empty()
            && asked_redirect != s(record.get("redirect_uri"))
        {
            return self.refusal(
                codes::STS_OAUTH_0201,
                400,
                "invalid_grant",
                "redirect_uri does not match the authorization request.",
            );
        }
        // bcp.checkTokenRequest(): the code's client, and its redirect_uri.
        let issued_to = s(record.get("client_id"));
        let presented = &issuing.client.client_id;
        if !issued_to.is_empty() && *presented != issued_to {
            return self.refusal(codes::STS_OAUTH_0146, 400, "invalid_grant", &format!(
                "RFC 6749 section 4.1.3 and OIDC Core section 3.1.3.2: this authorization code was issued to client \"{}\" and is being redeemed by {}.",
                issued_to, if presented.is_empty() { "a request that names no client".to_string() } else { format!("\"{}\"", presented) }));
        }
        // RFC 6749 section 4.1.3: redirect_uri is REQUIRED at the token
        // endpoint when it was in the authorization request, in every mode.
        // OAuth 2.1 removed it (section 10.2) — PKCE binds the code — and
        // asks it only of a code minted under the OpenID Connect nonce
        // exemption (`oauth21.tokenRedirectUriRequired()`).
        let required = !self.settings.value_of("oauth2.oauth21").as_bool()
            || js::truthy(record.get("pkce_exempt"));
        if !s(record.get("redirect_uri")).is_empty()
            && asked_redirect.is_empty()
            && required
        {
            return self.refusal(codes::STS_OAUTH_0147, 400, "invalid_grant", "RFC 6749 section 4.1.3: redirect_uri is required in the Token Request when it was present in the authorization request, and must be identical. It is missing.");
        }
        if self.bcp_mode().enabled
            && js::string_of(record.get("code_challenge")).is_empty()
            && !s(body.get("code_verifier")).is_empty()
        {
            return self.refusal(codes::STS_OAUTH_0145, 400, "invalid_grant", "RFC 9700 section 4.8.2: this authorization code was issued without a code_challenge, so a Token Request carrying a code_verifier is rejected. Accepting it is the PKCE downgrade attack — it lets an attacker who stripped code_challenge from the authorization request present any verifier here and be told nothing is wrong.");
        }
        let challenge = s(record.get("code_challenge"));
        if !challenge.is_empty() {
            let verifier = s(body.get("code_verifier"));
            if verifier.is_empty() {
                return self.refusal(
                    codes::STS_OAUTH_0202,
                    400,
                    "invalid_grant",
                    "PKCE was used, so code_verifier is required.",
                );
            }
            let computed = if s(record.get("code_challenge_method")) == "S256" {
                sts_crypto::secrets::credential_digest(&verifier)
                    .unwrap_or_default()
            } else {
                verifier
            };
            // In constant time (#2247): with the `plain` method what is
            // compared is the verifier itself.
            if !sts_crypto::secrets::constant_time_equals(
                computed.as_bytes(),
                challenge.as_bytes(),
            ) {
                return self.refusal(
                    codes::STS_OAUTH_0203,
                    400,
                    "invalid_grant",
                    "The code_verifier does not match the code_challenge.",
                );
            }
        }
        let bound = s(record.get("dpop_jkt"));
        if !bound.is_empty() {
            if issuing.dpop_jkt.is_empty() {
                return self.refusal(codes::STS_OAUTH_0204, 400, "invalid_grant", "The authorization request bound this code to a DPoP key (dpop_jkt), so the Token Request must carry a DPoP proof from that key.");
            }
            if bound != issuing.dpop_jkt {
                return self.refusal(codes::STS_OAUTH_0205, 400, "invalid_grant", &format!(
                    "This authorization code is bound to DPoP key {}, but the proof was signed by {}.", bound, issuing.dpop_jkt));
            }
        }
        // OpenID Connect Key Binding section 2: `c_s256` over this code.
        if let Some((code, why)) = device::bound_key_proof_refusal(
            self.key_binding_on(),
            &s(record.get("scope")),
            &code,
            (!issuing.dpop_jkt.is_empty()).then_some(&issuing.dpop_claims),
        ) {
            return self.refusal(code, 400, "invalid_dpop_proof", &why);
        }
        let granted: Vec<String> = values_of(record.get("resources"));
        let requested = &issuing.resources;
        let narrowed: Vec<String> = requested
            .iter()
            .filter(|r| granted.contains(r))
            .cloned()
            .collect();
        if !requested.is_empty() && narrowed.len() != requested.len() {
            let extra: Vec<String> = requested
                .iter()
                .filter(|r| !granted.contains(r))
                .cloned()
                .collect();
            return self.refusal(codes::STS_OAUTH_0206, 400, "invalid_target", &format!(
                "RFC 8707 section 2.2: a Token Request may narrow the resources the authorization request asked for and may not add to them. This authorization code carries {}, and the request asks additionally for: {}.",
                if granted.is_empty() { "no resource at all".to_string() } else { granted.join(", ") },
                extra.join(", ")));
        }
        let for_resources = if narrowed.is_empty() {
            granted.clone()
        } else {
            narrowed
        };
        // Asked before the code is spent: a request refused for its details
        // has bought nothing.
        let (details, grant_details) = match self.details_of(
            issuing,
            record.get("authorization_details"),
            &s(record["user"].get("sub")),
        ) {
            Ok(both) => both,
            Err(refused) => return refused,
        };
        if ours.is_none() {
            match self
                .claims
                .claim(
                    "oauth.code",
                    &code,
                    &sts_core::realm::current_id(),
                    self.code_claim_ttl_ms(&record),
                )
                .await
            {
                Ok(claim) => release_unless_committed(&self.claims, &claim),
                Err(refused) => {
                    return self.refuse_concurrent(&key, &refused).await
                }
            }
        } else {
            self.grants.codes.delete(&key);
        }
        let user = record.get("user").cloned().unwrap_or(Json::Null);
        let opts = Mint {
            sub: s(user.get("sub")),
            username: s(user.get("username")),
            user: user.clone(),
            client_id: s(record.get("client_id")),
            scope: s(record.get("scope")),
            audience: for_resources.clone(),
            resources: for_resources,
            grant_resources: Some(granted.clone()).filter(|g| !g.is_empty()),
            details,
            grant_details,
            grant: "authorization_code".into(),
            jkt: issuing.dpop_jkt.clone(),
            session_id: s(record.get("session_id")),
            nobody_signed_in: record.get("session_authenticated")
                == Some(&Json::Bool(false)),
            nonce: s(record.get("nonce")),
            auth_time: js::to_number(
                record.get("auth_time").unwrap_or(&Json::Null),
            ),
            amr: record.get("amr").cloned().unwrap_or(Json::Null),
            acr: record.get("acr").cloned().unwrap_or(Json::Null),
            grant_at: js::to_number(
                record.get("granted_at").unwrap_or(&Json::Null),
            ),
            with_refresh: true,
            claims: record
                .get("claims")
                .filter(|c| c.is_object())
                .cloned()
                .unwrap_or(Json::Null),
            claims_locales: locales_of(record.get("claims_locales")),
            ..Mint::default()
        };
        let issued = self.issue(issuing, opts).await;
        self.grants.codes.delete(&key);
        let answer = self.respond(issued.clone());
        if let Ok(payload) = &issued {
            self.remember_redemption(&key, &record, issuing, payload);
            self.grants.note_redeemed(self.bcp_mode().enabled, &record);
        }
        answer
    }

    /// `rememberRedemption()`: the jtis a code bought, so a repeat revokes
    /// them; one presented again while being answered revokes them now.
    fn remember_redemption(
        &self,
        key: &str,
        record: &Json,
        issuing: &Issuing<'_>,
        issued: &Json,
    ) {
        let prior = self.grants.redeemed.get(key);
        let again = prior.as_ref().is_some_and(|p| {
            p.get("presentedAgainAt").is_some_and(|v| !v.is_null())
        });
        if prior.is_none() {
            self.make_room_for_redemption();
        }
        let mut jtis: Vec<String> = Vec::new();
        for name in ["access_token", "refresh_token", "id_token"] {
            let token = s(issued.get(name));
            if token.is_empty() {
                continue;
            }
            let jti = if token.split('.').count() == 5 {
                self.refresh_jti_of(&token)
            } else {
                js::segment_json(&token, 1)
                    .ok()
                    .map(|c| s(c.get("jti")))
                    .unwrap_or_default()
            };
            if !jti.is_empty() {
                jtis.push(jti);
            }
        }
        let family = {
            let token = s(issued.get("refresh_token"));
            self.refresh_claims_of(&token)
                .map(|c| self.grants.family_of_refresh(&c))
                .unwrap_or_default()
        };
        let ttl = ttl_of(record);
        let expires = js::to_number(&record["expires"]);
        let mut row = json!({
            "when": self.clock.now_ms(), "expires": record["expires"],
            "forget": expires + ttl, "ttlMs": ttl,
            "client_id": issuing.client.client_id,
            "fingerprint": self.fingerprint(issuing),
            "jtis": jtis, "family": family,
        });
        if self.code_redemption_relaxed() {
            row["response"] = issued.clone();
        }
        self.grants.redeemed.set(key, row);
        // Once it can be read: until the unit is committed nobody else can.
        let grants = self.grants.clone();
        sts_core::unit::after_commit(move || {
            grants.redeemed_recorded.notify_waiters()
        });
        if again {
            for jti in &jtis {
                self.revoke(jti, "RFC 9700 section 4.5: an authorization code was presented twice", Act::replayed("authorization-code-replay"));
            }
            tracing::warn!("oauth2: an authorization code was presented again while its first presentation was being answered; the tokens that presentation issued are revoked (RFC 6749 section 10.5).");
        }
    }

    /// `refuseConcurrentRedemption()`: another request holds the code's
    /// claim, and this one is answered as its replay once it is recorded.
    async fn refuse_concurrent(
        &self,
        key: &str,
        refused: &sts_cluster::scheduler::ClaimRefused,
    ) -> Answer {
        if let sts_cluster::scheduler::ClaimRefused::Store(why) = refused {
            tracing::error!(
                "{}oauth2: an authorization code could not be spent because the claim store could not be asked ({}); the Token Request is refused and the code is left unspent.",
                sts_core::log::tag(codes::STS_OAUTH_0513), why);
            return self.refusal(codes::STS_OAUTH_0513, 500, "server_error", &format!(
                "This authorization server could not record that the authorization code is being redeemed, so it has not redeemed it. {}",
                if self.code_redemption_relaxed() { "The code has not been spent; retry the Token Request." }
                else { "An authorization code may be presented once, so start a new authorization request." }));
        }
        tracing::warn!("oauth2: an authorization code is being redeemed by another request at the same moment; this one waits for that redemption and is answered as a replay of it.");
        // `awaitRedemptionRecord()`: a bounded wait inside this one
        // request — CONCURRENT_REDEMPTION_WAIT_MS (5 s) in polls of
        // CONCURRENT_REDEMPTION_POLL_MS (50 ms) — not periodic work.
        let recorded = |me: &Self| {
            me.grants
                .redeemed
                .get(key)
                .is_some_and(|d| d.get("jtis").is_some_and(|j| !j.is_null()))
        };
        // Woken by this process's redemption as it is recorded; a redemption
        // on another node arrives through the change log within the same
        // deadline, and is read once it has passed. Waiting BEFORE the
        // record is looked for: one recorded between the two woke nobody.
        let woken = self.grants.redeemed_recorded.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let patience = std::time::Duration::from_millis(5000);
        if !recorded(self)
            && tokio::time::timeout(patience, woken).await.is_err()
        {
            tracing::debug!(
                "oauth2: no redemption was recorded here within the \
                 wait; the record is read once more."
            );
        }
        if !recorded(self) {
            return self.refusal(codes::STS_OAUTH_0512, 400, "invalid_grant", "This authorization code is being redeemed by another Token Request at the same moment, and that redemption had not completed within 5 second(s). An authorization code is single use (RFC 6749 section 4.1.2).");
        }
        self.replay_or_refuse(key).await
    }

    /// `refreshTokenCrypto.claimsOfIssued()`: an encrypted refresh token's
    /// claims, opened with this realm's keys. Its signature is not checked.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refresh_claims_of(&self, token: &str) -> Option<Json> {
        if token.is_empty() {
            return None;
        }
        let opened = crate::refresh_crypto::open(
            token,
            &self.signer.refresh_keys(),
            crate::jwe_policy::of(&self.mode),
        )
        .ok()?;
        js::segment_json(&opened, 1).ok()
    }

    fn refresh_jti_of(&self, token: &str) -> String {
        self.refresh_claims_of(token)
            .map(|c| s(c.get("jti")))
            .unwrap_or_default()
    }

    // -------------------------------------------------------------------
    // The refresh grant.
    // -------------------------------------------------------------------

    /// `refreshedPerson(claims)`: the person a refresh token's subject names
    /// NOW, or nobody — a person deleted, or deleted and re-created, is a
    /// different subject.
    fn refreshed_person(&self, claims: &Json) -> Option<Json> {
        let sub = s(claims.get("sub"));
        let personal = sub.to_ascii_lowercase().starts_with("urn:uuid:");
        if !personal || !self.people.has_subject_resolver() {
            return Some(self.people.user_for(&s(claims.get("username"))));
        }
        let name = self.people.name_for_subject(&sub)?;
        let mut user = self.people.user_for(&name);
        if s(user.get("sub")).is_empty() {
            return None;
        }
        user["sub"] = json!(sub);
        Some(user)
    }

    /// `grant === 'refresh_token'`.
    async fn refresh_grant(&self, issuing: &Issuing<'_>) -> Answer {
        let body = issuing.body;
        let opened = crate::refresh_crypto::open(
            &s(body.get("refresh_token")),
            &self.signer.refresh_keys(),
            crate::jwe_policy::of(&self.mode),
        )
        .map_err(|r| (r.code, r.message.clone()))
        .and_then(|jws| {
            self.signer
                .verify_own(&jws, self.clock.now_s())
                .map_err(|e| (codes::STS_OAUTH_0213, e))
        });
        let claims = match opened {
            Ok(c) => c,
            Err((code, why)) => {
                tracing::error!(
                    "{}the refresh token is not valid: {}",
                    sts_core::log::tag(code),
                    why
                );
                return self.refusal(
                    code,
                    400,
                    "invalid_grant",
                    &format!("The refresh token is not valid: {}", why),
                );
            }
        };
        let jti = s(claims.get("jti"));
        let claim_client = s(claims.get("client_id"));
        let presented = issuing.client.client_id.clone();
        let rotation = crate::sender_constraints::rotation_required(
            &self.settings,
            self.bcp_mode().enabled,
        );
        // bcp.checkRefreshRequest().
        let known = self.grants.refresh_record(&jti);
        let core_refusal = || -> Option<Answer> {
            if !presented.is_empty()
                && !claim_client.is_empty()
                && claim_client != presented
            {
                return Some(self.refusal(codes::STS_OAUTH_0141, 400, "invalid_grant", &format!(
                    "RFC 6749 section 6: this refresh token was issued to client \"{}\" and is being presented by \"{}\". A refresh token may only be used by the client it belongs to.",
                    claim_client, presented)));
            }
            let asked = s(body.get("scope"));
            if !asked.is_empty() {
                let granted = crate::scopes::split(&s(claims.get("scope")));
                let extra: Vec<String> = crate::scopes::split(&asked)
                    .into_iter()
                    .filter(|o| !granted.contains(o))
                    .collect();
                if !extra.is_empty() {
                    let held = s(claims.get("scope"));
                    return Some(self.refusal(codes::STS_OAUTH_0142, 400, "invalid_scope", &format!(
                        "RFC 6749 section 6: a refresh must not request a scope the original grant did not carry (and RFC 9700 section 2.3 restricts a token's privileges to the minimum). {}{}.",
                        if held.is_empty() { "This grant carries no scope, and the request asks for: ".to_string() }
                        else { format!("This grant carries \"{}\" and the request asks additionally for: ", held) },
                        extra.join(", "))));
                }
            }
            None
        };
        if self.bcp_mode().enabled || rotation {
            if let Some(k) = known
                .as_ref()
                .filter(|k| k.get("rotated") == Some(&Json::Bool(true)))
            {
                let family = s(k.get("family"));
                let (members, _) = self.grants.members_of(&family, &jti);
                tracing::warn!(
                    "RFC 9700 section 2.2.2: refresh token {} was already redeemed and has been presented again. Revoking all {} refresh token(s) in family {} — a replayed refresh token means the chain has been copied, and there is no way to tell which holder is the legitimate one.",
                    jti, members.len(), family);
                for m in &members {
                    self.revoke(m, "RFC 9700 section 2.2.2: a replayed refresh token revoked its family", Act::replayed("refresh-token-replay"));
                }
                self.revoke_family(&family, &claim_client).await;
                return self.refusal(codes::STS_OAUTH_0138, 400, "invalid_grant", &format!(
                    "RFC 9700 section 2.2.2: this refresh token was already redeemed. Presenting it again means the chain has been copied, and this server cannot tell the legitimate holder from the attacker — so all {} refresh token(s) descended from the original grant have been revoked. Start a new authorization request.",
                    members.len()));
            }
        }
        if self.bcp_mode().enabled {
            let idle = self
                .clients
                .setting_for(&presented, "oauth2.refreshIdleSeconds")
                .map(|v| js::to_number(&v))
                .unwrap_or(0.0);
            if idle > 0.0 {
                if let Some(family) = known
                    .as_ref()
                    .map(|k| s(k.get("family")))
                    .filter(|f| !f.is_empty())
                    .and_then(|f| self.grants.family(&f))
                {
                    let idle_for = ((self.clock.now_ms() as f64
                        - js::to_number(
                            family.get("lastUsedAt").unwrap_or(&json!(0)),
                        ))
                        / 1000.0)
                        .round();
                    if idle_for > idle {
                        return self.refusal(codes::STS_OAUTH_0139, 400, "invalid_grant", &format!(
                            "RFC 9700 section 2.2.2: this refresh token's grant has been unused for {} seconds and this server expires one after {} (oauth2.refreshIdleSeconds). It is an INACTIVITY timeout rather than the token's own expiry, so a client that refreshes regularly is never affected by it. Start a new authorization request.",
                            idle_for, idle));
                    }
                }
            }
            if presented.is_empty() {
                return self.refusal(codes::STS_OAUTH_0140, 400, "invalid_request", "RFC 6749 section 6: client_id is required on a refresh request, so that this server can check the refresh token is being used by the client it was issued to.");
            }
        }
        if let Some(a) = core_refusal() {
            return a;
        }
        if self.register_revoked(&jti) {
            return self.refusal(
                codes::STS_OAUTH_0214,
                400,
                "invalid_grant",
                "The refresh token was revoked.",
            );
        }
        // THE CONSENT THIS GRANT STOOD ON, ASKED AGAIN (#172), in every
        // mode, against the directory: so it holds on every node, and for a
        // token the withdrawal's own walk never saw. A refusal takes the
        // whole grant with it (RFC 7009 section 2.1).
        let gone = self.consents.as_ref().and_then(|consents| {
            consents.refresh_refusal(
                &s(claims.get("username")),
                &s(claims.get("client_id")),
                &s(claims.get("scope")),
                js::to_number(claims.get("grant_at").unwrap_or(&Json::Null)),
                &s(claims.get("grant_type")),
            )
        });
        if let Some(gone) = gone {
            let via = if gone.code == codes::STS_OAUTH_0615 {
                "the consent it was granted under was withdrawn"
            } else {
                "the consent it was granted under is not recorded"
            };
            let client = s(claims.get("client_id"));
            let family = self.grants.family_of_refresh(&claims);
            for member in self.grants.grant_members_of(&family, &jti) {
                self.revoke(&member, via, Act::by("policy"));
            }
            if !family.is_empty() {
                self.revoke_family(&family, &client).await;
            }
            tracing::info!(
                "{}oauth2: a refresh by \"{}\" for \"{}\" was refused: {} \
                 ({}).",
                sts_core::log::tag(gone.code),
                client,
                s(claims.get("username")),
                via,
                gone.scope
            );
            return self.refusal(
                gone.code,
                400,
                "invalid_grant",
                &gone.description,
            );
        }
        let grant_session = s(claims.get("sid"));
        if !grant_session.is_empty()
            && !crate::scopes::split(&s(claims.get("scope")))
                .iter()
                .any(|w| w == "offline_access")
        {
            let ended = self.sessions.ended(&grant_session);
            if !ended.is_empty() {
                return self.refusal(codes::STS_OAUTH_0568, 400, "invalid_grant", &format!(
                    "This refresh token was granted without offline_access, so it lasts only as long as the sign-on session it came from, and that session has {}. Ask for offline_access with prompt=consent for access while the person is not signed in (OIDC Core section 11).",
                    ended));
            }
            self.sessions.act_while_live(&grant_session);
        }
        let bound_to = s(claims.get("cnf").and_then(|c| c.get("jkt")));
        if !bound_to.is_empty() {
            if issuing.dpop_jkt.is_empty() {
                return self.refusal(codes::STS_OAUTH_0215, 400, "invalid_grant", "This refresh token is bound to a DPoP key, so the Token Request must carry a DPoP proof from that key.");
            }
            if bound_to != issuing.dpop_jkt {
                return self.refusal(codes::STS_OAUTH_0216, 400, "invalid_grant", &format!(
                    "This refresh token is bound to DPoP key {}, but the proof was signed by {}.", bound_to, issuing.dpop_jkt));
            }
        }
        let kb = s(claims.get("kb_jkt"));
        if !kb.is_empty() && issuing.dpop_jkt != kb {
            return self.refusal(codes::STS_OAUTH_0706, 400, "invalid_dpop_proof", &format!(
                "This grant's ID Token is bound to DPoP key {} (bound_key), so a refresh must carry a DPoP proof from that key{}.",
                kb, if issuing.dpop_jkt.is_empty() { String::new() } else { format!(", and this one is from {}", issuing.dpop_jkt) }));
        }
        // RFC 8705 section 3.1 for the long-lived half of the grant, which
        // unbound would mint bound tokens for whoever holds it.
        let binding = crate::mtls::refresh_binding_applies(
            issuing.observed_authenticated,
            &issuing.observed_method,
            &claims,
            &issuing.client.client_id,
        );
        if binding {
            if let Some(r) = crate::mtls::check_binding(
                &claims,
                issuing.ask.peer.as_ref().map(|p| p.der.as_slice()),
                true,
                Some("refresh token"),
            ) {
                return self.refusal(
                    r.code,
                    400,
                    "invalid_grant",
                    &r.description,
                );
            }
        }
        if crate::sender_constraints::refresh_dpop_required(&self.settings) {
            if issuing.dpop_jkt.is_empty() {
                return self.refusal(codes::STS_OAUTH_0524, 400, "invalid_dpop_proof", "this authorization server is configured to accept a refresh token only from the holder of the key it is bound to (RFC 9449 section 5), and this request carried no DPoP proof.");
            }
            if bound_to.is_empty() {
                return self.refusal(codes::STS_OAUTH_0523, 400, "invalid_grant", "this refresh token is not bound to a key. It was issued before oauth2.refreshTokenRequireDpop was turned on, or by a realm that does not have it on, and it is refused rather than bound to the key presenting it now — binding it here would let whoever holds it choose the key. Sign in again to be issued a bound one.");
            }
        }
        if let Some(r) =
            crate::sender_constraints::refresh_mtls_redemption_refusal(
                &self.settings,
                &self.proved(issuing),
                &crate::mtls::bound_thumbprint_of(&claims),
                !binding,
            )
        {
            return self.refusal(r.code, 400, r.error, &r.description);
        }
        let granted_resources = values_of(claims.get("resources"));
        let extra: Vec<String> = issuing
            .resources
            .iter()
            .filter(|r| !granted_resources.contains(r))
            .cloned()
            .collect();
        if !extra.is_empty() {
            return self.refusal(codes::STS_OAUTH_0217, 400, "invalid_target", &format!(
                "RFC 9700 section 2.2.2: a refresh token is bound to the resource servers its grant was authorized for, and this one carries {}. The request asks additionally for: {}. A grant cannot widen itself by being renewed.",
                if granted_resources.is_empty() { "no resource at all".to_string() } else { granted_resources.join(", ") },
                extra.join(", ")));
        }
        // RFC 9396 section 6, one grant later: a refresh may narrow the
        // details its token carries and may not add to them.
        let both = self.details_of(
            issuing,
            claims.get("authorization_details"),
            &s(claims.get("sub")),
        );
        let (details, grant_details) = match both {
            Ok(both) => both,
            Err(refused) => return refused,
        };
        let refresh_resources = if issuing.resources.is_empty() {
            granted_resources.clone()
        } else {
            issuing.resources.clone()
        };
        let Some(user) = self.refreshed_person(&claims) else {
            tracing::info!("oauth2: a refresh for \"{}\" was refused: its subject names nobody in this directory any more — the person was deleted, or deleted and re-created, which is a different subject.", s(claims.get("username")));
            return self.refusal(codes::STS_OAUTH_0511, 400, "invalid_grant", "The person this refresh token was issued for is no longer in this service's directory.");
        };
        // bcp.spendRefreshToken().
        if rotation && !jti.is_empty() {
            let family = known
                .as_ref()
                .map(|k| s(k.get("family")))
                .filter(|f| !f.is_empty())
                .unwrap_or_else(|| s(claims.get(crate::grants::FAMILY_CLAIM)));
            if !family.is_empty() {
                match self
                    .claims
                    .is_claimed(
                        "oauth.refresh-family-revoked",
                        &family,
                        &sts_core::realm::current_id(),
                    )
                    .await
                {
                    Err(why) => {
                        tracing::error!("{}RFC 9700 mode: whether refresh family {} was revoked could not be asked: {}. The refresh is refused.", sts_core::log::tag(codes::STS_OAUTH_0518), family, why);
                        return self.refusal(codes::STS_OAUTH_0518, 500, "server_error", "This authorization server could not record that the refresh token is being redeemed, so it has not redeemed it. The token has not been spent; retry.");
                    }
                    Ok(true) => {
                        tracing::warn!("RFC 9700 section 2.2.2: refresh token {} belongs to family {}, which a replay has already revoked. Refused, and revoked itself.", jti, family);
                        let (members, _) =
                            self.grants.members_of(&family, &jti);
                        for m in &members {
                            self.revoke(m, "RFC 9700 section 2.2.2: a replayed refresh token revoked its family", Act::replayed("refresh-token-replay"));
                        }
                        return self.refusal(codes::STS_OAUTH_0517, 400, "invalid_grant", "RFC 9700 section 2.2.2: this refresh token descends from a grant whose refresh chain was revoked after a refresh token in it was presented twice. Start a new authorization request.");
                    }
                    Ok(false) => {}
                }
            }
            let exp_ms = js::to_number(&claims["exp"]) * 1000.0;
            let skew = self.settings.value_of("oauth2.clockSkewS").as_int()
                as f64
                * 1000.0;
            let ttl = if exp_ms.is_finite() {
                (exp_ms - self.clock.now_ms() as f64).max(0.0)
            } else {
                3600.0 * 1000.0
            } + skew;
            match self
                .claims
                .claim(
                    "oauth.refresh",
                    &jti,
                    &sts_core::realm::current_id(),
                    ttl,
                )
                .await
            {
                Ok(claim) => release_unless_committed(&self.claims, &claim),
                Err(sts_cluster::scheduler::ClaimRefused::Held) => {
                    let (members, _) = self.grants.members_of(&family, &jti);
                    tracing::warn!("RFC 9700 section 2.2.2: refresh token {} was redeemed by another request at the same moment, on this node or another. Revoking family {} by id and the {} member(s) known here — a refresh token redeemed twice means the chain has been copied.", jti, if family.is_empty() { "(unknown)" } else { &family }, members.len());
                    for m in &members {
                        self.revoke(m, "RFC 9700 section 2.2.2: a replayed refresh token revoked its family", Act::replayed("refresh-token-replay"));
                    }
                    self.revoke_family(&family, &claim_client).await;
                    return self.refusal(codes::STS_OAUTH_0516, 400, "invalid_grant", "RFC 9700 section 2.2.2: this refresh token was already redeemed. Presenting it again means the chain has been copied, and this server cannot tell the legitimate holder from the attacker — so the refresh tokens descended from the original grant have been revoked. Start a new authorization request.");
                }
                Err(sts_cluster::scheduler::ClaimRefused::Store(why)) => {
                    tracing::error!("{}RFC 9700 mode: refresh token {} could not be spent, because the claim store could not be asked ({}). Refused.", sts_core::log::tag(codes::STS_OAUTH_0518), jti, why);
                    return self.refusal(codes::STS_OAUTH_0518, 500, "server_error", "This authorization server could not record that the refresh token is being redeemed, so it has not redeemed it. The token has not been spent; retry.");
                }
            }
        }
        let asked_scope = s(body.get("scope"));
        let opts = Mint {
            parent_refresh_jti: jti.clone(),
            parent_refresh_family: s(claims.get(crate::grants::FAMILY_CLAIM)),
            sub: s(user.get("sub")),
            username: s(user.get("username")),
            user: user.clone(),
            client_id: claim_client.clone(),
            scope: if asked_scope.is_empty() {
                s(claims.get("scope"))
            } else {
                asked_scope
            },
            grant_scope: Some(s(claims.get("scope"))),
            audience: refresh_resources.clone(),
            resources: refresh_resources,
            grant_resources: Some(granted_resources),
            details,
            grant_details,
            chain_iat: js::to_number(
                claims.get("chain_iat").unwrap_or(&Json::Null),
            ),
            jkt: if bound_to.is_empty() {
                issuing.dpop_jkt.clone()
            } else {
                bound_to
            },
            kb_jkt: kb,
            session_id: if grant_session.is_empty() {
                self.session_of_jti(&jti)
            } else {
                grant_session
            },
            nobody_signed_in: !self.session_authenticated_of_jti(&jti),
            auth_time: js::to_number(
                claims.get("auth_time").unwrap_or(&Json::Null),
            ),
            amr: claims
                .get("amr")
                .filter(|a| a.is_array())
                .cloned()
                .unwrap_or(Json::Null),
            acr: claims
                .get("acr")
                .cloned()
                .filter(|a| !s(Some(a)).is_empty())
                .unwrap_or(Json::Null),
            grant: "refresh_token".into(),
            grant_at: js::to_number(
                claims.get("grant_at").unwrap_or(&Json::Null),
            ),
            origin_grant: s(claims.get("grant_type")),
            with_refresh: true,
            claims: claims
                .get("claims")
                .filter(|c| c.is_object())
                .cloned()
                .unwrap_or(Json::Null),
            claims_locales: locales_of(claims.get("claims_locales")),
            ..Mint::default()
        };
        let refreshed = self.issue(issuing, opts).await;
        if refreshed.is_ok() && rotation {
            self.grants.note_refresh_rotated(
                rotation,
                &jti,
                self.clock.now_ms() as f64,
            );
            self.revoke(
                &jti,
                "RFC 9700 section 2.2.2: rotated on use",
                Act::superseded(),
            );
        }
        // A refresh is the person still using the grant: one that signs in
        // once and refreshes for months is no dormant account.
        let person = s(claims.get("username"));
        if let Some(records) = self
            .records
            .as_ref()
            .filter(|_| refreshed.is_ok() && !person.is_empty())
        {
            records.note_activity(&person, &s(claims.get("sub")));
        }
        self.respond(refreshed)
    }

    fn register_revoked(&self, jti: &str) -> bool {
        self.register.is_revoked(jti)
    }

    /// `stats.sessionIdOfJti(jti)`.
    fn session_of_jti(&self, jti: &str) -> String {
        self.register
            .get(&sts_core::realm::current_id(), jti)
            .map(|r| s(r.get("sessionId")))
            .unwrap_or_default()
    }

    /// `stats.sessionAuthenticatedOfJti(jti)`.
    fn session_authenticated_of_jti(&self, jti: &str) -> bool {
        self.register
            .get(&sts_core::realm::current_id(), jti)
            .is_none_or(|r| {
                r.get("sessionAuthenticated") != Some(&Json::Bool(false))
            })
    }

    // -------------------------------------------------------------------
    // issue() and tokenSet().
    // -------------------------------------------------------------------

    /// `issue(opts)`: a refresh token only where the client declared the
    /// grant, the admin console's tokens only DPoP-bound, then
    /// `tokenSet()`.
    async fn issue(
        &self,
        issuing: &Issuing<'_>,
        mut opts: Mint,
    ) -> Result<Json, Answer> {
        self.admitted(issuing, &mut opts).map_err(|refused| {
            let code = refused.token_code;
            self.refusal(code, 400, refused.token_error, &refused.why)
        })?;
        self.issue_admitted(issuing, opts).await
    }

    /// Whether the issuance policy lets this grant's tokens be issued, with
    /// what it is asked about settled first. What conditional access holds
    /// them to is kept in `opts`, for whoever issues them.
    fn admitted(
        &self,
        issuing: &Issuing<'_>,
        opts: &mut Mint,
    ) -> Result<(), crate::issuance::Refused> {
        let declared = issuing
            .flows
            .as_ref()
            .and_then(|f| f.get("grant_types"))
            .and_then(Json::as_array)
            .map(|l| l.iter().map(|v| s(Some(v))).collect::<Vec<_>>());
        if opts.with_refresh {
            if let Some(list) = &declared {
                if !list.iter().any(|g| g == "refresh_token") {
                    tracing::info!(
                        "{}oauth2: \"{}\" declares no refresh_token grant, so the {} grant is answered with no refresh token.",
                        sts_core::log::tag(codes::STS_OAUTH_0600), issuing.client.client_id, issuing.grant);
                    opts.with_refresh = false;
                }
            }
        }
        // Before the policy is asked: a role may be held by an
        // authenticated application alone.
        opts.client_authenticated = issuing.observed_authenticated;
        opts.device = self.device_of(issuing, opts, "");
        let subject = opts.issuance_subject();
        opts.caps = crate::issuance::check_tokens(
            self.issuance.as_ref(),
            &crate::issuance::Question {
                kind: crate::issuance::Kind::AccessToken,
                application: &opts.client_id,
                subject: &subject,
                scope: &opts.scope,
                grant: &opts.grant,
                act: &opts.act,
                session_id: if opts.decided_on_session.is_empty() {
                    &opts.session_id
                } else {
                    &opts.decided_on_session
                },
                device: &opts.device,
            },
            opts.with_refresh,
        )?;
        Ok(())
    }

    /// What `issue()` does once the policy has permitted it.
    async fn issue_admitted(
        &self,
        issuing: &Issuing<'_>,
        mut opts: Mint,
    ) -> Result<Json, Answer> {
        if let Some(r) =
            crate::sender_constraints::public_client_issuance_refusal(
                &opts.client_id,
                &issuing.observed_method,
                &issuing.dpop_jkt,
                &issuing.grant,
            )
        {
            return Err(self.refusal(
                r.code,
                if r.error == "invalid_client" {
                    401
                } else {
                    400
                },
                r.error,
                &r.description,
            ));
        }
        let proved = self.proved(issuing);
        if let Some(r) =
            crate::sender_constraints::access_token_issuance_refusal(
                &self.settings,
                &proved,
            )
        {
            return Err(self.refusal(r.code, 400, r.error, &r.description));
        }
        if opts.with_refresh
            && crate::sender_constraints::refresh_dpop_required(&self.settings)
            && issuing.dpop_jkt.is_empty()
        {
            return Err(self.refusal(codes::STS_OAUTH_0521, 400, "invalid_dpop_proof", &format!(
                "this authorization server is configured to issue refresh tokens only to a request that proves possession of a key (RFC 9449 section 5), and the {} request carried no DPoP proof. Send a DPoP header, or ask for a grant that mints no refresh token.",
                if issuing.grant.is_empty() { "token" } else { &issuing.grant })));
        }
        if opts.with_refresh {
            if let Some(r) =
                crate::sender_constraints::refresh_mtls_issuance_refusal(
                    &self.settings,
                    &proved,
                )
            {
                let status = if r.error == "invalid_client" {
                    401
                } else {
                    400
                };
                return Err(self.refusal(
                    r.code,
                    status,
                    r.error,
                    &r.description,
                ));
            }
        }
        opts.x5t = issuing.x5t.clone();
        // A direct grant's details are the ones it asks for; a code's and a
        // refresh token's were narrowed out of the grant already.
        if opts.details.is_null() {
            if let Some(asked) = &issuing.details {
                opts.details =
                    json!(with_identifiers(asked.clone(), &opts.sub));
            }
        }
        self.token_set(&issuing.ask.base, &opts, issuing).await
    }

    /// The keys this request proved, for the realm's sender constraints.
    fn proved<'a>(
        &self,
        issuing: &'a Issuing<'_>,
    ) -> crate::sender_constraints::Proved<'a> {
        let peer = issuing.ask.peer.as_ref();
        crate::sender_constraints::Proved {
            grant: &issuing.grant,
            dpop_jkt: &issuing.dpop_jkt,
            certificate: peer.is_some(),
            certificate_verified: peer.is_some_and(|p| p.verified),
            mtls_available: self.settings.value_of("global.https").as_bool(),
            client_id: &issuing.client.client_id,
        }
    }

    /// `adminApiBindingRefusal()` over a token's audiences (#1050).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn admin_api_refusal(
        &self,
        client_id: &str,
        audiences: &[String],
        base: &str,
        at_token_endpoint: bool,
    ) -> Option<crate::jwt_access_token::Refusal> {
        let targets = crate::scopes::RegisteredTargets {
            clients: self.clients.as_ref(),
            settings: &self.settings,
        };
        let target = audiences
            .iter()
            .find(|one| targets.names_management_api(one, base))?;
        crate::mtls::admin_api_refusal(
            client_id,
            &self.clients.client_config_of(client_id),
            target,
            at_token_endpoint,
        )
    }

    /// `tokenSet()`: the access token, the refresh token, the ID Token.
    async fn token_set(
        &self,
        base: &str,
        opts: &Mint,
        issuing: &Issuing<'_>,
    ) -> Result<Json, Answer> {
        let set_id = sts_crypto::b64::encode(&sts_crypto::random::or_stop(
            sts_crypto::random::random_bytes(12),
        ));
        let mut scope = self.scopes_of(opts);
        let key_binding = !matches!(
            self.settings.value_of("oauth2.keyBinding"),
            sts_core::settings::SettingValue::Bool(false)
        );
        if !key_binding && scope.split_whitespace().any(|w| w == "bound_key") {
            scope = scope
                .split_whitespace()
                .filter(|w| *w != "bound_key")
                .collect::<Vec<_>>()
                .join(" ");
        }
        // A GATED PERMISSION GOES WITH THE SUBJECT'S ROLES (#302, #303),
        // here because every grant mints through this function. A client's
        // own token is asked about the client, and there for every
        // application permission too (#551).
        let subject = opts.issuance_subject();
        if self.gated.asks_for(&scope, &subject) {
            let narrowed = self.gated.narrow(
                &scope,
                &subject,
                &opts.client_id,
                &opts.grant,
                opts.selection_session(),
            );
            if narrowed.get("emptied") == Some(&Json::Bool(true)) {
                return Err(self.refusal(
                    codes::STS_ADMIN_0822,
                    400,
                    "invalid_scope",
                    &s(narrowed.get("why")),
                ));
            }
            scope = s(narrowed.get("scope"));
        }
        let rich = self.rich();
        let plan = plan_for(
            self.clients.as_ref(),
            &self.settings,
            &self.scopes,
            base,
            &scope,
            &opts.client_id,
            &opts.audience,
            &rich.audience_for(&opts.details),
        );
        if let Some(r) = plan.refusal {
            return Err(self.refusal(r.code, 400, r.error, &r.description));
        }
        let life = rich
            .token_rules(
                &opts.details,
                !opts.jkt.is_empty() || !opts.x5t.is_empty(),
                &json!({ "acr": opts.acr, "amr": opts.amr }),
            )
            .map_err(|(code, why)| self.details_refused(code, &why))?;
        // EVERY GRANT THAT YIELDS DETAILS MINTS THROUGH HERE, so a refresh
        // is decided against the policy of today.
        self.fine_grained(
            &opts.details,
            &crate::fine_grained::Asked {
                stage: match opts.grant.as_str() {
                    "refresh_token" => "refresh",
                    "token exchange" => "exchange",
                    _ => "token",
                },
                client: &opts.client_id,
                subject: &subject.name,
                subject_kind: if subject.application {
                    "application"
                } else {
                    "user"
                },
                grant_type: &opts.grant,
                is_dry_run: false,
            },
        )?;
        // The grant's own cap, where something outside named one.
        let life = match (life, opts.most_s) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        // What the refresh token remembers is what was GRANTED: the scope as
        // it was narrowed, and the audience the scope named, so a scope
        // taken away later cannot readdress the next token to this
        // service's own resource server.
        let resources = if opts.audience.is_empty() && opts.resources.is_empty()
        {
            plan.derived.clone()
        } else {
            opts.resources.clone()
        };
        let opts = &Mint {
            scope: scope.clone(),
            resources,
            most_s: [life, opts.cap_s.map(|cap| cap as f64)]
                .into_iter()
                .flatten()
                .reduce(f64::min),
            ..opts.clone()
        };
        if opts.x5t.is_empty() {
            if let Some(r) = self.admin_api_refusal(
                &opts.client_id,
                &plan.audiences,
                base,
                true,
            ) {
                return Err(self.refusal(r.code, 400, r.error, &r.description));
            }
        }
        let refresh_jti = if opts.with_refresh {
            sts_crypto::b64::encode(&sts_crypto::random::or_stop(
                sts_crypto::random::random_bytes(16),
            ))
        } else {
            String::new()
        };
        let family = if refresh_jti.is_empty() {
            String::new()
        } else {
            self.grants.family_for_issuance(
                &refresh_jti,
                &opts.parent_refresh_jti,
                &opts.parent_refresh_family,
            )
        };
        let under = IssuedUnder {
            grant: opts.grant.clone(),
            session_id: opts.session_id.clone(),
            session_authenticated: !opts.nobody_signed_in,
            set_id: set_id.clone(),
            grant_id: if family.is_empty() {
                set_id.clone()
            } else {
                family.clone()
            },
            grant_refresh: !family.is_empty(),
            cert_spki: issuing
                .ask
                .peer
                .as_ref()
                .map(|p| crate::mtls::certificate_key_thumbprint(&p.der))
                .unwrap_or_default(),
            origin_grant: if opts.grant == "refresh_token" {
                opts.origin_grant.clone()
            } else {
                String::new()
            },
            ..IssuedUnder::default()
        };
        let (access, payload) = self
            .access_token(base, opts, &plan.scope, &plan.audiences, &under)
            .await?;
        let expires = js::to_number(&payload["exp"]) as i64
            - js::to_number(&payload["iat"]) as i64;
        let mut body = Map::new();
        body.insert("access_token".into(), json!(access));
        body.insert(
            "token_type".into(),
            json!(if opts.jkt.is_empty() {
                "Bearer"
            } else {
                "DPoP"
            }),
        );
        body.insert("expires_in".into(), json!(expires));
        if !plan.scope.is_empty() {
            body.insert("scope".into(), json!(plan.scope));
        }
        if opts.details.is_array() {
            body.insert("authorization_details".into(), opts.details.clone());
        }
        if opts.with_refresh {
            let refresh = self
                .refresh_token(
                    base,
                    opts,
                    &refresh_jti,
                    &family,
                    &payload,
                    &under,
                    issuing,
                )
                .await?;
            body.insert("refresh_token".into(), json!(refresh));
        }
        let (secret, device) = self.device_secret_for(opts, issuing).await;
        if !secret.is_empty() {
            body.insert("device_secret".into(), json!(secret));
        }
        let opts = &Mint {
            device,
            ..opts.clone()
        };
        let exchange_without_openid = opts.id_token_follows_issued
            && !plan.scope.split_whitespace().any(|w| w == "openid");
        if scope.split_whitespace().any(|w| w == "openid")
            && !exchange_without_openid
        {
            if let Some(ids) = &self.id_tokens {
                // `opts.sub` only where the grant named a subject of its
                // own (a token exchange's): Node's code and refresh grants
                // pass none, so `idToken()` derives the CLIENT'S subject —
                // pairwise or ephemeral — from the person's.
                let own_sub = if opts.sub != s(opts.user.get("sub")) {
                    json!(opts.sub)
                } else {
                    Json::Null
                };
                let issuing_facts = json!({
                    "user": opts.user, "client_id": opts.client_id,
                    "nonce": opts.nonce, "auth_time": opts.auth_time,
                    "amr": opts.amr, "acr": opts.acr,
                    "session_id": opts.session_id, "grant": opts.grant,
                    "origin_grant": opts.origin_grant,
                    "set_id": set_id, "access_token": access, "scope": scope,
                    "session_authenticated": under.session_authenticated,
                    "grant_id": under.grant_id,
                    "grant_refresh": under.grant_refresh,
                    "sub": own_sub,
                    "requested_claims": self.id_token_requested(opts),
                    "ciba_auth_req_id": opts.ciba_auth_req_id,
                    "refresh_token": body.get("refresh_token"),
                    "device_secret": secret,
                    "device_id": self.device_claim(opts),
                    "claims_locales": opts.claims_locales,
                    "bound_jwk": if self.binds_a_key(&scope) {
                        issuing.dpop_jwk.clone()
                    } else {
                        Json::Null
                    },
                });
                let held = ids.id_token(base, &issuing_facts, &opts.caps);
                if let Some(id) = held.await {
                    body.insert("id_token".into(), json!(id));
                }
            }
        }
        Ok(Json::Object(body))
    }

    /// Whether an ID Token of this scope names the key the request proved.
    fn binds_a_key(&self, scope: &str) -> bool {
        self.key_binding_on()
            && scope.split_whitespace().any(|one| one == "bound_key")
    }

    /// The claims the `id_token` member of the claims request names, for
    /// the ID Token (`idToken()`'s last layer).
    fn id_token_requested(&self, opts: &Mint) -> Json {
        match (&self.requested, opts.claims.is_object()) {
            (Some(r), true) => Json::Object(r.answer(
                Some(&opts.claims),
                "id_token",
                &opts.username,
                &opts.user,
            )),
            _ => Json::Null,
        }
    }

    /// `refreshTokenPlan()` + `refreshTokenNoted()`: the signed refresh
    /// token, sealed to the realm (`refresh_token_crypto.seal()`).
    #[allow(clippy::too_many_arguments)]
    async fn refresh_token(
        &self,
        base: &str,
        opts: &Mint,
        jti: &str,
        family: &str,
        access: &Json,
        under: &IssuedUnder,
        issuing: &Issuing<'_>,
    ) -> Result<String, Answer> {
        let iat = self.clock.now_s();
        let chain_iat = if opts.chain_iat > 0.0 {
            opts.chain_iat as i64
        } else {
            iat
        };
        let exp =
            self.refresh_expiry(&opts.client_id, iat, chain_iat, &opts.caps);
        let mut p = Map::new();
        p.insert(
            "iss".into(),
            json!(crate::jwt_access_token::JwtAccessTokens::new(
                self.settings.clone()
            )
            .issuer_for(base)),
        );
        p.insert("sub".into(), json!(opts.sub));
        p.insert("aud".into(), json!(base));
        p.insert("client_id".into(), json!(opts.client_id));
        p.insert(
            "scope".into(),
            json!(opts
                .grant_scope
                .clone()
                .unwrap_or_else(|| opts.scope.clone())),
        );
        p.insert("typ".into(), json!("Refresh"));
        p.insert("jti".into(), json!(jti));
        p.insert("username".into(), json!(opts.username));
        let resources = opts
            .grant_resources
            .clone()
            .unwrap_or_else(|| opts.resources.clone());
        if !resources.is_empty() {
            p.insert("resources".into(), json!(resources));
        }
        // The whole grant's, which a later refresh may narrow again.
        let details = if opts.grant_details.is_null() {
            &opts.details
        } else {
            &opts.grant_details
        };
        if details.is_array() {
            p.insert("authorization_details".into(), details.clone());
        }
        // The claims request, so a refreshed access token still carries it.
        if opts.claims.is_object() {
            p.insert("claims".into(), opts.claims.clone());
        }
        if opts.claims_locales.is_array() {
            p.insert("claims_locales".into(), opts.claims_locales.clone());
        }
        p.insert("iat".into(), json!(iat));
        p.insert("nbf".into(), json!(iat));
        p.insert("chain_iat".into(), json!(chain_iat));
        p.insert("exp".into(), json!(exp));
        let dpop_bound_refresh = !opts.jkt.is_empty()
            && (!issuing.observed_authenticated
                || crate::sender_constraints::refresh_dpop_required(
                    &self.settings,
                ));
        let refresh_jkt = if dpop_bound_refresh { &opts.jkt } else { "" };
        if let Some(cnf) = crate::mtls::confirmation_for(refresh_jkt, &opts.x5t)
        {
            p.insert("cnf".into(), cnf);
        }
        if opts.auth_time > 0.0 {
            p.insert("auth_time".into(), json!(opts.auth_time as i64));
        }
        if opts.amr.is_array() {
            p.insert("amr".into(), opts.amr.clone());
        }
        if !s(Some(&opts.acr)).is_empty() {
            p.insert("acr".into(), opts.acr.clone());
        }
        if !opts.session_id.is_empty() {
            p.insert("sid".into(), json!(opts.session_id));
        }
        p.insert(
            "grant_at".into(),
            json!(if opts.grant_at > 0.0 {
                opts.grant_at as i64
            } else {
                self.clock.now_ms()
            }),
        );
        let grant_type = if opts.origin_grant.is_empty() {
            opts.grant.clone()
        } else {
            opts.origin_grant.clone()
        };
        if !grant_type.is_empty() {
            p.insert("grant_type".into(), json!(grant_type));
        }
        // The key a bound ID Token names, apart from `cnf`: a confidential
        // client's refresh token is not bound to one (RFC 9449 section 5),
        // and its ID Token must stay with ONE key.
        let bound = match opts.kb_jkt.as_str() {
            "" if self.binds_a_key(&opts.scope) => &issuing.dpop_jkt,
            held => held,
        };
        if !bound.is_empty() {
            p.insert("kb_jkt".into(), json!(bound));
        }
        p.insert(crate::grants::FAMILY_CLAIM.into(), json!(family));
        let signed = self
            .signer
            .sign(&p, "JWT", &self.algorithms().refresh())
            .await
            .map_err(|e| {
                tracing::error!(
                    "{}the refresh token could not be signed: {}",
                    sts_core::log::tag(codes::STS_OAUTH_0184),
                    e
                );
                self.refusal(codes::STS_OAUTH_0184, 500, "server_error", &e)
            })?;
        let (alg, enc) = self.algorithms().refresh_encryption();
        let sealed = crate::refresh_crypto::seal(
            &signed,
            &self.signer.refresh_keys(),
            &alg,
            &enc,
            crate::jwe_policy::of(&self.mode),
        )
        .map_err(|r| self.refusal(r.code, 500, "server_error", &r.message))?;
        let payload = Json::Object(p);
        self.register.record_jwt(
            &sts_core::realm::current_id(),
            &payload,
            &signed,
            under,
            self.clock.now_ms(),
        );
        let rotation = crate::sender_constraints::rotation_required(
            &self.settings,
            self.bcp_mode().enabled,
        );
        let access_jti = s(access.get("jti"));
        let access_exp = js::to_number(&access["exp"]);
        let exp_s = (exp as f64).max(access_exp);
        let now = self.clock.now_ms() as f64;
        self.grants.note_refresh_issued(
            rotation,
            jti,
            &opts.parent_refresh_jti,
            &opts.client_id,
            &opts.parent_refresh_family,
            &access_jti,
            exp_s,
            now,
        );
        self.grants.note_grant_tokens(
            rotation,
            family,
            jti,
            &access_jti,
            &opts.client_id,
            exp_s,
            now,
        );
        Ok(sealed)
    }

    /// `refreshExpiry(clientId, iat, chainIat, restrictions)`: the client's
    /// `oauth2.refreshTokenTtlS`, or the setting's, and no more than
    /// conditional access allows.
    fn refresh_expiry(
        &self,
        client_id: &str,
        iat: i64,
        chain_iat: i64,
        caps: &crate::issuance::Caps,
    ) -> i64 {
        let ttl = self
            .clients
            .setting_for(client_id, "oauth2.refreshTokenTtlS")
            .map(|v| js::to_number(&v) as i64)
            .unwrap_or_else(|| {
                self.settings.value_of("oauth2.refreshTokenTtlS").as_int()
            });
        let own = iat + crate::issuance::capped(ttl, caps);
        let limit = crate::grants::setting_number(
            &self.settings,
            "oauth2.refreshTokenMaxChainS",
        );
        if limit > 0.0 {
            own.min(chain_iat + limit as i64)
        } else {
            own
        }
    }

    /// The claims the realm's and the application's sets give an access
    /// token, and what the resource server it is for declares (#395), with
    /// the payload over them. The scope GRANTED gates them, not the token's:
    /// a token for an API carries no OpenID Connect scope.
    fn over_configured(
        &self,
        base: &str,
        opts: &Mint,
        audiences: &[String],
        payload: Map<String, Json>,
    ) -> Map<String, Json> {
        let Some(custom) = &self.custom else {
            return payload;
        };
        let context = crate::custom_claims::context_of(
            base,
            &payload,
            &opts.user,
            &opts.grant,
            opts.selection_session(),
        );
        let mut configured = custom.jwt_claims("access_token", &context);
        let mut also = Vec::new();
        let layer = (opts.grant != "client_credentials")
            .then(|| {
                let who = s(opts.user.get("username"));
                custom.resource_layer(audiences, &who, &opts.scope)
            })
            .flatten();
        if let Some(layer) = layer {
            let mut declared = layer.claims;
            if let Some(requested) = &self.requested {
                let named: Vec<&str> =
                    layer.named.iter().map(String::as_str).collect();
                declared.extend(crate::userinfo::claims_named(
                    requested.directory.as_ref(),
                    &opts.user,
                    &named,
                ));
            }
            configured = sts_registers::claim_rows::combine_resource(
                configured,
                declared,
                &layer.mode,
            );
            also = layer.granted_by_permission;
        }
        sts_registers::claim_rows::gate(
            &mut configured,
            &opts.scope,
            "access token",
            &also,
        );
        // A token of no scope says so by having none, whatever a set types.
        configured.shift_remove("scope");
        crate::custom_claims::beneath(configured, payload)
    }

    /// `accessTokenUnsigned()` and the signature.
    async fn access_token(
        &self,
        base: &str,
        opts: &Mint,
        scope: &str,
        audiences: &[String],
        under: &IssuedUnder,
    ) -> Result<(String, Json), Answer> {
        let iat = self.clock.now_s();
        let jti = sts_crypto::b64::encode(&sts_crypto::random::or_stop(
            sts_crypto::random::random_bytes(16),
        ));
        let ttl = self
            .clients
            .setting_for(&opts.client_id, "oauth2.accessTokenTtlS")
            .map(|v| js::to_number(&v) as i64)
            .unwrap_or_else(|| {
                self.settings.value_of("oauth2.accessTokenTtlS").as_int()
            });
        let ttl = opts.most_s.map_or(ttl, |most| ttl.min(most as i64));
        let ttl = crate::issuance::capped(ttl, &opts.caps);
        let scope = crate::issuance::constrained(scope, &opts.caps);
        let entry = StatusEntry {
            jti: &jti,
            kind: "oauth",
            base,
            expires_at_ms: (iat + ttl) * 1000,
        };
        let (idx, uri) = self.status.allocate(entry).await.map_err(|no| {
            self.refusal(no.code, 500, "server_error", &no.why)
        })?;
        let aud = match audiences.len() {
            0 => json!(
                crate::jwt_access_token::JwtAccessTokens::default_audience_for(
                    base
                )
            ),
            1 => json!(audiences[0]),
            _ => json!(audiences),
        };
        let mut payload = Map::new();
        payload.insert(
            "iss".into(),
            json!(crate::jwt_access_token::JwtAccessTokens::new(
                self.settings.clone()
            )
            .issuer_for(base)),
        );
        payload.insert("sub".into(), json!(opts.sub));
        payload.insert("aud".into(), aud);
        let named = if opts.token_client_id.is_empty() {
            &opts.client_id
        } else {
            &opts.token_client_id
        };
        payload.insert("client_id".into(), json!(named));
        payload.insert("typ".into(), json!("Bearer"));
        payload.insert("jti".into(), json!(jti));
        payload.insert("iat".into(), json!(iat));
        payload.insert("nbf".into(), json!(iat));
        payload.insert("exp".into(), json!(iat + ttl));
        payload.insert(
            "status".into(),
            json!({ "status_list": { "idx": idx, "uri": uri } }),
        );
        if opts.grant != "client_credentials" {
            payload.insert("username".into(), json!(opts.username));
        }
        if !scope.is_empty() {
            payload.insert("scope".into(), json!(scope));
        }
        if opts.auth_time > 0.0 {
            payload.insert("auth_time".into(), json!(opts.auth_time as i64));
            if !opts.amr.is_null() {
                payload.insert("amr".into(), opts.amr.clone());
            }
            if !opts.acr.is_null() && !s(Some(&opts.acr)).is_empty() {
                payload.insert("acr".into(), opts.acr.clone());
            }
        }
        if !opts.act.is_null() {
            payload.insert("act".into(), opts.act.clone());
        }
        let device = self.device_claim(opts);
        if !device.is_empty() {
            payload.insert("device_id".into(), json!(device));
        }
        // RFC 8693 SECTION 4.4's `may_act` (#108; #186): the one party the
        // subject named as authorized to act for them — by the `urn:uuid:`
        // subject where the token has one, by the client for a
        // client_credentials token, which is about it, by the name
        // otherwise.
        if let Some(policy) = &self.delegation {
            let about = if opts.grant == "client_credentials" {
                if opts.client_id.is_empty() {
                    opts.username.clone()
                } else {
                    opts.client_id.clone()
                }
            } else if opts.sub.to_lowercase().starts_with("urn:uuid:") {
                opts.sub.clone()
            } else {
                opts.username.clone()
            };
            if let Some(may_act) = policy.may_act_claim_for(&about) {
                payload.insert("may_act".into(), may_act);
            }
        }
        // RFC 9396 section 9.1: the resource server reads them here.
        if opts.details.is_array() {
            payload
                .insert("authorization_details".into(), opts.details.clone());
        }
        // OIDC Core 5.5's claims request rides in the access token: UserInfo
        // sees this token and nothing else.
        if opts.claims.is_object() {
            payload.insert("claims".into(), opts.claims.clone());
        }
        // Core 5.2's preference list, on the access token only (#1328).
        if opts.claims_locales.is_array() {
            payload
                .insert("claims_locales".into(), opts.claims_locales.clone());
        }
        if let Some(cnf) = crate::mtls::confirmation_for(&opts.jkt, &opts.x5t) {
            payload.insert("cnf".into(), cnf);
        }
        // Beneath this server's own claims and over the configured ones.
        for (name, value) in &opts.asserted {
            payload.entry(name.clone()).or_insert_with(|| value.clone());
        }
        let mut payload = self.over_configured(base, opts, audiences, payload);
        // FAPI 1.0 Part 1 section 5.2.2 item 21 (#138): under ten minutes
        // unless the token is bound to a key.
        let life = crate::fapi::Fapi::of(&self.settings)
            .access_token_lifetime_s(ttl, payload.contains_key("cnf"));
        payload.insert("exp".into(), json!(iat + life));
        let signed = self
            .signer
            .sign(
                &payload,
                crate::jwt_access_token::TYP,
                &self.algorithms().access(),
            )
            .await
            .map_err(|e| {
                tracing::error!(
                    "{}the access token could not be signed: {}",
                    sts_core::log::tag(codes::STS_OAUTH_0184),
                    e
                );
                self.refusal(codes::STS_OAUTH_0184, 500, "server_error", &e)
            })?;
        let payload = Json::Object(payload);
        self.register.record_jwt(
            &sts_core::realm::current_id(),
            &payload,
            &signed,
            under,
            self.clock.now_ms(),
        );
        Ok((signed, payload))
    }
}

/// `spendPresentedCode()`'s answer.
struct Spent {
    code: String,
    record: Option<Json>,
    claim: Option<
        Result<
            sts_cluster::scheduler::Claim,
            sts_cluster::scheduler::ClaimRefused,
        >,
    >,
}

fn ttl_of(record: &Json) -> f64 {
    let t = js::to_number(record.get("ttlMs").unwrap_or(&Json::Null));
    if t.is_finite() && t > 0.0 {
        t
    } else {
        crate::grants::AUTH_CODE_TTL_MS
    }
}

fn values_of(v: Option<&Json>) -> Vec<String> {
    match v {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(list)) => list.iter().map(|x| s(Some(x))).collect(),
        Some(one) => vec![s(Some(one))],
    }
}

/// When this process started, for the unknown-code sentence's uptime.
fn started_at_ms() -> i64 {
    static STARTED: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *STARTED.get_or_init(|| chrono::Utc::now().timestamp_millis())
}

/// `oauth2.dpopIatSkewS`, for the reservation's lifetime.
fn sts_oauth_dpop_skew(stores: &crate::dpop_stores::DpopStores) -> i64 {
    crate::dpop::ProofContext::iat_skew_seconds(stores)
}

struct Issuing<'a> {
    ask: &'a TokenAsk,
    client: &'a ClientPresented,
    body: &'a Map<String, Json>,
    grant: String,
    observed_authenticated: bool,
    observed_method: String,
    dpop_jkt: String,
    /// `presentedThumbprint()`: the connection's client certificate, or `""`.
    x5t: String,
    dpop_jwk: Json,
    /// The verified DPoP proof's claims (`c_s256`, Key Binding).
    dpop_claims: Json,
    flows: Option<Json>,
    resources: Vec<String>,
    /// The `authorization_details` this request asks for (RFC 9396).
    details: Option<Vec<Json>>,
}

/// What an implicit or hybrid response asks to be minted.
#[derive(Debug, Clone, Default)]
pub struct FrontChannel {
    pub user: Json,
    pub client_id: String,
    pub scope: String,
    pub resources: Vec<String>,
    /// The `authorization_details` of the request, `Null` for none.
    pub details: Json,
    pub session_id: String,
    pub session_authenticated: bool,
    pub auth_time: f64,
    pub amr: Json,
    pub acr: Json,
    pub nonce: String,
    /// `implicit` or `hybrid (authorization endpoint)`.
    pub grant: String,
    pub code: String,
    pub state: Option<String>,
    pub with_access: bool,
    pub with_id: bool,
    /// `scopeClaims`: the response issues the ID Token alone.
    pub scope_claims: bool,
    /// The parsed claims request (OIDC Core section 5.5), or null.
    pub claims: Json,
    /// The languages asked for, or null (OIDC Core section 5.2).
    pub claims_locales: Json,
    /// What conditional access holds the tokens to.
    pub caps: crate::issuance::Caps,
}

/// What an implicit or hybrid response carries.
#[derive(Debug, Clone, Default)]
pub struct FrontTokens {
    pub access_token: String,
    pub expires_in: i64,
    pub scope: String,
    pub id_token: String,
}

/// `SCOPE_CLAIMS` (`common/scope_claims.ts`).
pub const SCOPE_CLAIMS: [(&str, &[&str]); 4] = [
    (
        "profile",
        &[
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ],
    ),
    ("email", &["email", "email_verified"]),
    ("address", &["address"]),
    ("phone", &["phone_number", "phone_number_verified"]),
];

/// A stored `claims_locales`: the list, or null where it is empty.
fn locales_of(held: Option<&Json>) -> Json {
    held.filter(|l| l.as_array().is_some_and(|l| !l.is_empty()))
        .cloned()
        .unwrap_or(Json::Null)
}

/// `scopeClaimsOf(user, scope)` over the person's claims: each claim a
/// granted scope covers that the person holds. The directory fallback
/// (`claimAttributes.requestedClaimsFor()`) is not read here.
#[tracing::instrument(level = "debug", skip_all)]
pub fn scope_claims_of(user: &Json, scope: &str) -> Map<String, Json> {
    let granted: Vec<&str> = scope.split_whitespace().collect();
    let mut out = Map::new();
    for (name, claims) in SCOPE_CLAIMS {
        if !granted.contains(&name) {
            continue;
        }
        for claim in claims {
            match user.get(*claim) {
                None | Some(Json::Null) => {}
                Some(Json::String(t)) if t.is_empty() => {}
                Some(v) => {
                    out.insert(claim.to_string(), v.clone());
                }
            }
        }
    }
    if out.contains_key("phone_number")
        && !out.contains_key("phone_number_verified")
    {
        out.insert("phone_number_verified".into(), Json::Bool(false));
    }
    out
}

/// What `issue()` hands `tokenSet()`.
#[derive(Debug, Clone, Default)]
struct Mint {
    sub: String,
    username: String,
    user: Json,
    client_id: String,
    scope: String,
    grant_scope: Option<String>,
    audience: Vec<String>,
    resources: Vec<String>,
    grant_resources: Option<Vec<String>>,
    grant: String,
    origin_grant: String,
    jkt: String,
    /// The certificate it is bound to: `issue()` alone sets it, because the
    /// authorization endpoint's connection is the browser's.
    x5t: String,
    kb_jkt: String,
    session_id: String,
    /// The session behind the grant had nobody authenticated in it
    /// (`sessionAuthenticated === false`). Written this way round because
    /// Node reads `!== false`: a grant that never had a session says
    /// nothing, and a person it names did authenticate.
    nobody_signed_in: bool,
    nonce: String,
    auth_time: f64,
    amr: Json,
    acr: Json,
    grant_at: f64,
    chain_iat: f64,
    parent_refresh_jti: String,
    parent_refresh_family: String,
    with_refresh: bool,
    client_authenticated: bool,
    /// OIDC Core 5.5's parsed claims request, carried in the access and
    /// refresh tokens; `Null` for none.
    claims: Json,
    /// `claimsLocales`: a list of tags, or null.
    claims_locales: Json,
    /// RFC 8693 section 4.1's `act`, `Null` for none.
    act: Json,
    /// What an assertion said besides (RFC 7523 section 3 claim 8), beneath
    /// every claim this server makes.
    asserted: Map<String, Json>,
    /// An exchange's ID Token follows the token it issued (#156): one only
    /// where the access token's scope carries `openid`.
    id_token_follows_issued: bool,
    /// The CIBA request a PUSH answers, named in its ID Token.
    ciba_auth_req_id: String,
    /// The scopes a Credential Offer names, kept for a wallet that names no
    /// client (#2169).
    offer_scopes: Vec<String>,
    /// Who the access token names where no client is: RFC 9068 section 2.2
    /// requires one (#158).
    token_client_id: String,
    /// The session the issuance policy decides on, where the token rests on
    /// none (#666).
    decided_on_session: String,
    /// The `authorization_details` the access token carries, `Null` for
    /// none, and the whole grant's where a request narrowed them.
    details: Json,
    grant_details: Json,
    /// The longest the access token may live, in seconds: what its details
    /// allow, or an external decision point.
    most_s: Option<f64>,
    /// What conditional access holds the tokens to.
    caps: crate::issuance::Caps,
    /// The longest the grant lets it live, in seconds.
    cap_s: Option<i64>,
    /// The registered device the request proved, `Null` for none.
    device: Json,
    /// Native SSO's secret: the one the second application exchanged.
    device_secret: String,
}

impl Mint {
    /// `selectionSessionOf(opts)`.
    fn selection_session(&self) -> &str {
        crate::issuance::selection_session(
            &self.grant,
            &self.origin_grant,
            &self.session_id,
        )
    }

    /// `issuanceSubjectOf(opts)`: the client is the subject of a
    /// client-credentials grant, and a person of every other one. Asked
    /// even where no name is known: nobody holds a role.
    fn issuance_subject(&self) -> IssuanceSubject {
        if self.grant == "client_credentials" {
            return IssuanceSubject {
                application: true,
                name: if self.client_id.is_empty() {
                    self.username.clone()
                } else {
                    self.client_id.clone()
                },
                authenticated: self.client_authenticated,
            };
        }
        IssuanceSubject {
            application: false,
            name: self.username.clone(),
            authenticated: !self.nobody_signed_in,
        }
    }
}

/// A [`Signer`] over a realm's key set: Node's header order, `alg`, `typ`,
/// `kid`.
pub struct KeySetSigner {
    pub set: Arc<sts_store::key_sets::KeySet>,
    /// The threads it signs on.
    pub threads: Arc<dyn CryptoThreads>,
}

impl Signer for KeySetSigner {
    fn sign<'a>(
        &'a self,
        payload: &'a Map<String, Json>,
        typ: &'a str,
        alg: &'a str,
    ) -> Awaited<'a, Result<String, String>> {
        Box::pin(async move {
            let (key, kid) = self.set.signer_for(alg, "")?;
            let header = json!({ "alg": alg, "typ": typ, "kid": kid });
            let input = format!(
                "{}.{}",
                sts_crypto::b64::encode(header.to_string().as_bytes()),
                sts_crypto::b64::encode(
                    Json::Object(payload.clone()).to_string().as_bytes()
                )
            );
            let scheme =
                SignatureScheme::jose(alg).map_err(|e| e.to_string())?;
            let signature = SoftwareKey::new(key, self.threads.clone())
                .sign(scheme, input.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            Ok(format!("{}.{}", input, sts_crypto::b64::encode(&signature)))
        })
    }

    fn sign_octets<'a>(
        &'a self,
        alg: &'a str,
        octets: &'a (dyn Fn(&str) -> Result<Vec<u8>, String> + Send + Sync),
    ) -> Awaited<'a, Result<(String, Vec<u8>), String>> {
        Box::pin(async move {
            let (key, kid) = self.set.signer_for(alg, "")?;
            let octets = octets(&kid)?;
            let scheme =
                SignatureScheme::jose(alg).map_err(|e| e.to_string())?;
            let signature = SoftwareKey::new(key, self.threads.clone())
                .sign(scheme, &octets)
                .await
                .map_err(|e| e.to_string())?;
            Ok((kid.to_string(), signature))
        })
    }

    fn refresh_keys(&self) -> Json {
        self.set.blob["refreshTokenEncKeys"].clone()
    }

    fn verify_own(&self, token: &str, now_s: i64) -> Result<Json, String> {
        let checks = sts_crypto::jws::ClaimChecks {
            now: Some(now_s),
            ..Default::default()
        };
        self.set
            .verify_own_jws(
                token,
                None,
                &checks,
                sts_crypto::keys::KeyPolicy::STRICT,
                "",
                (now_s * 1000) as f64,
            )
            .map_err(|e| e.to_string())
    }

    fn verify_own_signature(
        &self,
        token: &str,
        now_s: i64,
    ) -> Result<Json, String> {
        // No time claim refuses: a tolerance wider than any token's life.
        let checks = sts_crypto::jws::ClaimChecks {
            now: Some(now_s),
            clock_tolerance: i64::MAX / 4,
            ..Default::default()
        };
        self.set
            .verify_own_jws(
                token,
                None,
                &checks,
                sts_crypto::keys::KeyPolicy::STRICT,
                "",
                (now_s * 1000) as f64,
            )
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whose(grant: &str, nobody_signed_in: bool) -> (bool, String, bool) {
        let who = Mint {
            grant: grant.into(),
            username: "a person".into(),
            client_id: "a client".into(),
            client_authenticated: true,
            nobody_signed_in,
            ..Mint::default()
        }
        .issuance_subject();
        (who.application, who.name, who.authenticated)
    }

    #[test]
    fn a_clients_own_token_is_asked_about_the_client() {
        let person = "a person".to_string();
        let client = "a client".to_string();
        assert_eq!(whose("client_credentials", false), (true, client, true));
        for grant in ["password", "token exchange", "ciba", "device_code"] {
            assert_eq!(whose(grant, false), (false, person.clone(), true));
        }
        assert_eq!(
            whose("refresh_token", true),
            (false, person, false),
            "a session with nobody authenticated in it"
        );
        // Named or not, somebody is asked about.
        let nobody = Mint::default().issuance_subject();
        assert_eq!((nobody.application, nobody.name.as_str()), (false, ""));
    }
}
