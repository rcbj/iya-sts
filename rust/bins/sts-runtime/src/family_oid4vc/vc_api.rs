// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The W3C VC API (`oid4vc/vc_api.ts`): issue, verify, present, derive and
//! change a status over HTTP, and DID resolution. It is off unless
//! `vcApi.enabled` is on in the realm, and in every mode it takes an access
//! token of this realm that carries the scope a route asks and whose client
//! still declares it.
//!
//! It signs what its caller wrote, so it signs with keys of its own
//! ([`super::keys::Keys::vc_api_key`]) under a did:key or did:jwk, which no
//! JWKS and no DID document of this realm lists.

mod issued;
mod options;
#[cfg(test)]
mod tests;
mod verify;

use std::sync::Arc;

use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::bounds::check_document;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_credentials::limits::Limit;
use sts_crypto::algorithms::{Registry, Surface};
use sts_crypto::data_integrity::ecdsa_sd;
use sts_crypto::jsonld::contexts::resource_bytes;
use sts_crypto::jsonld::JsonLd;
use sts_oid4vc::configs::Format;
use sts_oid4vc::data_integrity::{sign_document, NewProof};
use sts_oid4vc::data_model::{version_of, DataModel, Report, Version};
use sts_oid4vc::did_resolver::{DidError, Resolver, Stream};
use sts_oid4vc::jose_cose::{
    envelope, secure_cose, secure_jwt, secure_sd_jwt, Form, Kind,
};
use sts_oid4vc::js::{self, Zone};
use sts_oid4vc::ports::{HeldKey, HeldResources, SystemRandom, VersionAsked};
use sts_oid4vc::status::NotChanged;
use sts_oid4vc::status_codec::status;
use sts_oid4vc::{VcError, VcResult};

pub use issued::Issued;
use verify::{Checker, Verdict};

use super::keys::DidNamed;
use super::{now_ms, pretty, Arrived, Vc, JSON};

const SCOPE_ISSUE: &str = "vc-api:issue";
const SCOPE_VERIFY: &str = "vc-api:verify";
const PLACE: &str = "the W3C VC API";
const MAX_DEPTH: usize = 32;
const MAX_KEYS: usize = 4096;
/// `DEFAULT_STATUS_MS`: how long the status of a credential is kept whose
/// `validUntil` has passed.
const DEFAULT_STATUS_MS: i64 = 365 * 86_400_000;
const DATA_INTEGRITY_V2: &str = "https://w3id.org/security/data-integrity/v2";
/// What a proof derived from an ecdsa-sd-2023 one shows where the caller
/// names nothing.
const DEFAULT_MANDATORY: [&str; 6] = [
    "/issuer",
    "/validFrom",
    "/validUntil",
    "/issuanceDate",
    "/expirationDate",
    "/credentialStatus",
];

/// How an issuer secures a document.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Secures {
    Proof(&'static str),
    Envelope(Form),
}

/// The key it signs with: one of a curve, or one derived for a post-quantum
/// algorithm.
#[derive(Clone, PartialEq, Eq)]
enum Signs {
    Curve(&'static str),
    Quantum(String),
}

/// A row of `ISSUERS`, which is a holder too.
#[derive(Clone)]
struct Issuer {
    name: String,
    how: Secures,
    signs: Signs,
}

impl Issuer {
    /// `hybridRefusal()`: why it does not sign in this realm. A COSE
    /// identifier of a post-quantum issuer is offered only where the realm
    /// names it.
    fn unsignable(&self) -> Option<(ErrorCode, String)> {
        let Signs::Quantum(alg) = &self.signs else {
            return None;
        };
        let policy = sts_crypto::signature_policy::installed();
        let cose = self.how == Secures::Envelope(Form::Cose);
        let surface = if cose { Surface::Cose } else { Surface::Jose };
        if let Some(cause) = policy.sign_cause(surface, alg) {
            return Some((cause.code, cause.message));
        }
        (cose && !policy.sign_list_names(surface, alg)).then(|| {
            let said = format!(
                "this realm does not sign with {alg}: its VC API issuer is \
                 offered only where cose.algorithms lists it."
            );
            (codes::STS_KEYS_0186, said)
        })
    }
}

/// `ISSUERS`, in Node's order.
fn issuers() -> Vec<Issuer> {
    use Secures::{Envelope, Proof};
    let mut out: Vec<Issuer> = [
        ("eddsa-rdfc-2022", Proof("eddsa-rdfc-2022"), "Ed25519"),
        ("eddsa-jcs-2022", Proof("eddsa-jcs-2022"), "Ed25519"),
        ("ecdsa-rdfc-2019-p256", Proof("ecdsa-rdfc-2019"), "P-256"),
        ("ecdsa-rdfc-2019-p384", Proof("ecdsa-rdfc-2019"), "P-384"),
        ("ecdsa-jcs-2019-p256", Proof("ecdsa-jcs-2019"), "P-256"),
        ("ecdsa-jcs-2019-p384", Proof("ecdsa-jcs-2019"), "P-384"),
        ("ecdsa-sd-2023-p256", Proof("ecdsa-sd-2023"), "P-256"),
        ("jose-p256", Envelope(Form::Jwt), "P-256"),
        ("sd-jwt-p256", Envelope(Form::SdJwt), "P-256"),
        ("cose-p256", Envelope(Form::Cose), "P-256"),
    ]
    .into_iter()
    .map(|(name, how, curve)| Issuer {
        name: name.to_string(),
        how,
        signs: Signs::Curve(curve),
    })
    .collect();
    let mut add = |prefix: &str, form, alg: &str| {
        out.push(Issuer {
            name: format!("{prefix}-{}", alg.to_lowercase()),
            how: Envelope(form),
            signs: Signs::Quantum(alg.to_string()),
        });
    };
    let registry = Registry::get();
    for alg in registry.provisional_cose_names().into_iter().chain([
        "ML-DSA-87",
        "ML-DSA-65",
        "ML-DSA-44",
    ]) {
        add("cose", Form::Cose, alg);
    }
    let plain = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].map(str::to_string);
    for alg in plain.into_iter().chain(registry.composite_jose_names()) {
        add("jose", Form::Jwt, &alg);
        add("sd-jwt", Form::SdJwt, &alg);
    }
    out
}

/// A refusal of the VC API's: its body carries the sentence twice, as the
/// API's `errors` and as the `message` its test suites read.
struct No {
    status: u16,
    code: ErrorCode,
    message: String,
    more: Option<Box<(&'static str, Json)>>,
    headers: Vec<(&'static str, String)>,
}

fn no(status: u16, code: ErrorCode, message: impl Into<String>) -> No {
    No {
        status,
        code,
        message: message.into(),
        more: None,
        headers: Vec::new(),
    }
}

/// What nobody expected: logged, and said without its reason.
fn broken(why: impl std::fmt::Display) -> No {
    let code = codes::STS_VC_0105;
    tracing::error!("{}vc_api: a request failed: {why}", tag(code));
    no(500, code, "The request could not be completed.")
}

impl No {
    fn send(self) -> Response {
        let mut body = json!({
            "errors": [{ "message": self.message }], "message": self.message,
        });
        if let Some((name, value)) = self.more.map(|one| *one) {
            body[name] = value;
        }
        let mut out = pretty(self.status, JSON, &body);
        for (name, value) in self.headers {
            match axum::http::HeaderValue::from_str(&value) {
                Ok(value) => {
                    out.headers_mut().insert(name, value);
                }
                Err(e) => tracing::error!("a header was not sent: {e}"),
            }
        }
        sts_http::mark(out, self.code)
    }
}

type Told = Result<Response, No>;

fn sent(told: Told) -> Response {
    told.unwrap_or_else(No::send)
}

/// The VC API's data model reads the JSON-LD contexts this service holds.
struct Contexts;

impl HeldResources for Contexts {
    fn bytes(&self, url: &str) -> Option<Vec<u8>> {
        resource_bytes(url).map(<[u8]>::to_vec)
    }
}

fn model() -> DataModel {
    DataModel::new(Arc::new(Contexts))
}

/// A sentence held in JSON.
fn stated(value: &Json) -> &str {
    value.as_str().unwrap_or("")
}

/// `issuerIdOf()`.
fn issuer_id_of(credential: &Json) -> &str {
    let issuer = &credential["issuer"];
    issuer.as_str().unwrap_or_else(|| stated(&issuer["id"]))
}

/// `jsonLdProblem()`. CPU work.
fn json_ld_problem(document: &Json) -> Option<String> {
    let refused = JsonLd::new().expand(document).err()?;
    Some(format!(
        "JSON-LD processing in safe mode refused it: {}",
        refused.0
    ))
}

/// A segment of a path, percent-decoded.
fn segment(path: &str, at: usize) -> String {
    let raw = path.split('/').nth(at).unwrap_or("");
    sts_http::cors::percent_decode_strict(raw).unwrap_or_default()
}

fn body_of(asked: &Arrived) -> Result<Json, No> {
    let refused = |said: String| no(400, codes::STS_VC_0108, said);
    let text = match asked.body.as_str() {
        "" => "{}",
        text => text,
    };
    let body: Json = serde_json::from_str(text).map_err(|e| {
        refused(format!(
            "The request body is not JSON: {}",
            sts_oauth::js::json_parse_message(text, &e)
        ))
    })?;
    if !body.is_object() {
        return Err(refused("The request body is not a JSON object.".into()));
    }
    check_document(&body, "VC-API request", MAX_DEPTH, MAX_KEYS)
        .map_err(refused)?;
    Ok(body)
}

fn options_of(body: &Json, allowed: &[&str]) -> Result<Map<String, Json>, No> {
    options::read(body, allowed)
        .map_err(|why| no(400, codes::STS_VC_0122, format!("Refused: {why}.")))
}

/// A document that breaks a rule of the data model.
fn conforms(what: &str, checked: &Report) -> Result<(), No> {
    if checked.ok() {
        return Ok(());
    }
    let said: Vec<String> = checked
        .problems
        .iter()
        .map(|one| format!("{}: {}", one.member, one.message))
        .collect();
    let problems = checked
        .problems
        .iter()
        .map(|one| json!({ "where": one.member, "message": one.message }));
    Err(No {
        more: Some(Box::new(("problems", problems.collect()))),
        ..no(
            400,
            codes::STS_VC_0102,
            format!(
                "This {what} does not conform to the data model: {}",
                said.join(" ")
            ),
        )
    })
}

fn insecure(what: &str, why: &str) -> No {
    let said = format!("The {what} could not be secured: {why}");
    no(400, codes::STS_VC_0103, said)
}

/// A credential's `validUntil`, in milliseconds; 0 where it says none.
fn valid_until(document: &Json) -> i64 {
    document["validUntil"]
        .as_str()
        .and_then(|text| js::date_time(text, Zone::Optional))
        .unwrap_or(0)
}

/// What a caller asked of a signature.
#[derive(Default)]
struct Wanted {
    purpose: &'static str,
    created: Option<String>,
    challenge: Option<String>,
    domain: Option<String>,
    mandatory: Vec<String>,
    disclosures: Vec<String>,
}

fn texts(value: Option<&Json>) -> Vec<String> {
    value
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|one| one.as_str().map(str::to_string))
        .collect()
}

fn text_of(options: &Map<String, Json>, name: &str) -> Option<String> {
    options.get(name).and_then(Json::as_str).map(str::to_string)
}

/// Secures a document as its issuer does. Canonicalizing is CPU work: this
/// runs on a crypto thread.
async fn secured(
    document: Json,
    kind: Kind,
    how: Secures,
    named: DidNamed,
    wanted: Wanted,
) -> VcResult<Json> {
    let policy = sts_crypto::signature_policy::installed();
    let now = now_ms();
    let form = match how {
        Secures::Envelope(form) => form,
        Secures::Proof(suite) => {
            let new = NewProof {
                cryptosuite: Some(suite),
                created: wanted.created.as_deref(),
                verification_method: Some(&named.method),
                purpose: Some(wanted.purpose),
                challenge: wanted.challenge.as_deref(),
                domain: wanted.domain.as_deref(),
                mandatory: &wanted.mandatory,
                ..NewProof::default()
            };
            let jwk = &named.public_jwk;
            return sign_document(
                &document, jwk, &named.key, &new, &*policy, now,
            )
            .await;
        }
    };
    let key = &named.key;
    let made = match form {
        Form::Jwt => secure_jwt(&document, kind, key, &*policy, now / 1000)
            .await?
            .into_bytes(),
        Form::SdJwt => {
            let paths: Vec<&str> =
                wanted.disclosures.iter().map(String::as_str).collect();
            secure_sd_jwt(
                &document,
                kind,
                key,
                &paths,
                &*policy,
                &SystemRandom,
                now / 1000,
            )
            .await?
            .into_bytes()
        }
        Form::Cose => {
            secure_cose(&document, kind, key.alg(), &named.method, key).await?
        }
    };
    Ok(envelope(form, kind, &made))
}

/// The answer to a verification: a document that does not verify is a 400.
fn judged(verdict: &Verdict) -> Response {
    if verdict.verified() {
        return pretty(200, JSON, &verdict.to_json());
    }
    let out = pretty(400, JSON, &verdict.to_json());
    sts_http::mark(out, codes::STS_VC_0106)
}

impl Vc {
    /// `served()`, then `admitted()`: whether this caller may ask at all.
    async fn vc_api_door(
        &self,
        asked: &Arrived,
        scope: &str,
    ) -> Result<(), Response> {
        let d = &self.shared.deps;
        if !d.settings.value_of("vcApi.enabled").as_bool() {
            let said = "The W3C VC API is turned off in this realm \
                        (vcApi.enabled).";
            return Err(no(501, codes::STS_VC_0120, said).send());
        }
        let has = |name: &str| asked.param(name).is_some();
        let dpop = asked.header("dpop");
        let ask = sts_oauth::userinfo::UserinfoAsk {
            any_audience: false,
            query: String::new(),
            htu: format!("{}{}", asked.base, asked.path),
            base: asked.base.clone(),
            method: asked.method.clone(),
            authorization: asked.header("authorization").to_string(),
            dpop: (!dpop.is_empty()).then(|| dpop.to_string()),
            content_type: String::new(),
            body: String::new(),
            token_in_query: has("access_token") || has("token"),
            peer_der: asked.certificate.clone(),
        };
        let token = d.oauth.userinfo.presented(&ask, PLACE).await;
        let token = token.map_err(|answer| answer.into_response())?;
        if !token.verified {
            // `requireVerified`: what a foreign token says of itself admits
            // nobody.
            let how = "Bearer error=\"invalid_token\"";
            return Err(super::refused(
                401,
                codes::STS_OAUTH_0507,
                "invalid_token",
                "This resource accepts only access tokens issued by this \
                 service's authorization servers, and this one did not \
                 verify against the realm's signing key.",
                &[("www-authenticate", how)],
            ));
        }
        let said = |name: &str| js::or_empty(token.claims.get(name));
        let carries = said("scope").split_whitespace().any(|one| one == scope);
        let (typ, client, jti) = (said("typ"), said("client_id"), said("jti"));
        let why = if !typ.is_empty() && typ != "Bearer" {
            format!("this is a \"{typ}\" token, not an access token")
        } else if d.oauth.tokens.register.is_revoked(&jti) {
            "this access token was revoked".to_string()
        } else if !carries {
            format!("this access token does not carry the {scope} scope")
        } else if !self.shared.declares(&client, scope) {
            format!(
                "the client this token was issued to no longer declares \
                 {scope} (oauthAllowedScope)"
            )
        } else {
            return self.vc_api_rate(asked, &client).await;
        };
        let (status, error) = if carries {
            (401, "invalid_token")
        } else {
            (403, "insufficient_scope")
        };
        let how = format!("Bearer error=\"{error}\", scope=\"{scope}\"");
        Err(No {
            headers: vec![("www-authenticate", how)],
            ..no(status, codes::STS_VC_0101, format!("Refused: {why}."))
        }
        .send())
    }

    async fn vc_api_rate(
        &self,
        asked: &Arrived,
        client: &str,
    ) -> Result<(), Response> {
        let d = &self.shared.deps;
        let most = d.settings.value_of("vcApi.maxPerWindow").as_int();
        let within = d
            .limits
            .attempt_shared(
                &format!("vc-api:{}", realm::current_id()),
                &asked.address,
                client,
                &Limit::from_json(&json!(most)),
            )
            .await;
        if within.ok() {
            return Ok(());
        }
        let full = &within.value;
        Err(No {
            headers: vec![("retry-after", full["retryAfterS"].to_string())],
            ..no(
                429,
                codes::STS_VC_0121,
                format!(
                    "Too many VC API calls. {} The limit is {} per \
                     rate-limit window on the {} bucket \
                     (vcApi.maxPerWindow).",
                    stated(&full["detail"]),
                    full["limit"],
                    stated(&full["kind"])
                ),
            )
        }
        .send())
    }

    /// Runs a request's CPU work on the crypto pool, in its realm.
    async fn vc_api_work<T: Send + 'static>(
        &self,
        work: impl std::future::Future<Output = T> + Send + 'static,
    ) -> Result<T, No> {
        let work = realm::run(realm::current(), work);
        let pool = &self.shared.deps.threads.crypto;
        crate::family_kerberos::on_pool(pool, work)
            .await
            .map_err(broken)
    }

    async fn vc_api_named(&self, issuer: &Issuer) -> VcResult<DidNamed> {
        match &issuer.signs {
            Signs::Curve(curve) => self.keys.vc_api_key(curve).await,
            Signs::Quantum(alg) => self.keys.vc_api_derived(alg).await,
        }
    }

    /// The issuer or holder a path names, and its key.
    async fn vc_api_signer(
        &self,
        asked: &Arrived,
        role: &str,
    ) -> Result<(Issuer, DidNamed), No> {
        let name = segment(&asked.path, 3);
        let all = issuers();
        let Some(issuer) = all.iter().find(|one| one.name == name) else {
            let names: Vec<&str> =
                all.iter().map(|one| one.name.as_str()).collect();
            return Err(no(
                404,
                codes::STS_VC_0104,
                format!(
                    "No {role} \"{name}\" here; there are {}.",
                    names.join(", ")
                ),
            ));
        };
        if let Some((code, why)) = issuer.unsignable() {
            let said =
                format!("The {role} \"{name}\" does not sign in this realm: ");
            return Err(no(400, code, said + &why));
        }
        let named = self.vc_api_named(issuer).await.map_err(broken)?;
        Ok((issuer.clone(), named))
    }

    /// `GET /vc-api/issuers`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_issuers(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        if let Err(refused) = self.vc_api_door(asked, SCOPE_ISSUE).await {
            return refused;
        }
        let mut out = Vec::new();
        for issuer in issuers() {
            if issuer.unsignable().is_some() {
                continue;
            }
            let named = match self.vc_api_named(&issuer).await {
                Ok(named) => named,
                Err(e) => return broken(e).send(),
            };
            let (kind, suite) = match issuer.how {
                Secures::Proof(suite) => ("di", suite),
                Secures::Envelope(_) => ("jose", ""),
            };
            let name = &issuer.name;
            let mut listed = json!({
                "name": name, "id": named.did, "kind": kind,
                "cryptosuite": suite, "curve": "",
                "endpoint": format!(
                    "{}/vc-api/issuers/{name}/credentials/issue", asked.base
                ),
            });
            match issuer.signs {
                Signs::Curve(curve) => listed["curve"] = json!(curve),
                Signs::Quantum(alg) => listed["alg"] = json!(alg),
            }
            out.push(listed);
        }
        pretty(200, JSON, &json!({ "issuers": out }))
    }

    /// `POST /vc-api/issuers/:issuer/credentials/issue`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_issue(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        match self.vc_api_door(asked, SCOPE_ISSUE).await {
            Ok(()) => sent(self.vc_api_issued(asked).await),
            Err(refused) => refused,
        }
    }

    async fn vc_api_issued(self: &Arc<Self>, asked: &Arrived) -> Told {
        let (issuer, named) = self.vc_api_signer(asked, "issuer").await?;
        let body = body_of(asked)?;
        let options = options_of(&body, options::ISSUE)?;
        let credential = &body["credential"];
        let unfit = |said: String| no(400, codes::STS_VC_0102, said);
        if !credential.is_object() {
            return Err(unfit(
                "The request names no credential object ({ \"credential\": \
                 {…} })."
                    .to_string(),
            ));
        }
        conforms("credential", &model().check_credential(credential, None))?;
        if issuer_id_of(credential) != named.did {
            return Err(unfit(format!(
                "This issuer signs as {}; the credential names {} as its \
                 issuer.",
                named.did,
                js::stringify(credential.get("issuer"))
            )));
        }
        let mut document = credential.clone();
        let sd = issuer.how == Secures::Proof("ecdsa-sd-2023");
        if matches!(issuer.how, Secures::Proof(_))
            && version_of(&document) == Some(Version::V1_1)
        {
            let mut contexts: Vec<Json> = js::many(document.get("@context"))
                .into_iter()
                .cloned()
                .collect();
            if !contexts.iter().any(|one| one == DATA_INTEGRITY_V2) {
                contexts.push(json!(DATA_INTEGRITY_V2));
                document["@context"] = Json::Array(contexts);
            }
        }
        let status = options.get("credentialStatus");
        let idx = match status {
            Some(status) if document.get("credentialStatus").is_none() => {
                let given = self.vc_api_status(asked, &mut document, status);
                Some(given.await.map_err(broken)?)
            }
            _ => None,
        };
        let mandatory = match options.get("mandatoryPointers") {
            _ if !sd => Vec::new(),
            Some(pointers) => texts(Some(pointers)),
            None => DEFAULT_MANDATORY
                .iter()
                .filter(|p| document.get(&p[1..]).is_some())
                .map(|p| p.to_string())
                .collect(),
        };
        let wanted = Wanted {
            purpose: "assertionMethod",
            created: text_of(&options, "created"),
            disclosures: texts(options.get("disclosurePaths")),
            mandatory,
            ..Wanted::default()
        };
        let (id, until) =
            (js::text(document.get("id")), valid_until(&document));
        let how = issuer.how;
        let made = self.vc_api_work(async move {
            if let Some(problem) = json_ld_problem(&document) {
                return Err(no(400, codes::STS_VC_0103, problem));
            }
            secured(document, Kind::Credential, how, named, wanted)
                .await
                .map_err(|e| insecure("credential", &e.message))
        });
        let made = made.await??;
        if let Some(idx) = idx {
            let now = now_ms();
            let ends = match until {
                0 => 0,
                until if until > now => until,
                _ => now + DEFAULT_STATUS_MS,
            };
            self.api_issued.remember(&id, idx, ends);
        }
        Ok(pretty(201, JSON, &json!({ "verifiableCredential": made })))
    }

    /// Gives a document the status entries its caller asked for, and answers
    /// the index they name.
    async fn vc_api_status(
        &self,
        asked: &Arrived,
        document: &mut Json,
        wanted: &Json,
    ) -> VcResult<u64> {
        if document.get("id").is_none() {
            let id = sts_crypto::random::random_uuid()?;
            document["id"] = json!(format!("urn:uuid:{id}"));
        }
        let (now, until) = (now_ms(), valid_until(document));
        let ends = if !sts_oauth::js::truthy(document.get("validUntil")) {
            0
        } else if until > now {
            until
        } else {
            now + DEFAULT_STATUS_MS
        };
        let given = self
            .statuses()
            .allocate(
                &asked.base,
                Format::LdpVc,
                "vc-api",
                ends,
                &self.random(),
                &self.once,
            )
            .await?;
        let entries = given.credential_status.ok_or_else(|| {
            VcError::new("no credentialStatus was allocated for a credential")
        })?;
        let purpose = wanted.get("statusPurpose");
        let mut entries: Vec<Json> = js::many(Some(&entries))
            .into_iter()
            .filter(|one| purpose.is_none_or(|p| one["statusPurpose"] == *p))
            .cloned()
            .collect();
        document["credentialStatus"] = if entries.len() == 1 {
            entries.remove(0)
        } else {
            Json::Array(entries)
        };
        Ok(given.idx)
    }

    /// `POST /vc-api/holders/:holder/presentations/prove`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_prove(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        match self.vc_api_door(asked, SCOPE_ISSUE).await {
            Ok(()) => sent(self.vc_api_proved(asked).await),
            Err(refused) => refused,
        }
    }

    async fn vc_api_proved(self: &Arc<Self>, asked: &Arrived) -> Told {
        let (holder, named) = self.vc_api_signer(asked, "holder").await?;
        let body = body_of(asked)?;
        let options = options_of(&body, options::PROVE)?;
        let presentation = &body["presentation"];
        let checked = model().check_presentation(presentation, None);
        conforms("presentation", &checked)?;
        let said = &presentation["holder"];
        let by = said.as_str().unwrap_or_else(|| stated(&said["id"]));
        if !by.is_empty() && by != named.did {
            return Err(no(
                400,
                codes::STS_VC_0102,
                format!(
                    "This holder presents as {}; the presentation names {}.",
                    named.did,
                    js::stringify(Some(said))
                ),
            ));
        }
        let mut document = presentation.clone();
        let wanted = Wanted {
            purpose: "authentication",
            challenge: text_of(&options, "challenge"),
            domain: text_of(&options, "domain"),
            disclosures: texts(options.get("disclosurePaths")),
            ..Wanted::default()
        };
        let how = holder.how;
        let made = self.vc_api_work(async move {
            if let Secures::Envelope(_) = how {
                // The envelope's own claims carry what a proof's members do.
                for (name, value) in
                    [("nonce", &wanted.challenge), ("aud", &wanted.domain)]
                {
                    if let Some(value) = value {
                        document[name] = json!(value);
                    }
                }
            } else if let Some(problem) = json_ld_problem(&document) {
                return Err(VcError::new(problem));
            }
            secured(document, Kind::Presentation, how, named, wanted).await
        });
        let made = made
            .await?
            .map_err(|e| insecure("presentation", &e.message))?;
        Ok(pretty(
            201,
            JSON,
            &json!({ "verifiablePresentation": made }),
        ))
    }

    /// `POST /vc-api/credentials/derive`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_derive(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        match self.vc_api_door(asked, SCOPE_ISSUE).await {
            Ok(()) => sent(self.vc_api_derived(asked).await),
            Err(refused) => refused,
        }
    }

    async fn vc_api_derived(&self, asked: &Arrived) -> Told {
        let mut body = body_of(asked)?;
        let options = options_of(&body, options::DERIVE)?;
        let vc = body["verifiableCredential"].take();
        let unfit = |said: String| no(400, codes::STS_VC_0103, said);
        if !vc.is_object() {
            return Err(unfit(
                "A derive request is { \"verifiableCredential\": {…}, \
                 \"options\": { \"selectivePointers\": [ JSON pointers ] } \
                 }."
                .to_string(),
            ));
        }
        let pointers = texts(options.get("selectivePointers"));
        let made = self
            .vc_api_work(async move { ecdsa_sd::derive_proof(&vc, &pointers) })
            .await?
            .map_err(|e| {
                unfit(format!("No proof could be derived: {}", e.0))
            })?;
        Ok(pretty(201, JSON, &json!({ "verifiableCredential": made })))
    }

    /// `POST /vc-api/credentials/verify`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_verify_credential(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        let (member, allowed) =
            ("verifiableCredential", options::VERIFY_CREDENTIAL);
        self.vc_api_verify(asked, member, allowed, Checker::credential)
            .await
    }

    /// `POST /vc-api/presentations/verify`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_verify_presentation(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        let (member, allowed) =
            ("verifiablePresentation", options::VERIFY_PRESENTATION);
        self.vc_api_verify(asked, member, allowed, Checker::presentation)
            .await
    }

    async fn vc_api_verify(
        self: &Arc<Self>,
        asked: &Arrived,
        member: &str,
        allowed: &[&str],
        check: fn(&Checker, &Json) -> Verdict,
    ) -> Response {
        if let Err(refused) = self.vc_api_door(asked, SCOPE_VERIFY).await {
            return refused;
        }
        let verdict = async {
            let mut body = body_of(asked)?;
            let options = options_of(&body, allowed)?;
            let document = body[member].take();
            let checker = Checker {
                me: self.clone(),
                model: model(),
                options,
                prefix: asked.prefix.clone(),
            };
            self.vc_api_work(async move { check(&checker, &document) })
                .await
        };
        sent(verdict.await.map(|verdict| judged(&verdict)))
    }

    /// `POST /vc-api/credentials/status`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_change_status(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        match self.vc_api_door(asked, SCOPE_ISSUE).await {
            Ok(()) => sent(self.vc_api_changed(asked).await),
            Err(refused) => refused,
        }
    }

    async fn vc_api_changed(&self, asked: &Arrived) -> Told {
        let body = body_of(asked)?;
        let id = body.get("credentialId");
        let held = id
            .and_then(Json::as_str)
            .and_then(|id| self.api_issued.index_of(id, now_ms()));
        let refuse = |status, said: &str| no(status, codes::STS_VC_0107, said);
        let Some(idx) = held else {
            return Err(refuse(
                404,
                &format!(
                    "No credential {} was issued here with a status.",
                    js::stringify(id)
                ),
            ));
        };
        let entry = &body["credentialStatus"];
        let named = match stated(&entry["statusPurpose"]) {
            "revocation" => status::INVALID,
            "suspension" => status::SUSPENDED,
            _ => status::VALID,
        };
        if entry["type"] != "BitstringStatusListEntry" || named == status::VALID
        {
            return Err(refuse(
                400,
                "credentialStatus must be { \"type\": \
                 \"BitstringStatusListEntry\", \"statusPurpose\": \
                 \"revocation\" | \"suspension\" }.",
            ));
        }
        let set = body.get("status").is_none_or(|one| *one == true);
        let wanted = if set { named } else { status::VALID };
        let statuses = self.statuses();
        let final_already =
            || refuse(400, "A revoked credential stays revoked.");
        let current = statuses.status_at(&idx);
        if current != wanted {
            if !set && current == status::INVALID {
                return Err(final_already());
            }
            let via = "the VC-API status endpoint";
            match statuses.change(&idx, wanted, via, &self.once).await {
                Ok(()) => {}
                Err(NotChanged::Revoked) => return Err(final_already()),
                // Another request made the same change.
                Err(_) if statuses.status_at(&idx) == wanted => {}
                Err(NotChanged::Store(why)) => {
                    tracing::warn!("vc_api: index {idx}: {why}");
                    return Err(no(
                        503,
                        codes::STS_VC_0198,
                        "The change could not be recorded. Try again.",
                    ));
                }
                Err(NotChanged::Unchanged | NotChanged::Raced) => {
                    return Err(no(
                        409,
                        codes::STS_VC_0197,
                        "The credential's status was changed at the same \
                         moment. Read it again.",
                    ))
                }
            }
        }
        Ok(pretty(
            200,
            JSON,
            &json!({ "credentialId": id, "credentialStatus": entry,
                     "status": set }),
        ))
    }

    /// `GET /vc-api/resolve`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_resolve(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        match self.vc_api_door(asked, SCOPE_VERIFY).await {
            Ok(()) => sent(self.vc_api_resolved(asked).await),
            Err(refused) => refused,
        }
    }

    async fn vc_api_resolved(&self, asked: &Arrived) -> Told {
        let query = query_of(
            asked,
            &["did", "accept", "versionId", "versionTime"],
            Some(("function", &["resolve", "resolveRepresentation"])),
        )?;
        let given = |name: &str| text_of(&query, name);
        let did = given("did").unwrap_or_default();
        let accept = given("accept");
        let version = VersionAsked {
            version_id: given("versionId"),
            version_time: given("versionTime"),
        };
        let dids = self.own_dids(&asked.base).await.map_err(broken)?;
        let resolver = Resolver::new(&dids);
        if given("function").as_deref() == Some("resolveRepresentation") {
            let stream = resolver
                .resolve_representation(&did, accept.as_deref(), &version)
                .await
                .map_err(broken)?;
            let body = json!({
                "didDocumentStream": stream.content,
                "didResolutionMetadata": metadata_of(&stream),
                "didDocumentMetadata": stream.metadata,
            });
            return Ok(resolved(stream.error.as_ref(), true, &body));
        }
        let found = resolver
            .resolve(&did, accept.as_deref(), &version)
            .await
            .map_err(broken)?;
        let said = found.error.as_ref().map_or_else(|| json!({}), error_of);
        let body = json!({
            "didDocument": found.document,
            "didResolutionMetadata": said,
            "didDocumentMetadata": found.metadata,
        });
        Ok(resolved(found.error.as_ref(), true, &body))
    }

    /// `GET /vc-api/dereference`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vc_api_dereference(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        match self.vc_api_door(asked, SCOPE_VERIFY).await {
            Ok(()) => sent(self.vc_api_dereferenced(asked).await),
            Err(refused) => refused,
        }
    }

    async fn vc_api_dereferenced(&self, asked: &Arrived) -> Told {
        let query = query_of(asked, &["didUrl", "accept"], None)?;
        let url = text_of(&query, "didUrl").unwrap_or_default();
        let accept = text_of(&query, "accept");
        let dids = self.own_dids(&asked.base).await.map_err(broken)?;
        let stream = Resolver::new(&dids)
            .dereference(&url, accept.as_deref())
            .await
            .map_err(broken)?;
        let body = json!({
            "dereferencingMetadata": metadata_of(&stream),
            "contentStream": stream.content,
            "contentMetadata": stream.metadata,
        });
        Ok(resolved(stream.error.as_ref(), false, &body))
    }
}

fn error_of(error: &DidError) -> Json {
    json!({ "error": error.error, "errorMessage": error.message })
}

fn metadata_of(stream: &Stream) -> Json {
    match &stream.error {
        Some(error) => error_of(error),
        None => json!({ "contentType": stream.content_type }),
    }
}

/// The status DID Resolution's error is answered with. A dereference does
/// not tell a representation it cannot make from another bad request.
fn resolved(
    error: Option<&DidError>,
    resolving: bool,
    body: &Json,
) -> Response {
    let Some(error) = error else {
        return pretty(200, JSON, body);
    };
    let status = match error.error.as_str() {
        "notFound" => 404,
        "methodNotSupported" => 501,
        "representationNotSupported" if resolving => 501,
        _ => 400,
    };
    sts_http::mark(pretty(status, JSON, body), codes::STS_VC_0109)
}

/// `validation.check(req, 'query', …)`: each parameter once and a text, or
/// one of a list.
fn query_of(
    asked: &Arrived,
    names: &[&str],
    one_of: Option<(&str, &[&str])>,
) -> Result<Map<String, Json>, No> {
    let mut params: Vec<Json> = names
        .iter()
        .map(|name| json!({ "name": name, "empty": true, "cap": "TEXT" }))
        .collect();
    params.extend(one_of.map(|(name, values)| {
        json!({ "name": name, "empty": true, "kind": "enum",
                "values": values })
    }));
    let given = sts_oauth::authorize::query_of(&asked.query);
    let endpoint = json!({ "params": params });
    sts_oauth::model::check_endpoint(&endpoint, &given, "query").map_err(
        |why| {
            let said = format!("Refused: {}", why.detail);
            no(400, codes::STS_VC_0108, said)
        },
    )
}
