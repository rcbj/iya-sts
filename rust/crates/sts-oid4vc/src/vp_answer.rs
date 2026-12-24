// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a wallet answers this Verifier with, and whom it signs in
//! (`vc_verifier.ts`'s `/oid4vp/response` and `vc_signin.ts`'s
//! completion).
//!
//! TWO THINGS HAPPEN ONCE, each by one atomic claim. [`Answers::admit`]
//! uses a transaction up for the answer in hand, before any of it is
//! verified, and only its [`Admitted`] can be verified. [`complete`] uses
//! up a sign-in that was answered well, and only it makes a [`SignedIn`].

use async_trait::async_trait;
use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::sentence::{Param, Sentence};
use sts_crypto::secrets::constant_time_equals;
use sts_oauth::dpop::thumbprint;
use sts_oauth::js::{encode_uri_component, node_segment_json, truthy};

use crate::checks::Checks;
use crate::configs::Format;
use crate::credential_request::People;
use crate::issued::{IssuedCredential, IssuedRow};
use crate::js;
use crate::mdoc::{MdocContext, MdocVerifier};
use crate::offers::{key_of, random_id};
use crate::person_did::ProvedKey;
use crate::ports::{Claimed, OneTimeValues, Randomness, Settings};
use crate::properties::CLAIM_SKEW_MS;
use crate::sd_jwt::{self, SdJwtVerifier};
use crate::siop::IdTokenReport;
use crate::status_codec::Reference;
use crate::vp_jwt::VpRequest;
use crate::vp_request::{
    DcApi, ResponseKeys, ResponseMode, SignIn, Transaction, Verdict,
    DC_API_PROTOCOL, RESPONSE_KID,
};
use crate::VcResult;

/// The transactions of the ambient realm. Their bound
/// (`oid4vp.maxTransactions`) is the store's, at the insert.
pub trait TransactionStore: Send + Sync {
    fn put(&self, transaction: &Transaction);
    fn get(&self, state: &str) -> Option<Transaction>;
}

/// A refusal at the response endpoint: `invalid_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerRefusal {
    pub description: String,
    pub code: ErrorCode,
}

fn refuse<T>(
    code: ErrorCode,
    description: impl Into<String>,
) -> Result<T, AnswerRefusal> {
    Err(AnswerRefusal {
        description: description.into(),
        code,
    })
}

/// An answer to a transaction, which no other answer can use. Only
/// [`Answers::admit`] makes one.
#[derive(Debug)]
pub struct Admitted {
    transaction: Transaction,
    body: Json,
    /// The kid of the key it was encrypted to, or empty.
    kid: String,
}

impl Admitted {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// The ID Token of a self-issued answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn id_token(&self) -> String {
        js::or_empty(self.body.get("id_token"))
    }

    /// What a wallet said of the error it refused with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refused_because(&self) -> String {
        js::or_empty(self.body.get("error_description"))
    }

    /// The error a wallet refused with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refused(&self) -> Option<String> {
        let error = self.body.get("error").filter(|one| truthy(Some(one)));
        error.map(|one| js::text(Some(one)))
    }
}

/// The state, or for an encrypted answer the kid, that says which cell
/// holds a transaction. It proves nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn state_named(form: &Json) -> String {
    match js::or_empty(form.get("state")) {
        state if !state.is_empty() => state,
        _ => kid_of(form["response"].as_str().unwrap_or("")),
    }
}

fn kid_of(jwe: &str) -> String {
    let first = jwe.split('.').next().unwrap_or("");
    let header = node_segment_json(first).unwrap_or_default();
    js::or_empty(header.get("kid"))
}

/// The state in the kid of a key: `dpj-<state>.<suffix>`.
fn state_of_kid(kid: &str) -> Option<&str> {
    let base = match kid.rsplit_once('.') {
        Some((base, suffix))
            if !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) =>
        {
            base
        }
        _ => kid,
    };
    base.strip_prefix(RESPONSE_KID)
}

const DC_ANSWERED: &str = "this sign-in has already been answered";

fn dc_api_of(tx: &Transaction) -> Option<&DcApi> {
    tx.sign_in.as_ref()?.dc_api.as_ref()
}

fn offered_key<'a>(tx: &'a Transaction, kid: &str) -> Option<&'a Json> {
    let keys = tx.request["client_metadata"]["jwks"]["keys"].as_array()?;
    keys.iter().find(|one| one["kid"] == kid && !kid.is_empty())
}

/// What a check made after the presentation's own answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Later {
    pub ok: bool,
    pub detail: String,
    pub code: Option<ErrorCode>,
}

/// The checks that ask something outside the presentation.
#[async_trait]
pub trait Standing: Send + Sync {
    /// Whether a certificate an administrator named as an issuer's is
    /// revoked (`revocationStatus.registeredVerdictFor()`).
    async fn issuer_certificate(&self, pem: &str) -> Later;
    /// Whether the credential is suspended or revoked
    /// (`vcStatus.checkPresented()`), by `oid4vp.requireStatusReference`.
    /// A status that cannot be read is not a good one.
    async fn status(&self, facts: &Facts) -> Later;
}

/// A presented `ldp_vc`. Its derived proofs need RDF canonicalization and
/// BBS signatures, which arrive through this.
#[async_trait]
pub trait LdpPresentations: Send + Sync {
    async fn verify(
        &self,
        presentation: &Json,
        transaction: &Transaction,
        audience: &str,
    ) -> (Checks, Facts);
}

/// What a presentation said, whatever format it was in. It proves nothing:
/// [`Presented::verified`] says whether every check passed.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub format: Format,
    pub vct: String,
    pub sub: String,
    pub claims: Map<String, Json>,
    pub disclosed: Vec<String>,
    pub extra_disclosed: Vec<String>,
    pub holder_jwk: Option<Json>,
    /// The digest of what the issuer signed, which the register of issued
    /// credentials is keyed by.
    pub credential_digest: String,
    pub credential_claims: Json,
    /// Where another issuer's certificate verified it.
    pub issuer_certificate_pem: Option<String>,
    pub anchor_certificate_pem: String,
    pub status_reference: Option<Reference>,
    /// An `ldp_vc`'s status entries and window.
    pub credential_status: Vec<Json>,
    pub valid_from: String,
    pub valid_until: String,
}

impl Facts {
    #[tracing::instrument(level = "trace")]
    pub fn empty(format: Format) -> Facts {
        Facts {
            format,
            vct: String::new(),
            sub: String::new(),
            claims: Map::new(),
            disclosed: Vec::new(),
            extra_disclosed: Vec::new(),
            holder_jwk: None,
            credential_digest: String::new(),
            credential_claims: Json::Null,
            issuer_certificate_pem: None,
            anchor_certificate_pem: String::new(),
            status_reference: None,
            credential_status: Vec::new(),
            valid_from: String::new(),
            valid_until: String::new(),
        }
    }
}

/// A presentation, and every check of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Presented {
    checks: Checks,
    facts: Facts,
    digest: String,
    /// Every check but the credential's status passed, and why that did
    /// not.
    status_refused: Option<Later>,
    revocation_refused: bool,
}

impl Presented {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn verified(&self) -> bool {
        self.checks.ok()
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn checks(&self) -> &Checks {
        &self.checks
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn facts(&self) -> &Facts {
        &self.facts
    }

    /// The code a refusal of it is recorded under.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refusal_code(&self) -> ErrorCode {
        let failed = self.checks.list().iter().filter(|one| !one.ok).count();
        if self.revocation_refused && failed == 1 {
            return codes::STS_PKI_0129;
        }
        match &self.status_refused {
            Some(later) => later.code.unwrap_or(codes::STS_VC_0072),
            None => codes::STS_VC_0041,
        }
    }
}

/// The one presentation an answer carries, and the format it was asked for
/// in. The error completes *vp_token is not the JSON object OID4VP section
/// 8.1 defines:*.
#[tracing::instrument(level = "debug", skip_all)]
pub fn presentation_in(
    vp_token: Option<&Json>,
    tx: &Transaction,
) -> Result<(Json, Format), String> {
    let parsed = match vp_token {
        Some(Json::String(text)) => {
            serde_json::from_str(text).unwrap_or(Json::Null)
        }
        Some(other) => other.clone(),
        None => Json::Null,
    };
    let signs_in = tx.sign_in.is_some();
    let answered: Vec<&(String, Format)> = tx
        .queries
        .iter()
        .filter(|(id, _)| parsed.get(id.as_str()).is_some())
        .collect();
    let (Some((id, format)), true) =
        (answered.first(), !signs_in || answered.len() == 1)
    else {
        let ids: Vec<&str> =
            tx.queries.iter().map(|(id, _)| id.as_str()).collect();
        let which = if signs_in {
            format!(
                "exactly one of the DCQL credential query ids ({})",
                ids.join(", ")
            )
        } else {
            format!("the DCQL credential query id (\"{}\")", ids.join(", "))
        };
        return Err(format!(
            "vp_token must be a JSON object keyed by {}, each value an array \
             of presentations.",
            which
        ));
    };
    let list = match &parsed[id.as_str()] {
        Json::Array(list) => list.clone(),
        one @ (Json::String(_) | Json::Object(_)) => vec![one.clone()],
        _ => Vec::new(),
    };
    match list.first() {
        Some(first) if !signs_in || list.len() == 1 => {
            Ok((first.clone(), *format))
        }
        _ => Err(format!(
            "the vp_token for \"{}\" must carry {}.",
            id,
            if signs_in {
                "exactly one presentation"
            } else {
                "a presentation"
            }
        )),
    }
}

/// The response endpoint's rules, over the ambient realm.
pub struct Answers<'a> {
    pub settings: &'a dyn Settings,
    pub store: &'a dyn TransactionStore,
    pub once: &'a dyn OneTimeValues,
    pub keys: &'a dyn ResponseKeys,
    pub random: &'a dyn Randomness,
    pub jose: &'a SdJwtVerifier<'a>,
    pub mdoc: &'a MdocVerifier,
    pub mdoc_anchors_pem: &'a str,
    pub ldp: &'a dyn LdpPresentations,
    pub standing: &'a dyn Standing,
    pub register: &'a dyn IssuedRegister,
    pub now_ms: i64,
}

impl Answers<'_> {
    /// Opens an encrypted answer, and answers its body and its key's kid.
    async fn opened(
        &self,
        form: &Json,
    ) -> Result<(Json, String), AnswerRefusal> {
        let plain = truthy(form.get("vp_token")) || truthy(form.get("error"));
        let Some(compact) = form["response"].as_str().filter(|_| !plain) else {
            return Ok((form.clone(), String::new()));
        };
        let kid = kid_of(compact);
        let tx = state_of_kid(&kid).and_then(|state| self.store.get(state));
        let offered = tx.filter(|tx| offered_key(tx, &kid).is_some());
        let Some(tx) = offered else {
            return refuse(
                codes::STS_VC_0096,
                format!(
                    "the encrypted response names no key of an Authorization \
                     Request outstanding here (its JWE kid is \"{}\").",
                    kid
                ),
            );
        };
        let read = match self.keys.open(&kid, compact).await {
            Ok(plain) => {
                serde_json::from_str::<Json>(&plain).map_err(|e| e.to_string())
            }
            Err(e) => Err(e.message),
        };
        match read {
            Ok(mut body) if body.is_object() => {
                if body.get("state").is_none() {
                    body["state"] = json!(tx.state);
                }
                // It answers the request its key was made for, and no other.
                if body["state"] != tx.state {
                    return refuse(
                        codes::STS_VC_0096,
                        "the encrypted response was encrypted to the key of \
                         another Authorization Request than its state names.",
                    );
                }
                Ok((body, kid))
            }
            Ok(_) => refuse(
                codes::STS_VC_0096,
                "the encrypted response could not be opened: it is not a \
                 JSON object",
            ),
            Err(why) => refuse(
                codes::STS_VC_0096,
                format!("the encrypted response could not be opened: {}", why),
            ),
        }
    }

    /// Finds the transaction an answer is for, and uses it up. `form` is
    /// the body posted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn admit(&self, form: &Json) -> Result<Admitted, AnswerRefusal> {
        let (body, kid) = self.opened(form).await?;
        let state = js::or_empty(body.get("state"));
        let found = self.store.get(&state);
        let Some(transaction) = found.filter(|tx| tx.expires_ms >= self.now_ms)
        else {
            return refuse(
                codes::STS_VC_0036,
                "Unknown or expired state: this Verifier has no such \
                 Authorization Request outstanding.",
            );
        };
        let asked = transaction.response_mode;
        let encrypted = !kid.is_empty();
        if (asked == ResponseMode::DirectPostJwt) != encrypted {
            return refuse(
                codes::STS_VC_0096,
                format!(
                    "This Authorization Request asked for response_mode {}, \
                     and the response {} encrypted (OpenID4VP section 8.3.1).",
                    asked.as_str(),
                    if encrypted { "is" } else { "is not" }
                ),
            );
        }
        self.use_up(&transaction).await?;
        Ok(Admitted {
            transaction,
            body,
            kid,
        })
    }

    /// The Digital Credentials API's answer (`answerDcApi()`), which the
    /// page of the origin the request named posts: a `DigitalCredential`,
    /// or its JSON.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn admit_dc_api(
        &self,
        state: &str,
        posted_from: &str,
        response: &Json,
    ) -> Result<Admitted, AnswerRefusal> {
        let found = self.store.get(state);
        let found = found.filter(|tx| tx.expires_ms >= self.now_ms);
        let offered = found.and_then(|tx| Some((dc_api_of(&tx)?.clone(), tx)));
        let Some((dc, mut transaction)) = offered else {
            return refuse(
                codes::STS_VC_0083,
                "this sign-in was not offered through the Digital \
                 Credentials API",
            );
        };
        if transaction.verdict.is_some() {
            return refuse(codes::STS_VC_0057, DC_ANSWERED);
        }
        if posted_from != dc.origin {
            return refuse(
                codes::STS_VC_0074,
                format!(
                    "the answer was posted for origin \"{}\", and the \
                     request named \"{}\"",
                    posted_from, dc.origin
                ),
            );
        }
        let body = self.dc_api_data(&dc, response).await?;
        self.use_up(&transaction).await.map_err(|refused| {
            if refused.code == codes::STS_VC_0057 {
                AnswerRefusal {
                    description: DC_ANSWERED.to_string(),
                    ..refused
                }
            } else {
                refused
            }
        })?;
        if let Some(sign_in) = &mut transaction.sign_in {
            sign_in.via_dc_api = true;
        }
        Ok(Admitted {
            transaction,
            body,
            kid: String::new(),
        })
    }

    async fn dc_api_data(
        &self,
        dc: &DcApi,
        response: &Json,
    ) -> Result<Json, AnswerRefusal> {
        let mismatch = |why: String| refuse::<Json>(codes::STS_VC_0073, why);
        let credential = match response {
            Json::String(text) => {
                serde_json::from_str(text).unwrap_or_default()
            }
            other => other.clone(),
        };
        let data = &credential["data"];
        if credential["protocol"] != DC_API_PROTOCOL
            || !(data.is_object() || data.is_array())
        {
            return mismatch(format!(
                "the answer is not a {} DigitalCredential ({{ protocol, data \
                 }})",
                DC_API_PROTOCOL
            ));
        }
        if truthy(data.get("error")) {
            return Ok(data.clone());
        }
        if !dc.encrypted {
            return match data.get("response") {
                None => Ok(data.clone()),
                Some(_) => mismatch(
                    "this request asked for an unencrypted response (dc_api), \
                     and the answer is encrypted"
                        .to_string(),
                ),
            };
        }
        let Some(compact) = data["response"].as_str() else {
            return mismatch(
                "this request asked for an encrypted response (dc_api.jwt), \
                 and the answer carries no `response`"
                    .to_string(),
            );
        };
        let named = kid_of(compact);
        let kid = match dc.kids.first() {
            Some(first) if named.is_empty() => first,
            _ => &named,
        };
        let unopened = "the encrypted response could not be opened: ";
        if !dc.kids.contains(kid) {
            return mismatch(format!(
                "{}the JWE kid \"{}\" names none of the keys this request \
                 offered",
                unopened, kid
            ));
        }
        let read = match self.keys.open(kid, compact).await {
            Ok(plain) => {
                serde_json::from_str::<Json>(&plain).map_err(|e| e.to_string())
            }
            Err(e) => Err(e.message),
        };
        read.or_else(|why| mismatch(format!("{}{}", unopened, why)))
    }

    async fn use_up(&self, tx: &Transaction) -> Result<(), AnswerRefusal> {
        let answered = |signs_in: bool| {
            if signs_in {
                "This Authorization Request is a sign-in and has already \
                 been answered. Start the sign-in again for a new one."
            } else {
                "This Authorization Request has already been answered. Make a \
                 new one."
            }
        };
        let signs_in = tx.sign_in.is_some();
        if tx.verdict.is_some() {
            return refuse(codes::STS_VC_0057, answered(signs_in));
        }
        let ttl_ms = (tx.expires_ms - self.now_ms).max(0) + CLAIM_SKEW_MS;
        match self.once.claim("oid4vp.answer", &tx.state, ttl_ms).await {
            Claimed::First => Ok(()),
            Claimed::Used => refuse(codes::STS_VC_0057, answered(signs_in)),
            Claimed::Unavailable(why) => {
                tracing::error!(
                    "{}oid4vp: whether an Authorization Request was already \
                     answered could not be asked of the claim store ({}). \
                     The answer is refused.",
                    tag(codes::STS_VC_0063),
                    why
                );
                refuse(
                    codes::STS_VC_0063,
                    "this Verifier could not confirm that the Authorization \
                     Request is unanswered; start again.",
                )
            }
        }
    }

    /// `verifyAnswer()`: the presentation of an answer, by every check, or
    /// why it carries none. CPU work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify(
        &self,
        admitted: &Admitted,
        audience: &str,
        by_origin: bool,
    ) -> VcResult<Result<Presented, String>> {
        let tx = &admitted.transaction;
        let found = presentation_in(admitted.body.get("vp_token"), tx);
        let (presentation, format) = match found {
            Ok(found) => found,
            Err(why) => return Ok(Err(why)),
        };
        let text = js::text(Some(&presentation));
        let now_s = self.now_ms.div_euclid(1000);
        let binding_max_age_s = self.settings.number("oid4vp.kbMaxAgeS");
        let mut facts = Facts::empty(format);
        let checks = match format {
            Format::LdpVc => {
                let read = self.ldp.verify(&presentation, tx, audience).await;
                facts = Facts { format, ..read.1 };
                read.0
            }
            Format::JwtVcJson => {
                let asked = VpRequest {
                    nonce: &tx.nonce,
                    audience,
                    requested: &tx.requested,
                    binding_max_age_s,
                    now_s,
                };
                let read = self.jose.verify_vp_jwt(&text, &asked).await;
                let held = read.contents;
                facts.sub = held.sub;
                facts.claims = held.claims;
                facts.disclosed = held.disclosed;
                facts.extra_disclosed = held.extra_disclosed;
                facts.holder_jwk = held.holder_jwk;
                facts.credential_digest = key_of(&held.credential)?;
                facts.credential_claims = held.credential_claims;
                facts.issuer_certificate_pem = held.issuer_certificate_pem;
                read.checks
            }
            Format::SdJwtVc => {
                let configured = self.settings.text("oid4vp.expectedVct");
                let own_vct = !tx.expected_vct.is_empty();
                let vct = [&tx.expected_vct, &configured]
                    .into_iter()
                    .find(|one| !one.is_empty())
                    .map_or(crate::configs::VCT, String::as_str);
                let asked = sd_jwt::Request {
                    nonce: &tx.nonce,
                    audience,
                    by_origin,
                    vct,
                    own_vct,
                    requested: &tx.requested,
                    binding_max_age_s,
                    now_s,
                };
                let read = self.jose.verify(&text, &asked).await;
                let held = read.contents;
                facts.vct = held.vct;
                facts.sub = held.sub;
                facts.claims = held.claims;
                facts.disclosed = held.disclosed;
                facts.extra_disclosed = held.extra_disclosed;
                facts.holder_jwk = held.holder_jwk;
                facts.credential_digest = key_of(&held.issuer_jwt)?;
                facts.credential_claims = held.credential_claims;
                facts.issuer_certificate_pem = held.issuer_certificate_pem;
                read.checks
            }
            Format::MsoMdoc => {
                self.mdoc_facts(admitted, &text, &mut facts).await?
            }
        };
        let mut presented = Presented {
            checks,
            facts,
            digest: key_of(&match &presentation {
                Json::String(text) => text.clone(),
                other => js::stringify(Some(other)),
            })?,
            status_refused: None,
            revocation_refused: false,
        };
        self.stand(&mut presented, tx.sign_in.is_some()).await;
        Ok(Ok(presented))
    }

    /// The same of an answer to [`Answers::admit_dc_api`], whose audience is
    /// the origin, written with a slash after it by some wallets.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify_dc_api(
        &self,
        admitted: &Admitted,
    ) -> VcResult<Result<Presented, String>> {
        let origin = dc_api_of(admitted.transaction());
        let origin = origin.map_or("", |dc| dc.origin.as_str());
        let audience = format!("origin:{}", origin);
        let slashed = format!("{}/", audience);
        let first = self.verify(admitted, &audience, true).await?;
        let was_slashed = |one: &crate::checks::Check| {
            let name = one.name.to_lowercase();
            (name.contains("audience") || name.contains("domain"))
                && one.detail.contains(&slashed)
        };
        match &first {
            Ok(read)
                if !read.verified()
                    && read
                        .checks
                        .list()
                        .iter()
                        .filter(|one| !one.ok)
                        .all(was_slashed) =>
            {
                self.verify(admitted, &slashed, true).await
            }
            _ => Ok(first),
        }
    }

    async fn mdoc_facts(
        &self,
        admitted: &Admitted,
        text: &str,
        facts: &mut Facts,
    ) -> VcResult<Checks> {
        let tx = &admitted.transaction;
        let encrypted = tx.response_mode == ResponseMode::DirectPostJwt;
        let used = if encrypted {
            offered_key(tx, &admitted.kid).and_then(thumbprint)
        } else {
            None
        };
        let question = tx.mdoc.clone();
        let (doctype, namespace, elements) = question
            .map(|one| (one.doctype, one.namespace, one.elements))
            .unwrap_or_default();
        let read = self
            .mdoc
            .verify(
                text,
                &MdocContext {
                    client_id: &tx.client_id,
                    nonce: &tx.nonce,
                    response_uri: &tx.response_uri,
                    jwk_thumbprint: used
                        .as_deref()
                        .map(sts_oauth::js::node_base64url),
                    doctype: &doctype,
                    namespace: &namespace,
                    elements,
                    anchors_pem: self.mdoc_anchors_pem,
                    now_ms: self.now_ms,
                },
            )
            .await;
        let mut checks = read.checks;
        if encrypted && used.is_none() {
            checks.add(
                "Response encryption key",
                false,
                "the response names no key this request offered, so the \
                 session transcript cannot be built.",
            );
        }
        let held = read.contents;
        facts.claims = held.claims;
        facts.disclosed = held.disclosed;
        facts.extra_disclosed = held.extra_disclosed;
        facts.holder_jwk = held.holder_jwk;
        facts.credential_digest = key_of(&held.signed_object)?;
        facts.anchor_certificate_pem = held.anchor_certificate_pem;
        facts.issuer_certificate_pem =
            Some(held.issuer_certificate_pem).filter(|pem| !pem.is_empty());
        facts.status_reference = held.status;
        Ok(checks)
    }

    /// The issuer certificate's revocation and the credential's status,
    /// each asked only of a presentation that verified so far.
    async fn stand(&self, presented: &mut Presented, signs_in: bool) {
        if !presented.verified() {
            return;
        }
        let facts = &presented.facts;
        if let Some(pem) = &facts.issuer_certificate_pem {
            let answer = self.standing.issuer_certificate(pem).await;
            presented.revocation_refused = !answer.ok;
            presented.checks.add(
                "Issuer certificate revocation",
                answer.ok,
                answer.detail,
            );
            if !answer.ok {
                return;
            }
        }
        let withheld =
            facts.format == Format::LdpVc && facts.credential_status.is_empty();
        let answer = if withheld {
            self.withheld_status(signs_in)
        } else {
            let mut answer = self.standing.status(facts).await;
            let own = facts.issuer_certificate_pem.is_none();
            if !answer.ok && own && facts.format != Format::LdpVc {
                let row = self.register.lookup(&facts.credential_digest);
                let why = row.and_then(|row| {
                    self.register.disowned(&row, &row.credentials)
                });
                if let Some(why) = why {
                    answer.detail += &format!(" — why: {}", why.reason);
                }
            }
            answer
        };
        presented.checks.add(
            "Credential status",
            answer.ok,
            answer.detail.clone(),
        );
        if !answer.ok {
            presented.status_refused = Some(answer);
        }
    }

    /// An `ldp_vc` that did not disclose its status entry.
    fn withheld_status(&self, signs_in: bool) -> Later {
        let policy = match self.settings.text("oid4vp.requireStatusReference") {
            policy if policy.is_empty() => "all".to_string(),
            policy => policy,
        };
        let detail = if signs_in {
            "no status entry was disclosed; the sign-in register holds this \
             credential's status."
                .to_string()
        } else if policy == "off" {
            "no status entry was disclosed, and oid4vp.requireStatusReference \
             is off (development only)."
                .to_string()
        } else {
            let detail = format!(
                "the presentation disclosed no credentialStatus entry, though \
                 the request asked for it: every ldp_vc this realm issues \
                 carries one, so it was withheld, and a credential whose \
                 status is withheld could be one that was revoked \
                 (oid4vp.requireStatusReference is {})",
                policy
            );
            return Later {
                ok: false,
                detail,
                code: Some(codes::STS_VC_0089),
            };
        };
        Later {
            ok: true,
            detail,
            code: None,
        }
    }

    /// Records what came of an answer, and answers the code the browser
    /// returns with where it signs somebody in: 24 random bytes, kept as
    /// their digest. Neither the presentation nor an ID Token is kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record(
        &self,
        admitted: Admitted,
        verdict: Verdict,
        outcome: Option<Outcome>,
    ) -> VcResult<Option<String>> {
        let mut transaction = admitted.transaction;
        transaction.verdict = Some(verdict);
        let mut response_code = None;
        if let Some(sign_in) = &mut transaction.sign_in {
            if outcome.as_ref().is_some_and(|one| one.person().is_ok()) {
                let code = random_id(self.random, 24)?;
                sign_in.response_code_digest = key_of(&code)?;
                response_code = Some(code);
            }
            sign_in.outcome = outcome;
        }
        self.store.put(&transaction);
        Ok(response_code)
    }
}

/// What is recorded of a presentation.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verdict_of(presented: &Presented, now_ms: i64) -> Verdict {
    let facts = &presented.facts;
    Verdict {
        ok: presented.verified(),
        at_ms: now_ms,
        checks: presented.checks.clone(),
        claims: facts.claims.clone(),
        disclosed: facts.disclosed.clone(),
        extra_disclosed: facts.extra_disclosed.clone(),
        vct: facts.vct.clone(),
        sub: facts.sub.clone(),
        format: facts.format.as_str().to_string(),
        presentation_digest: presented.digest.clone(),
        ..Verdict::default()
    }
}

/// `answerSelfIssued()`'s rule for an answer of both kinds: the ID Token
/// and the presentation are one holder's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn one_holder(
    id_token: &IdTokenReport,
    presented: &Presented,
    checks: &mut Checks,
) -> bool {
    let presenter = presented.facts.holder_jwk.as_ref().and_then(thumbprint);
    let same = id_token.verified().is_some_and(|one| {
        presented.verified()
            && !one.key_thumbprint().is_empty()
            && presenter.as_deref() == Some(one.key_thumbprint())
    });
    checks.add(
        "id_token subject is the holder",
        same,
        if same {
            id_token.subject().to_string()
        } else {
            "the ID Token and the presentation were signed by different keys"
                .to_string()
        },
    )
}

/// Why a credential signs nobody in any more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disowned {
    pub reason: String,
    /// Whether another one may be issued, or this one reinstated.
    pub reissue: bool,
}

/// The register of issued credentials, which answers no expired row.
pub trait IssuedRegister: Send + Sync {
    /// By the digest of what was signed.
    fn lookup(&self, credential_digest: &str) -> Option<IssuedRow>;
    /// Every row of an `ldp_vc` holder's key.
    fn lookup_holder(&self, jkt: &str) -> Vec<IssuedRow>;
    /// `disownedFact()`: a sign-out, a removal, a revocation or a status.
    fn disowned(
        &self,
        row: &IssuedRow,
        candidates: &[IssuedCredential],
    ) -> Option<Disowned>;
}

/// An error code in a stored row.
mod code_text {
    use serde::{Deserialize, Deserializer, Serializer};
    use sts_core::errors::{known, ErrorCode};

    // A hot path of one line: no span.
    pub fn serialize<S: Serializer>(
        code: &ErrorCode,
        to: S,
    ) -> Result<S::Ok, S::Error> {
        to.serialize_str(code.as_str())
    }

    // A hot path of one line: no span.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<ErrorCode, D::Error> {
        let text = String::deserialize(from)?;
        known(&text).ok_or_else(|| serde::de::Error::custom("no such code"))
    }
}

/// Why nobody is signed in: a sentence of the catalog, and what fills it.
/// With no `key` the one parameter, `reason`, is the sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Refused {
    #[serde(with = "code_text")]
    pub code: ErrorCode,
    pub key: Cow<'static, str>,
    pub params: Vec<(Cow<'static, str>, String)>,
    pub reissue: bool,
}

impl Refused {
    /// As it is said to a person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sentence(&self) -> Sentence {
        if self.key.is_empty() {
            let why = self.params.first().map_or("", |(_, why)| why.as_str());
            return Sentence::plain(why);
        }
        let params: Vec<(&str, Param)> = self
            .params
            .iter()
            .map(|(name, value)| (name.as_ref(), Param::from(value)))
            .collect();
        Sentence::say(&self.key, &params)
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn new(
        code: ErrorCode,
        key: &'static str,
        params: Vec<(&'static str, String)>,
    ) -> Refused {
        let params = params.into_iter();
        Refused {
            code,
            key: Cow::Borrowed(key),
            params: params.map(|(n, v)| (Cow::Borrowed(n), v)).collect(),
            reissue: false,
        }
    }
}

/// Whom an answer names, and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Person {
    pub username: String,
    pub subject: String,
    pub amr: Vec<Cow<'static, str>>,
    pub acr: Cow<'static, str>,
    pub key_storage: Cow<'static, str>,
    pub format: String,
    /// The kind of key a credential is bound to: `EC P-256`.
    #[serde(default)]
    pub holder_key: String,
    /// For an enrolment, the key that was proved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proved: Option<ProvedKey>,
}

/// Whom a sign-in's answer signs in, or why nobody. Only an answer that
/// verified names anybody. It is read back from this service's own store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome(Result<Person, Refused>);

impl Outcome {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn refused(refused: Refused) -> Outcome {
        Outcome(Err(refused))
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn person(&self) -> Result<&Person, &Refused> {
        self.0.as_ref()
    }

    /// The wallet answered with an error of its own.
    #[tracing::instrument(level = "debug")]
    pub fn declined(error: &str) -> Outcome {
        Outcome(Err(Refused::new(
            codes::STS_VC_0037,
            "refusals.wallet.declined",
            vec![("error", error.to_string())],
        )))
    }

    /// The ID Token and the presentation were not one holder's.
    #[tracing::instrument(level = "debug")]
    pub fn not_one_holder() -> Outcome {
        Outcome(Err(Refused::new(
            codes::STS_VC_0090,
            "refusals.wallet.notOneHolder",
            Vec::new(),
        )))
    }

    /// For a module that verified the answer.
    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) fn signs_in(person: Person) -> Outcome {
        Outcome(Ok(person))
    }
}

/// `signInOutcome()`: whom a verified presentation of a credential THIS
/// REALM issued signs in. `None` is an answer that carried none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in_outcome(
    presented: Option<&Presented>,
    register: &dyn IssuedRegister,
    people: &dyn People,
) -> Outcome {
    Outcome(whom(presented, register, people))
}

fn whom(
    presented: Option<&Presented>,
    register: &dyn IssuedRegister,
    people: &dyn People,
) -> Result<Person, Refused> {
    let refuse = |code, key| Err(Refused::new(code, key, Vec::new()));
    let standing =
        |one: &&Presented| one.verified() || one.status_refused.is_some();
    let Some(presented) = presented.filter(standing) else {
        return refuse(
            codes::STS_VC_0061,
            "refusals.wallet.presentationNotVerified",
        );
    };
    let facts = &presented.facts;
    let format = facts.format;
    if facts.issuer_certificate_pem.is_some() && format != Format::MsoMdoc {
        return refuse(codes::STS_VC_0058, "refusals.wallet.anotherIssuer");
    }
    let jkt = facts.holder_jwk.as_ref().and_then(thumbprint);
    let jkt = jkt.unwrap_or_default();
    let mismatch = |key| refuse(codes::STS_VC_0066, key);
    let not_issued = Refused::new(
        codes::STS_VC_0059,
        "refusals.wallet.notIssuedHere",
        vec![],
    );
    let (row, candidates) = if format == Format::LdpVc {
        let rows = if jkt.is_empty() {
            Vec::new()
        } else {
            register.lookup_holder(&jkt)
        };
        let Some(row) = rows.first().cloned() else {
            return Err(not_issued);
        };
        if rows.iter().any(|one| one.subject != row.subject) {
            return mismatch("refusals.wallet.keyForSeveralPeople");
        }
        let window = |one: &&IssuedCredential| {
            !facts.valid_from.is_empty()
                && !facts.valid_until.is_empty()
                && one.valid_from == facts.valid_from
                && one.valid_until == facts.valid_until
        };
        let held: Vec<IssuedCredential> =
            row.credentials.iter().filter(window).cloned().collect();
        if held.is_empty() {
            return Err(not_issued);
        }
        (row, held)
    } else {
        let row = register
            .lookup(&facts.credential_digest)
            .ok_or(not_issued)?;
        let sub = &facts.sub;
        let named = format == Format::MsoMdoc
            || *sub == row.subject
            || (!sub.is_empty()
                && row.credentials.iter().any(|one| one.holder_did == *sub));
        if !named || jkt.is_empty() || jkt != row.jkt {
            return mismatch(if format == Format::MsoMdoc {
                "refusals.wallet.mdocKeyMismatch"
            } else {
                "refusals.wallet.credentialMismatch"
            });
        }
        let held = row.credentials.clone();
        (row, held)
    };
    if let Some(disowned) = register.disowned(&row, &candidates) {
        return Err(Refused {
            reissue: disowned.reissue,
            ..Refused::new(
                codes::STS_VC_0071,
                if disowned.reissue {
                    "refusals.wallet.disownedReissue"
                } else {
                    "refusals.wallet.disownedReinstate"
                },
                vec![("reason", disowned.reason)],
            )
        });
    }
    if let Some(status) = &presented.status_refused {
        let code = status.code.unwrap_or(codes::STS_VC_0072);
        return Err(if status.detail.is_empty() {
            Refused::new(
                code,
                "refusals.wallet.statusRevokedOrSuspended",
                Vec::new(),
            )
        } else {
            Refused::new(
                code,
                "refusals.wallet.statusNotGood",
                vec![("detail", status.detail.clone())],
            )
        });
    }
    let username = people.name_for_subject(&row.subject);
    if username.is_empty() || people.subject_for_name(&username) != row.subject
    {
        return refuse(codes::STS_VC_0060, "refusals.wallet.entryGone");
    }
    let (amr, acr, key_storage) = assurance(&candidates);
    Ok(Person {
        username,
        subject: row.subject,
        amr,
        acr,
        key_storage,
        format: format.as_str().to_string(),
        holder_key: facts.holder_jwk.as_ref().map(kind_of).unwrap_or_default(),
        proved: None,
    })
}

fn kind_of(jwk: &Json) -> String {
    let said = |name: &str| js::or_empty(jwk.get(name));
    let curve = match said("crv") {
        crv if crv.is_empty() => said("alg"),
        crv => crv,
    };
    format!("{} {}", said("kty"), curve).trim_end().to_string()
}

const LEVELS: [&str; 5] = [
    "",
    "iso_18045_basic",
    "iso_18045_enhanced-basic",
    "iso_18045_moderate",
    "iso_18045_high",
];

/// `assuranceOf()`: what the weakest of the credentials it may have been
/// says of the key.
fn assurance(
    candidates: &[IssuedCredential],
) -> (Vec<Cow<'static, str>>, Cow<'static, str>, Cow<'static, str>) {
    let rank = |values: &[String]| {
        let ranks = values.iter().map(|value| {
            LEVELS.iter().position(|one| one == value).unwrap_or(0)
        });
        ranks.max().unwrap_or(0)
    };
    let weakest = |of: &dyn Fn(&IssuedCredential) -> usize| {
        candidates.iter().map(of).min().unwrap_or(0)
    };
    let storage = weakest(&|one| rank(&one.key_storage));
    let user = weakest(&|one| rank(&one.user_authentication));
    let mut amr = vec![Cow::Borrowed("pop")];
    let hardware = storage >= 3;
    let two_factors = hardware && user >= 3;
    if hardware {
        amr.push(Cow::Borrowed("hwk"));
    }
    if two_factors {
        amr.push(Cow::Borrowed("mfa"));
    }
    let acr = if two_factors { "mfa" } else { "1" };
    (amr, Cow::Borrowed(acr), Cow::Borrowed(LEVELS[storage]))
}

/// `afterResponseUri()`: where the wallet sends the browser: back to a
/// sign-in, or to the page the request was started with.
/// `hides_step_ids` is `mode.hidesStepIds()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn return_address(
    base: &str,
    tx: &Transaction,
    response_code: &str,
    hides_step_ids: bool,
) -> String {
    let named = tx.sign_in.as_ref();
    let Some(one) = named.filter(|one| !one.complete_path.is_empty()) else {
        return tx.completion_uri.clone();
    };
    let (page, asked) = match one.complete_path.split_once('?') {
        Some((page, asked)) => (page, format!("{}&", asked)),
        None => (one.complete_path.as_str(), String::new()),
    };
    let code = if response_code.is_empty() {
        String::new()
    } else {
        format!("&response_code={}", encode_uri_component(response_code))
    };
    format!(
        "{}{}{}{}authn={}&state={}{}",
        base,
        page,
        if hides_step_ids { '#' } else { '?' },
        asked,
        encode_uri_component(&one.authn_id),
        encode_uri_component(&tx.state),
        code
    )
}

/// What a browser asks with when it comes back.
pub struct Returning<'a> {
    /// The pending sign-in, which the caller found is still pending.
    pub authn_id: &'a str,
    /// The second-factor step, or empty.
    pub mfa_id: &'a str,
    /// The cookie that binds the sign-in to the browser that started it.
    pub binding: &'a str,
    /// `None` where it only polls.
    pub response_code: Option<&'a str>,
    /// For an enrolment, who is signed in at the portal now.
    pub enrolling: Option<&'a str>,
}

/// A sign-in that is finished: once, in the browser that started it. Only
/// [`complete`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIn {
    person: Person,
}

impl SignedIn {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn person(&self) -> &Person {
        &self.person
    }
}

/// A key its person's wallet proved, to be enrolled for them or to act on
/// a DID published for them: once, in the browser that asked. It is no
/// sign-in. Only [`complete`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proved {
    username: String,
    key: ProvedKey,
    did_act: String,
    location: Json,
}

impl Proved {
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn username(&self) -> &str {
        &self.username
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn subject(&self) -> &str {
        &self.key.subject
    }

    #[tracing::instrument(level = "trace", skip_all)]
    pub fn key(&self) -> &ProvedKey {
        &self.key
    }

    /// The act on a published DID it was proved for, or empty.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn did_act(&self) -> &str {
        &self.did_act
    }

    /// `VcSignin.locationOf()`: where the wallet was.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn location(&self) -> &Json {
        &self.location
    }
}

/// What a browser that comes back is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Returned {
    /// The wallet has not answered yet.
    Wait,
    SignedIn(SignedIn),
    Proved(Proved),
}

fn is_held(value: &str, digest: &str) -> VcResult<bool> {
    Ok(!value.is_empty()
        && !digest.is_empty()
        && constant_time_equals(key_of(value)?.as_bytes(), digest.as_bytes()))
}

/// `VcSignin.admitted()`: the transaction, for the browser that started it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn admitted(
    state: &str,
    asked: &Returning<'_>,
    store: &dyn TransactionStore,
    now_ms: i64,
) -> VcResult<Result<(Transaction, SignIn), Refused>> {
    let refuse = |code, key| Ok(Err(Refused::new(code, key, Vec::new())));
    let found = store.get(state).filter(|tx| tx.expires_ms >= now_ms);
    let Some(tx) = found else {
        return refuse(codes::STS_VC_0056, "refusals.wallet.neverStarted");
    };
    let ours = tx.sign_in.clone().filter(|one| {
        !asked.authn_id.is_empty()
            && one.authn_id == asked.authn_id
            && one.mfa_id == asked.mfa_id
            && one.enrol.is_empty() == asked.enrolling.is_none()
    });
    let Some(sign_in) = ours else {
        return refuse(codes::STS_VC_0056, "refusals.wallet.neverStarted");
    };
    if !is_held(asked.binding, &sign_in.binding_digest)? {
        tracing::warn!(
            "{}oid4vp-signin: a transaction was asked about by a browser \
             that did not start it. Refused.",
            tag(codes::STS_VC_0055)
        );
        return refuse(codes::STS_VC_0055, "refusals.wallet.otherBrowser");
    }
    if sign_in.completed {
        return refuse(codes::STS_VC_0062, "refusals.wallet.alreadyUsed");
    }
    if let Some(person) = asked.enrolling {
        if person.to_lowercase() != sign_in.enrol.to_lowercase() {
            return refuse(
                codes::STS_VC_0093,
                "refusals.wallet.enrolSignedOut",
            );
        }
    }
    Ok(Ok((tx, sign_in)))
}

/// `VcSignin.finish()`, of a transaction [`admitted`] finds.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn complete(
    state: &str,
    asked: &Returning<'_>,
    store: &dyn TransactionStore,
    once: &dyn OneTimeValues,
    now_ms: i64,
) -> VcResult<Result<Returned, Refused>> {
    let refuse = |code, key| Ok(Err(Refused::new(code, key, Vec::new())));
    let (mut tx, mut sign_in) = match admitted(state, asked, store, now_ms)? {
        Ok(found) => found,
        Err(refused) => return Ok(Err(refused)),
    };
    if let Some(code) = asked.response_code {
        if !is_held(code, &sign_in.response_code_digest)? {
            return refuse(
                codes::STS_VC_0065,
                "refusals.wallet.responseCodeMismatch",
            );
        }
    }
    let person = match (&tx.verdict, &sign_in.outcome) {
        (Some(_), Some(outcome)) => match outcome.person() {
            Ok(person) => person.clone(),
            Err(refused) => return Ok(Err(refused.clone())),
        },
        _ => return Ok(Ok(Returned::Wait)),
    };
    let ttl_ms = (tx.expires_ms - now_ms).max(0) + CLAIM_SKEW_MS;
    match once.claim("oid4vp.sign-in", &tx.state, ttl_ms).await {
        Claimed::First => {}
        Claimed::Used => {
            return refuse(codes::STS_VC_0062, "refusals.wallet.alreadyUsed")
        }
        Claimed::Unavailable(why) => {
            tracing::error!(
                "{}oid4vp-signin: the claim store could not be asked about a \
                 transaction ({}); refused rather than finished unproven.",
                tag(codes::STS_VC_0063),
                why
            );
            return refuse(
                codes::STS_VC_0063,
                "refusals.wallet.notFinishedTryShortly",
            );
        }
    }
    let (did_act, location) = (sign_in.did_act.clone(), sign_in.location());
    sign_in.completed = true;
    tx.sign_in = Some(sign_in);
    store.put(&tx);
    Ok(Ok(if asked.enrolling.is_some() {
        let Some(key) = person.proved else {
            return refuse(
                codes::STS_VC_0094,
                "refusals.wallet.nobodySignedIn",
            );
        };
        Returned::Proved(Proved {
            username: person.username,
            key,
            did_act,
            location,
        })
    } else {
        Returned::SignedIn(SignedIn { person })
    }))
}
