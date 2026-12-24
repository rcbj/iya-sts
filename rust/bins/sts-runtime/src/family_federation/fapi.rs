// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THIS SERVICE SIGNS AS A PARTNER'S CLIENT: a request object, by
//! value or for the partner to fetch, and what a FAPI profile adds — the
//! pushed request, private_key_jwt, DPoP, and a signed answer opened.
//!
//! Whatever is sent twice is signed twice: a partner refuses the second use
//! of an assertion's `jti` (RFC 7523 section 3).

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::time::now_ms_f64;
use sts_crypto::algorithms::Surface;
use sts_crypto::jws::{sign_jws, SignOptions};
use sts_crypto::signature_policy;
use sts_federation::providers::Issuers;
use sts_federation::record::Record;
use sts_federation::relying::asks::Parameters;
use sts_federation::relying::fapi::{self, Profile};
use sts_federation::relying::flow::{Flow, Started};
use sts_federation::relying::jwt::Expected;
use sts_federation::relying::oauth::{self, Sent, TokenRequest};
use sts_federation::relying::{Refused, Said};
use sts_federation::surface;

use super::dial::Fetched;
use super::start::overlay;
use super::{failed, Step, Turn};

fn now_s() -> i64 {
    (now_ms_f64() / 1000.0).floor() as i64
}

/// Why a request object or an assertion was not made.
fn not_signed(code: ErrorCode, why: String) -> Box<Refused> {
    let what = match code {
        codes::STS_FED_0245 => "refusals.federation.what.fapiNotSigned",
        _ => "refusals.federation.what.requestObjectNotSigned",
    };
    Refused::new(500, code, Said::Message(what, Vec::new()), why)
}

/// Sends once, and once more where the partner answers that it wants
/// another nonce in the proof. The same nonce again is not sent again.
/// Answers what came, and the nonce to begin with next time.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn with_nonce(
    held: &str,
    mut send: impl FnMut(&str) -> Fetched,
) -> (Fetched, String) {
    let mut answer = send(held);
    let mut nonce = held.to_string();
    if !answer.nonce.is_empty() && answer.nonce != held {
        nonce.clone_from(&answer.nonce);
        let asks = fapi::asks_for_nonce(&answer.json, &answer.challenge);
        if !answer.ok && asks {
            answer = send(&nonce);
            if !answer.nonce.is_empty() {
                nonce.clone_from(&answer.nonce);
            }
        }
    }
    (answer, nonce)
}

impl Turn<'_> {
    /// `signJwtAs()`: claims under this realm's key for an algorithm.
    #[tracing::instrument(level = "debug", skip(self, claims))]
    pub fn sign(
        &self,
        claims: Map<String, Json>,
        algorithm: &str,
        typ: &str,
    ) -> Result<String, String> {
        let policy = signature_policy::installed();
        if let Some(cause) = policy.sign_cause(Surface::Jose, algorithm) {
            return Err(cause.message);
        }
        let deps = self.deps();
        let set = self.fed.signing_keys(self.rt, algorithm)?;
        let curve = deps.settings.value_of("oauth2.eddsaCurve");
        let curve = curve.as_str().to_string();
        let mut header = Map::new();
        header.insert("typ".into(), typ.into());
        let algorithm = algorithm.to_string();
        let work = deps.threads.crypto.run(move || {
            let (key, kid) = set.signer_for(&algorithm, &curve)?;
            let options = SignOptions {
                algorithm: Some(algorithm),
                header,
                keyid: Some(kid),
                ..SignOptions::default()
            };
            sign_jws(&claims, &key, &options).map_err(|e| e.to_string())
        });
        self.rt.block_on(work).map_err(|e| e.to_string())?
    }

    /// The token endpoint of a partner with no FAPI profile, asked as its
    /// relationship says who asks: with a shared secret, with nothing, or
    /// with an assertion under this realm's own key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token(&self, record: &Record, mut asked: TokenRequest) -> Fetched {
        if oauth::is_key_client(record) {
            let made = oauth::client_assertion(record, now_s())
                .map_err(|e| e.to_string())
                .and_then(|claims| self.sign(claims, oauth::KEY_ALG, "JWT"));
            match made {
                Ok(made) => asked = oauth::asserted(record, asked, made),
                Err(why) => {
                    return Fetched::failed(
                        record.text("fedTokenUrl"),
                        codes::STS_FED_0245,
                        format!(
                            "the private_key_jwt could not be signed: {why}"
                        ),
                    )
                }
            }
        }
        self.dial().token(record, &asked)
    }

    fn client_assertion(&self, record: &Record) -> Result<String, String> {
        let claims = fapi::client_assertion(record, now_s())
            .map_err(|e| e.to_string())?;
        self.sign(claims, &fapi::signing_algorithm(record), "JWT")
    }

    fn fapi_request_object(
        &self,
        record: &Record,
        asked: &Parameters,
    ) -> Result<String, String> {
        let claims = fapi::request_object(record, asked, now_s())
            .map_err(|e| e.to_string())?;
        let algorithm = fapi::signing_algorithm(record);
        self.sign(claims, &algorithm, fapi::REQUEST_TYPE)
    }

    /// A request object added to a request that is sent through the
    /// browser, where the relationship sends one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn add_request_object(
        &self,
        record: &Record,
        asked: &mut Parameters,
    ) -> Step<()> {
        if Profile::of(record) == Some(Profile::Advanced) {
            let made = self
                .fapi_request_object(record, asked)
                .map_err(|why| not_signed(codes::STS_FED_0245, why))?;
            asked.set("request", made);
            return Ok(());
        }
        let by = fapi::request_by(record);
        if by.is_empty() {
            return Ok(());
        }
        let claims =
            fapi::request_object(record, asked, now_s()).map_err(failed)?;
        let made = match fapi::request_algorithm(record) {
            "none" => fapi::unsigned(&claims),
            alg => self
                .sign(claims, alg, fapi::REQUEST_TYPE)
                .map_err(|why| not_signed(codes::STS_FED_0214, why))?,
        };
        if by == "request" {
            asked.set("request", made);
            return Ok(());
        }
        let kept = Flow {
            kind: "request-object".to_string(),
            id: record.id().to_string(),
            jwt: made,
            ..Flow::default()
        };
        let kept = kept.start(false).map_err(failed)?;
        self.fed.stores.put(&kept).map_err(failed)?;
        asked.set(
            "request_uri",
            format!(
                "{}{}/{}/{}",
                self.arrived.base,
                surface::path("requestObject"),
                sts_registers::people::encode_uri_component(record.id()),
                kept.handle
            ),
        );
        Ok(())
    }

    /// `requestObjectEndpoint()`: a request object, to whoever asks first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn request_object(&mut self) -> Step<Response> {
        let (id, handle) = self.arrived.last_two_segments();
        let held = self.fed.stores.held(&handle);
        let ours = |one: &Flow| one.kind == "request-object" && one.id == id;
        // A sign-in's own handle is looked at and left where it is.
        let taken = held
            .filter(|one| ours(one))
            .and_then(|_| self.fed.stores.take(self.rt, &handle).ok())
            .filter(ours);
        let (status, kind, text) = match taken {
            Some(one) => (
                StatusCode::OK,
                "application/oauth-authz-req+jwt; charset=utf-8",
                one.jwt,
            ),
            None => (
                StatusCode::NOT_FOUND,
                "text/plain; charset=utf-8",
                "There is no Request Object at this address: it was never \
                 made, it was already fetched, or it expired."
                    .to_string(),
            ),
        };
        let mut out = sts_http::typed_text(kind, text);
        *out.status_mut() = status;
        if status == StatusCode::OK {
            return Ok(out);
        }
        Ok(sts_http::mark(out, codes::STS_FED_0218))
    }

    /// `fapiParRedirect()`: the request pushed (RFC 9126), and the address
    /// that stands for it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pushed(
        &self,
        record: &Record,
        started: &Started,
        asked: &Parameters,
    ) -> Step<String> {
        let address = record.trimmed("fedParUrl").to_string();
        let send = |nonce: &str| {
            let no = |code, why: String| Fetched::failed(&address, code, why);
            let mut form = asked.clone();
            if Profile::of(record).is_some_and(Profile::signs_answers) {
                match self.fapi_request_object(record, asked) {
                    Ok(made) => form.set("request", made),
                    Err(why) => return no(codes::STS_FED_0245, why),
                }
            }
            form.set("client_id", record.text("fedClientId"));
            form.set("client_assertion_type", fapi::CLIENT_ASSERTION_TYPE);
            match self.client_assertion(record) {
                Ok(made) => form.set("client_assertion", made),
                Err(why) => return no(codes::STS_FED_0245, why),
            }
            match self.proof(&started.flow, "POST", &address, nonce, "") {
                Ok(proof) => {
                    self.dial().bound("fedParUrl", &address, &form, proof)
                }
                Err(why) => no(codes::STS_FED_0247, why),
            }
        };
        let (answer, nonce) = with_nonce("", send);
        if !nonce.is_empty() {
            self.fed.stores.note_nonce(&started.handle, &nonce);
        }
        let uri = answer.document().and_then(|d| d["request_uri"].as_str());
        let Some(uri) = uri.filter(|uri| !uri.is_empty()) else {
            let code = answer.code_or(codes::STS_FED_0244);
            return Err(match code {
                codes::STS_FED_0245 => not_signed(code, answer.why),
                codes::STS_FED_0247 => no_proof(answer.why),
                _ => Refused::new(
                    502,
                    codes::STS_FED_0244,
                    "The authorization request could not be pushed",
                    match answer.why.as_str() {
                        "" => "the partner answered no request_uri".into(),
                        _ => answer.why,
                    },
                ),
            });
        };
        let mut to = Parameters::default();
        to.set("client_id", record.text("fedClientId"));
        to.set("request_uri", uri);
        Ok(to.after(record.text("fedSsoUrl")))
    }

    /// A proof under the sign-in's own key.
    // A hot path: no span.
    pub fn proof(
        &self,
        flow: &Flow,
        method: &'static str,
        address: &str,
        nonce: &str,
        token: &str,
    ) -> Result<String, String> {
        let Some(key) = flow.fapi_key.clone() else {
            return Err("this sign-in holds no DPoP key".to_string());
        };
        let (address, nonce, token) =
            (address.to_string(), nonce.to_string(), token.to_string());
        let work =
            self.deps().threads.crypto.run(move || {
                key.proof(method, &address, &nonce, &token, now_s())
            });
        let made = self.rt.block_on(work).map_err(|e| e.to_string())?;
        made.map_err(|e| format!("the DPoP proof could not be signed: {e}"))
    }

    /// `fapiTokenRequest()`: the token endpoint, as the relationship's
    /// profile has it asked. The nonce the partner gives is the flow's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fapi_token(
        &self,
        record: &Record,
        flow: &mut Flow,
        asked: &Parameters,
    ) -> Fetched {
        if Profile::of(record).is_some_and(Profile::uses_mutual_tls) {
            return self.token_with_certificate(record, asked);
        }
        let address = record.text("fedTokenUrl").to_string();
        let held = flow.fapi_nonce.clone();
        let send = |nonce: &str| {
            let no = |code, why: String| Fetched::failed(&address, code, why);
            let mut form = asked.clone();
            form.set("client_id", record.text("fedClientId"));
            form.set("client_assertion_type", fapi::CLIENT_ASSERTION_TYPE);
            match self.client_assertion(record) {
                Ok(made) => form.set("client_assertion", made),
                Err(why) => {
                    let why = format!(
                        "the private_key_jwt could not be signed: {why}"
                    );
                    return no(codes::STS_FED_0245, why);
                }
            }
            match self.proof(flow, "POST", &address, nonce, "") {
                Ok(proof) => {
                    self.dial().bound("fedTokenUrl", &address, &form, proof)
                }
                Err(why) => no(codes::STS_FED_0247, why),
            }
        };
        let (answer, nonce) = with_nonce(&held, send);
        flow.fapi_nonce = nonce;
        answer
    }

    // The same, of a FAPI 1.0 Advanced partner: over mutual TLS, which is
    // the client's authentication too where `tls_client_auth` is.
    fn token_with_certificate(
        &self,
        record: &Record,
        asked: &Parameters,
    ) -> Fetched {
        let mut form = asked.clone();
        form.set("client_id", record.text("fedClientId"));
        if !fapi::is_tls_client(record) {
            form.set("client_assertion_type", fapi::CLIENT_ASSERTION_TYPE);
            match self.client_assertion(record) {
                Ok(made) => form.set("client_assertion", made),
                Err(why) => {
                    return Fetched::failed(
                        record.text("fedTokenUrl"),
                        codes::STS_FED_0245,
                        format!(
                            "the private_key_jwt could not be signed: {why}"
                        ),
                    )
                }
            }
        }
        self.presenting(record, "fedTokenUrl", |identity| {
            self.dial().presented(record, &form, identity)
        })
    }

    /// `userinfoFetch()`: a profile, asked for with a token that is bound
    /// to the sign-in's key. `held` is the nonce UserInfo gave last and never
    /// the authorization server's: the two are apart (RFC 9449 section 8.2).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn fapi_profile(
        &self,
        record: &Record,
        flow: &Flow,
        token: &str,
        held: &str,
    ) -> Fetched {
        if Profile::of(record).is_some_and(Profile::uses_mutual_tls) {
            return self.presenting(record, "fedUserinfoUrl", |identity| {
                self.dial().presented_profile(record, token, identity)
            });
        }
        let address = record.text("fedUserinfoUrl").to_string();
        let send = |nonce: &str| match self
            .proof(flow, "GET", &address, nonce, token)
        {
            Ok(proof) => self.dial().bound_profile(record, token, proof),
            Err(why) => Fetched::failed(&address, codes::STS_FED_0247, why),
        };
        // The nonce that worked, which the last answer need not repeat.
        let (answer, nonce) = with_nonce(held, send);
        Fetched { nonce, ..answer }
    }

    /// `openJarm()`: the answer inside a signed one. It is the partner's,
    /// for this client, and says when it ends; one that is not signed is
    /// no answer where signed ones are asked for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn signed_answer(&self, record: &Record, params: &Sent) -> Step<Sent> {
        let what = "The signed response could not be checked";
        let token = oauth::sent(params, "response").to_string();
        if token.is_empty() {
            return Err(Refused::new(
                401,
                codes::STS_FED_0246,
                what,
                "It carries no response, and this relationship's FAPI 2 \
                 Message Signing profile asks for the answer in a signed \
                 JWT.",
            ));
        }
        let mut record = record.clone();
        let held = self.fed.stores.held(&fapi::answer_state(&token));
        if let Some(found) = held.and_then(|flow| flow.discovered) {
            overlay(&mut record, &found);
        }
        let keys = self.dial().keys(&record).map_err(|(_, why)| {
            Refused::new(401, codes::STS_FED_0246, what, why)
        })?;
        let expected = Expected {
            issuers: Issuers::Of(vec![record.trimmed("fedPeer").to_string()]),
            audience: record.text("fedClientId").to_string(),
            algorithm: String::new(),
        };
        let (rules, ours) = (self.jwt_rules(), self.own_key());
        let checked = self.computed(move || {
            rules.verify(&token, &keys.keys, &expected, &ours)
        })?;
        let verified = checked.map_err(|(_, why)| {
            Refused::new(
                401,
                codes::STS_FED_0246,
                "The signed response did not verify",
                why,
            )
        })?;
        fapi::opened_answer(params, &verified.claims)
    }
}

/// A DPoP proof that was not made.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn no_proof(why: String) -> Box<Refused> {
    Refused::new(
        500,
        codes::STS_FED_0247,
        "The DPoP proof could not be made",
        why,
    )
}
