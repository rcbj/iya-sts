// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID4VP 1.0's Verifier on the wire (`oid4vc/vc_verifier.ts`): the
//! Request Object, the certificate an `x509` Client Identifier is proved
//! with, the answer a wallet posts, and what an administrator starts and
//! reads.

use std::sync::Arc;

use axum::response::Response;
use futures_util::FutureExt;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_crypto::algorithms::Registry;
use sts_crypto::webauthn::CoseOptions;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oid4vc::checks::Checks;
use sts_oid4vc::dcql;
use sts_oid4vc::issued::Issued;
use sts_oid4vc::js;
use sts_oid4vc::ldp_vc::LdpVerifier;
use sts_oid4vc::mdoc::MdocVerifier;
use sts_oid4vc::ports::JosePolicy as _;
use sts_oid4vc::sd_jwt::SdJwtVerifier;
use sts_oid4vc::siop::{self, Expected, IdTokenReport, Siop};
use sts_oid4vc::vp_answer::{
    one_holder, return_address, sign_in_outcome, verdict_of, Admitted,
    AnswerRefusal, Answers, Outcome, Presented, TransactionStore,
};
use sts_oid4vc::vp_request::{
    self, client_id_prefix, configured_attestation, BuiltRequest, FetchedBy,
    NewRequest, NewSignIn, Requests, ResponseMode, ResponseType, SignedClient,
    Transaction, Verdict, SIGNED_CLIENT_ID_PREFIXES,
};
use sts_oid4vc::{VcError, VcResult};

use super::fetched::Standings;
use super::keys::{RealmJose, Signing, REQUEST_OBJECT};
use super::ports::{ByStatus, RealmKeys, Trusted};
use super::verifier_config::Wanted;
use super::verifier_ports::{
    AnswerKeys, IssuerKeys, OthersDids, Register, Stands,
};
use super::{
    answer, compact, last_segment, now_ms, plain, refused, Arrived, Vc, JSON,
    NO_STORE,
};
use crate::admin_families::views::with_protocol_endpoints;

const X509_PREFIXES: [&str; 2] = ["x509_san_dns", "x509_hash"];
const REQUEST_ALG: &str = "oid4vp.requestObjectSigningAlgorithm";
pub(super) const REISSUE_PATH: &str = "/portal/wallet";
const MDOC_ISSUERS: &str = "vc-issuer-mdoc";
/// `VERIFICATIONS_SHOWN`.
pub(super) const SHOWN: usize = 25;

/// The Client Identifier of a signed request, and the key that signs it.
struct Signer {
    client: SignedClient,
    key: Signing,
}

impl Signer {
    /// A Request Object, signed on this thread, one of the crypto pool's.
    fn sign(
        &self,
        (header, payload): (Map<String, Json>, Json),
    ) -> VcResult<String> {
        self.key.jws_here(header, &payload).map_err(|e| VcError {
            message: format!("the Request Object could not be signed: {e}"),
            code: e.code.or(Some(codes::STS_VC_0155)),
            ..e
        })
    }
}

/// `x509Material()`.
struct X509 {
    client_id: String,
    dns_name: String,
    x5c: Vec<String>,
    root_pem: String,
    held: Json,
    key: Signing,
}

/// A refusal of an administrator's act.
pub(super) type Refused = (u16, ErrorCode, String);

/// What one answer is judged by, read once: this realm's keys, the anchors
/// it trusts and the certificates an administrator named.
struct Bench {
    me: Arc<Vc>,
    issuers: IssuerKeys,
    trusted: Trusted,
    mdoc: MdocVerifier,
    anchors_pem: String,
    own_anchors: Vec<String>,
    base: String,
    prefix: String,
    now_ms: i64,
}

/// `Answers` over a bench, for one expression.
macro_rules! answers {
    ($bench:expr, |$answers:ident| $work:expr) => {{
        let bench: &Bench = &$bench;
        let me = &bench.me;
        let random = me.random();
        let policy = sts_crypto::signature_policy::installed();
        let withdrawn = ByStatus(me.statuses(), &me.issues.0);
        let $answers = Answers {
            settings: &*me.shared.deps.settings,
            store: &*me.stores,
            once: &me.once,
            keys: &AnswerKeys {
                keys: &me.keys,
                stores: &me.stores,
            },
            random: &random,
            jose: &SdJwtVerifier {
                algorithms: &me.algorithms,
                policy: &*policy,
                key_policy: me.key_policy(),
                issuers: &bench.issuers,
            },
            mdoc: &bench.mdoc,
            mdoc_anchors_pem: &bench.anchors_pem,
            ldp: &LdpVerifier {
                settings: &*me.shared.deps.settings,
                policy: &*policy,
                keys: &*me.keys,
                now_ms: bench.now_ms,
            },
            standing: &Stands {
                trusted: &bench.trusted,
                lists: bench.lists(),
            },
            register: &Register(Issued {
                store: &*me.stores,
                withdrawn: &withdrawn,
                now_ms: bench.now_ms,
            }),
            now_ms: bench.now_ms,
        };
        $work
    }};
}

/// What an answer turned out to be.
#[derive(Default)]
struct Judged {
    id_token: Option<IdTokenReport>,
    /// The presentation, or why the answer carries none.
    presented: Option<Result<Presented, String>>,
}

impl Bench {
    async fn new(me: &Arc<Vc>, base: &str, prefix: &str) -> VcResult<Bench> {
        let trusted = me.trusted();
        let own_anchors = me.keys.mdoc_anchors().await?;
        let mut anchors = trusted.configured(MDOC_ISSUERS);
        anchors.extend(own_anchors.iter().cloned());
        let own = RealmKeys::read(&me.keys).await?.all();
        Ok(Bench {
            issuers: IssuerKeys::new(
                &me.algorithms,
                me.key_policy(),
                own,
                &trusted,
                &me.shared.dids,
            ),
            mdoc: me.mdoc_verifier(),
            trusted,
            anchors_pem: anchors.join("\n"),
            own_anchors,
            base: base.to_string(),
            prefix: prefix.to_string(),
            now_ms: now_ms(),
            me: me.clone(),
        })
    }

    fn lists(&self) -> Standings<'_> {
        let d = &self.me.shared.deps;
        Standings {
            statuses: self.me.statuses(),
            fetched: &self.me.fetched,
            door: &d.trust.outbound,
            settings: &d.settings,
            algorithms: &self.me.algorithms,
            key_policy: self.me.key_policy(),
            mdoc: &self.mdoc,
            mdoc_anchors_pem: &self.anchors_pem,
            own_mdoc_anchors: &self.own_anchors,
            prefix: &self.prefix,
            required: d
                .mode
                .value_in_force("oid4vp.requireStatusReference")
                .as_str()
                .to_string(),
        }
    }

    /// Keeps what an answer came to, and answers where the wallet sends the
    /// browser. A sign-in's browser comes back with a code of its own where
    /// the answer signs somebody in.
    fn record(
        &self,
        admitted: Admitted,
        verdict: Verdict,
        outcome: Option<Outcome>,
    ) -> VcResult<String> {
        let tx = admitted.transaction().clone();
        let outcome = outcome.filter(|_| tx.sign_in.is_some());
        let code = answers!(self, |answers| {
            answers.record(admitted, verdict, outcome)
        })?;
        let hides = self.me.shared.deps.mode.hides_step_ids();
        let code = code.unwrap_or_default();
        Ok(return_address(&self.base, &tx, &code, hides))
    }

    /// `signInOutcome()`: whom a presentation signs in.
    fn holder(&self, presented: Option<&Presented>) -> Outcome {
        let withdrawn = ByStatus(self.me.statuses(), &self.me.issues.0);
        let register = Register(Issued {
            store: &*self.me.stores,
            withdrawn: &withdrawn,
            now_ms: self.now_ms,
        });
        sign_in_outcome(presented, &register, &self.me.people)
    }

    /// Whom a self-issued answer signs in, or enrols its key for.
    fn self_issued(
        &self,
        tx: &Transaction,
        id_token: &IdTokenReport,
        presented: Option<&Result<Presented, String>>,
        ok: bool,
    ) -> Option<Outcome> {
        let sign_in = tx.sign_in.as_ref()?;
        Some(match presented {
            Some(_) if !ok => Outcome::not_one_holder(),
            Some(one) => self.holder(one.as_ref().ok()),
            None if sign_in.enrol.is_empty() => {
                siop::sign_in_outcome(id_token, &*self.me.shared.dids)
            }
            None => siop::enrolment_outcome(id_token, &sign_in.enrol),
        })
    }

    /// An answer that is an error of the wallet's own, kept: where the
    /// browser goes. The answer back for any other.
    fn declined(
        &self,
        admitted: Admitted,
    ) -> Result<Admitted, VcResult<String>> {
        let Some(error) = admitted.refused() else {
            return Ok(admitted);
        };
        let outcome = Outcome::declined(&error);
        let verdict = Verdict {
            at_ms: self.now_ms,
            refused: error,
            refused_description: admitted.refused_because(),
            ..Verdict::default()
        };
        Err(self.record(admitted, verdict, Some(outcome)))
    }

    /// One that carries no presentation, kept.
    fn no_answer(&self, admitted: Admitted, why: &str) -> VcResult<String> {
        let mut checks = Checks::default();
        checks.add("vp_token", false, why.to_string());
        let verdict = Verdict {
            at_ms: self.now_ms,
            checks,
            ..Verdict::default()
        };
        self.record(admitted, verdict, Some(self.holder(None)))
    }

    /// Every check of an answer. CPU work, with fetches in the middle.
    async fn judge(&self, admitted: &Admitted) -> VcResult<Judged> {
        let tx = admitted.transaction();
        let mut out = Judged::default();
        if tx.response_type.wants_id_token() {
            let d = &self.me.shared.deps;
            let siop = Siop {
                settings: &*d.settings,
                policy: &*sts_crypto::signature_policy::installed(),
                key_policy: self.me.key_policy(),
                register: &*self.me.shared.dids,
                dids: &OthersDids(self.me.clone()),
                once: &self.me.once,
                pins_on_first_use: d.mode.pins_self_issued_keys_on_first_use(),
                now_ms: self.now_ms,
            };
            let expected = Expected {
                client_id: &tx.client_id,
                nonce: &tx.nonce,
                enrolment: tx
                    .sign_in
                    .as_ref()
                    .filter(|one| !one.enrol.is_empty())
                    .map(|one| siop::Enrolment {
                        username: &one.enrol,
                        state: &tx.state,
                        expires_ms: tx.expires_ms,
                    }),
            };
            let token = admitted.id_token();
            out.id_token = Some(siop.verify(&token, &expected).await);
        }
        if tx.response_type.wants_presentation() {
            let read = answers!(self, |answers| {
                if tx.sign_in.as_ref().is_some_and(|one| one.via_dc_api) {
                    answers.verify_dc_api(admitted).await?
                } else {
                    // Node says of either audience what it says of an origin.
                    answers.verify(admitted, &tx.client_id, true).await?
                }
            });
            out.presented = Some(read);
        }
        Ok(out)
    }
}

/// `name — detail | name — detail` of what failed.
fn failures(checks: &Checks) -> String {
    let failed = checks.list().iter().filter(|one| !one.ok);
    let said: Vec<String> = failed
        .map(|one| format!("{} — {}", one.name, one.detail))
        .collect();
    said.join(" | ")
}

fn invalid(code: ErrorCode, description: &str) -> Response {
    refused(400, code, "invalid_request", description, &[])
}

/// The answer to an answer that was taken: where the wallet sends the
/// browser, or nothing.
fn taken(next: &str) -> Response {
    let body = if next.is_empty() {
        json!({})
    } else {
        json!({ "redirect_uri": next })
    };
    answer(200, JSON, &[], body.to_string(), true)
}

/// `parseBody()`: JSON by its content type, or a form.
fn form_of(asked: &Arrived) -> Json {
    let sent_as = asked.header("content-type").to_lowercase();
    if sent_as.contains("json") {
        let read: Result<Json, _> = serde_json::from_str(&asked.body);
        return match read {
            Ok(body @ (Json::Object(_) | Json::Array(_))) => body,
            Ok(_) => json!({}),
            Err(e) => {
                tracing::info!(
                    "{}the request body is not JSON: {e}",
                    tag(codes::STS_CORE_0026)
                );
                json!({})
            }
        };
    }
    let fields = sts_oauth::js::form_decode(&asked.body).into_iter();
    let fields = fields.map(|(name, value)| (name, Json::from(value)));
    Json::Object(fields.collect())
}

/// A transaction's verdict as Node keeps it: what a refusal, a self-issued
/// answer, one that was no answer and a presentation each record.
#[tracing::instrument(level = "debug", skip_all)]
fn verdict_json(tx: &Transaction) -> Json {
    let Some(one) = &tx.verdict else {
        return Json::Null;
    };
    let at = js::iso(one.at_ms);
    if !one.refused.is_empty() {
        return json!({ "ok": false, "refused": true, "error": one.refused,
            "errorDescription": one.refused_description, "checks": [],
            "at": at });
    }
    if let Some(said) = &one.self_issued {
        return json!({ "ok": one.ok, "at": at, "checks": one.checks.to_json(),
            "selfIssued": said, "claims": one.claims,
            "requested": tx.requested, "sub": one.sub,
            "format": one.format });
    }
    if one.format.is_empty() {
        return json!({ "ok": false, "at": at,
                       "checks": one.checks.to_json() });
    }
    json!({ "ok": one.ok, "at": at, "checks": one.checks.to_json(),
        "claims": one.claims, "disclosed": one.disclosed,
        "extraDisclosed": one.extra_disclosed, "requested": tx.requested,
        "vct": one.vct, "sub": one.sub,
        "presentationDigest": one.presentation_digest })
}

fn format_of(tx: &Transaction) -> &'static str {
    tx.queries.first().map_or("", |(_, format)| format.as_str())
}

impl Vc {
    fn mdoc_verifier(&self) -> MdocVerifier {
        MdocVerifier::new(
            self.algorithms.clone(),
            sts_crypto::signature_policy::installed(),
            CoseOptions {
                allow_insecure: false,
                policy: self.key_policy(),
                ecdsa_p1363: true,
            },
            Arc::new(self.trusted()),
        )
    }

    /// The name a request's certificate carries: '' where the prefix can do
    /// without one.
    fn x509_name(&self, base: &str, prefix: &str) -> VcResult<String> {
        let d = &self.shared.deps;
        let named = vp_request::x509_dns_name(
            &*d.settings,
            base,
            self.text("global.publicBaseUrl").trim(),
            d.mode.certifies_request_host(),
        );
        match named {
            Ok(name) => Ok(name),
            Err(_) if prefix != "x509_san_dns" => Ok(String::new()),
            Err(e) => {
                let code = e.code.unwrap_or(codes::STS_VC_0111);
                tracing::error!(
                    "{}oid4vp: no x509_san_dns request was built — {}",
                    tag(code),
                    e.message
                );
                Err(e)
            }
        }
    }

    /// `x509Signer()`.
    fn x509_algorithm(&self) -> VcResult<String> {
        const SETTING: &str = "oid4vp.x509SigningAlgorithm";
        let named = self.text(SETTING);
        let alg = if named.is_empty() {
            "ES256".to_string()
        } else {
            named
        };
        match self.algorithms.signing_refusal(&alg, SETTING) {
            Some(refused) => Err(refused),
            None => Ok(alg),
        }
    }

    /// `prepareSignedClientId()` and `x509Material()`. It may issue a
    /// certificate, so it is not an async thread's work.
    fn x509(&self, base: &str, prefix: &str) -> VcResult<X509> {
        let alg = self.x509_algorithm()?;
        let key = self.keys.held_key(&alg).map_err(|e| {
            tracing::error!(
                "{}oid4vp: oid4vp.x509SigningAlgorithm is {alg}, and {e}",
                tag(codes::STS_VC_0113)
            );
            VcError::coded(
                format!(
                    "oid4vp.x509SigningAlgorithm is {alg}, and this realm \
                     holds no key to sign with it."
                ),
                codes::STS_VC_0113,
            )
        })?;
        let dns_name = self.x509_name(base, prefix)?;
        let held =
            self.keys
                .certify_verifier(&dns_name, &key)
                .inspect_err(|e| {
                    tracing::error!(
                        "{}oid4vp: {}",
                        tag(codes::STS_VC_0112),
                        e.message
                    );
                })?;
        let (x5c, root_pem) = self.keys.x5c_of(&held);
        let pem = held["certificatePem"].as_str().unwrap_or("");
        let der = sts_pki::x509::keys::pem_to_der(pem)
            .map_err(|e| VcError::new(e.to_string()))?;
        Ok(X509 {
            client_id: if prefix == "x509_san_dns" {
                format!("x509_san_dns:{dns_name}")
            } else {
                vp_request::x509_hash_client_id(&der)
            },
            dns_name,
            x5c,
            root_pem,
            held,
            key,
        })
    }

    fn request_algorithm(&self) -> VcResult<String> {
        let named = self.text(REQUEST_ALG);
        let alg = if named.is_empty() {
            "RS256".to_string()
        } else {
            named
        };
        match self.algorithms.signing_refusal(&alg, REQUEST_ALG) {
            Some(refused) => Err(refused),
            None => Ok(alg),
        }
    }

    /// `requestSigner()`.
    fn request_signer(&self) -> VcResult<Signing> {
        let alg = self.request_algorithm()?;
        self.keys.held_key(&alg).map_err(|e| {
            tracing::error!(
                "{}oid4vp: {REQUEST_ALG} is {alg}, and {e}",
                tag(codes::STS_VC_0155)
            );
            VcError::coded(
                format!(
                    "{REQUEST_ALG} is {alg}, and this realm holds no key to \
                     sign with it."
                ),
                codes::STS_VC_0155,
            )
        })
    }

    /// `openid_credential_verifier` metadata, for the realm's Entity
    /// Configuration.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn federation_metadata(&self, base: &str) -> Option<Json> {
        use sts_oid4vc::ports::HeldKey as _;
        let key = self.request_signer().and_then(|key| {
            let mut jwk = key.public_jwk()?;
            jwk["use"] = json!("sig");
            jwk["alg"] = json!(key.alg());
            jwk["kid"] = json!(key.kid());
            Ok(jwk)
        });
        let keys: Vec<Json> = key.into_iter().collect();
        let names = Registry::get().asymmetric_jose_names();
        let answers = format!("{base}/oid4vp/response");
        let mut told = Map::new();
        for (name, value) in [
            ("client_name", json!("OpenID4VP Verifier")),
            ("jwks", json!({ "keys": keys })),
            ("response_uris", json!([answers])),
            ("redirect_uris", json!([answers])),
            (
                "vp_formats_supported",
                dcql::formats_supported(
                    &self.algorithms,
                    &self.mdoc_verifier().cose_algs(),
                ),
            ),
        ] {
            told.insert(name.to_string(), value);
        }
        let algs = self.algorithms.offered(&names);
        told.extend(sts_oid4vc::siop::client_metadata(&algs));
        Some(Json::Object(told))
    }

    /// `verifierAttestation()`: its JWT and the `sub` it names.
    fn attestation(
        &self,
        base: &str,
        key: &Signing,
    ) -> VcResult<(String, String)> {
        use sts_oid4vc::ports::HeldKey as _;
        let mut ours = key.public_jwk()?;
        ours["use"] = json!("sig");
        ours["alg"] = json!(key.alg());
        ours["kid"] = json!(key.kid());
        let now_s = now_ms().div_euclid(1000);
        let configured = self.text("oid4vp.verifierAttestation");
        let configured = configured.trim();
        if !configured.is_empty() {
            let sub = configured_attestation(configured, &ours, now_s)
                .inspect_err(|e| {
                    tracing::error!(
                        "{}oid4vp: {} No signed request is built until it is \
                         replaced.",
                        tag(codes::STS_VC_0092),
                        e.message
                    );
                })?;
            return Ok((configured.to_string(), sub));
        }
        let sub = self.text("oid4vp.clientId");
        let settings = self.shared.deps.settings.clone();
        let signer = self.keys.held_key(&RealmJose(settings).default_alg())?;
        let mut header = Map::new();
        header.insert("typ".to_string(), json!("verifier-attestation+jwt"));
        let claims = json!({ "iss": base, "sub": sub, "iat": now_s,
            "exp": now_s + 3600, "cnf": { "jwk": ours } });
        Ok((signer.jws_here(header, &claims)?, sub))
    }

    /// `signedClientId()`.
    fn signer(
        &self,
        base: &str,
        origin: &str,
        asked: &str,
    ) -> VcResult<Signer> {
        let prefix = client_id_prefix(&*self.shared.deps.settings, asked);
        if X509_PREFIXES.contains(&prefix.as_str()) {
            let x509 = self.x509(base, &prefix)?;
            let mut header = Map::new();
            header.insert("x5c".to_string(), json!(x509.x5c));
            return Ok(Signer {
                client: SignedClient {
                    client_id: x509.client_id,
                    header,
                },
                key: x509.key,
            });
        }
        let key = self.request_signer()?;
        let named = |keys: &Vc| {
            keys.keys.certificate_header(REQUEST_OBJECT, &key, origin)
        };
        let (client_id, header) = match prefix.as_str() {
            "decentralized_identifier" => {
                let did = sts_oid4vc::did::realm_did(base);
                let mut header = Map::new();
                let kid = format!("{did}#{}", key.internal_kid());
                header.insert("kid".to_string(), json!(kid));
                (format!("decentralized_identifier:{did}"), header)
            }
            "verifier_attestation" => {
                let (jwt, sub) = self.attestation(base, &key)?;
                let mut header = named(self);
                header.insert("jwt".to_string(), json!(jwt));
                (format!("verifier_attestation:{sub}"), header)
            }
            // The entity's identifier is the issuer of this realm.
            "openid_federation" => {
                (format!("openid_federation:{base}"), named(self))
            }
            _ => (self.text("oid4vp.clientId"), named(self)),
        };
        Ok(Signer {
            client: SignedClient { client_id, header },
            key,
        })
    }

    /// `GET /oid4vp/request/{id}`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn request_object(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        let row = self.stores.requests.get(&last_segment(&asked.path));
        let state = row.as_ref().and_then(|row| row["state"].as_str());
        let held =
            state.and_then(|state| TransactionStore::get(&*self.stores, state));
        let known = held.is_some();
        // Where a key proved later came from.
        let sign_in = held.as_ref().and_then(|tx| tx.sign_in.as_ref());
        if sign_in.is_some_and(|one| one.fetched_by.is_none()) {
            let by = FetchedBy {
                web: asked.param("via").as_deref() == Some("web"),
                agent: siop::reported_name(asked.header("user-agent")),
            };
            self.stores.note_fetch(state.unwrap_or(""), by);
        }
        let object = row.as_ref().and_then(|row| row["requestObject"].as_str());
        match object.filter(|_| known) {
            Some(object) => answer(
                200,
                "application/oauth-authz-req+jwt",
                &[],
                object.to_string(),
                true,
            ),
            None => {
                let code = codes::STS_VC_0035;
                let said = "No such Request Object.";
                refused(404, code, "invalid_request", said, &[NO_STORE])
            }
        }
    }

    /// `GET /oid4vp/verifier-certificate`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn verifier_certificate(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        // Its key set is made on first use, and what follows only reads it.
        if let Ok(alg) = self.x509_algorithm() {
            if let Err(e) = self.keys.realm_key(&alg).await {
                tracing::debug!("no {alg} key for the Verifier: {e}");
            }
        }
        let (me, base) = (self.clone(), asked.base.clone());
        let made = self.blocking(&asked.address, move || {
            X509_PREFIXES.map(|prefix| me.x509(&base, prefix))
        });
        let made = match made.await {
            Ok(made) => made,
            Err(e) => {
                let why = VcError::coded(e, codes::STS_VC_0112);
                [Err(why.clone()), Err(why)]
            }
        };
        let mut out = json!({
            "client_id_prefix":
                client_id_prefix(&*self.shared.deps.settings, ""),
            "signing_algorithm": "",
            "response_uri": format!("{}/oid4vp/response", asked.base),
            "x509_san_dns": null, "x509_hash": null,
        });
        let mut refusals = Vec::new();
        let mut first = None;
        for (prefix, one) in X509_PREFIXES.into_iter().zip(made) {
            match one {
                Ok(x509) => {
                    use sts_oid4vc::ports::HeldKey as _;
                    let held = &x509.held;
                    out["signing_algorithm"] = json!(x509.key.alg());
                    out[prefix] = json!({
                        "client_id": x509.client_id,
                        "dns_name": Some(&x509.dns_name)
                            .filter(|name| !name.is_empty()),
                        "x5c": x509.x5c,
                        "certificate_pem": held["certificatePem"],
                        "chain_pem": held["chainPem"],
                        "trust_anchor_pem": x509.root_pem,
                        "not_after": held["notAfter"],
                    });
                }
                Err(e) => {
                    first = first.or(e.code).or(Some(codes::STS_VC_0112));
                    refusals
                        .push(json!({ "prefix": prefix, "error": e.message }));
                }
            }
        }
        let none = refusals.len() == X509_PREFIXES.len();
        if !refusals.is_empty() {
            out["refused"] = json!(refusals);
        }
        match first.filter(|_| none) {
            Some(code) => sts_http::mark(compact(409, &out), code),
            None => compact(200, &out),
        }
    }

    /// `POST /oid4vp/response`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn vp_response(
        self: &Arc<Self>,
        asked: &Arrived,
    ) -> Response {
        let bench = match Bench::new(self, &asked.base, &asked.prefix).await {
            Ok(bench) => Arc::new(bench),
            Err(e) => return self.not_judged(&e),
        };
        let form = form_of(asked);
        // One answer is taken for each transaction, by whichever node has
        // it: what admits it claims it.
        let admitted = answers!(bench, |answers| answers.admit(&form).await);
        let admitted = match admitted {
            Ok(admitted) => admitted,
            Err(e) => {
                let headers = [NO_STORE];
                let error = "invalid_request";
                return refused(400, e.code, error, &e.description, &headers);
            }
        };
        let admitted = match bench.declined(admitted) {
            Ok(admitted) => admitted,
            Err(Ok(to)) => {
                return sts_http::mark(taken(&to), codes::STS_VC_0037)
            }
            Err(Err(e)) => return self.not_judged(&e),
        };
        let (admitted, judged) = match self.judged(&bench, admitted).await {
            Ok(judged) => judged,
            Err(e) => return self.not_judged(&e),
        };
        if let Some(id_token) = judged.id_token {
            let presented = judged.presented;
            return self
                .self_issued(asked, &bench, admitted, id_token, presented)
                .await;
        }
        match judged.presented {
            Some(Ok(presented)) => {
                self.presentation(asked, &bench, admitted, &presented).await
            }
            other => {
                let why = other.and_then(Result::err).unwrap_or_default();
                if let Err(e) = bench.no_answer(admitted, &why) {
                    return self.not_judged(&e);
                }
                invalid(
                    codes::STS_VC_0038,
                    &format!(
                        "vp_token is not the JSON object OID4VP section 8.1 \
                         defines: {why}"
                    ),
                )
            }
        }
    }

    /// An answer judged, on the crypto pool.
    async fn judged(
        &self,
        bench: &Arc<Bench>,
        admitted: Admitted,
    ) -> VcResult<(Admitted, Judged)> {
        let (bench, one) = (bench.clone(), realm::current());
        let work = realm::run(one, async move {
            let judged = bench.judge(&admitted).await;
            (admitted, judged)
        });
        let pool = &self.shared.deps.threads.crypto;
        let done = crate::family_kerberos::on_pool(pool, work).await;
        let (admitted, judged) = done.map_err(VcError::new)?;
        Ok((admitted, judged?))
    }

    /// `answerDcApi()`: an answer the page of a sign-in posts, from the
    /// Digital Credentials API. It is judged and kept, for that page to
    /// come back for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn answer_dc_api(
        self: &Arc<Self>,
        (base, prefix): (&str, &str),
        (state, origin): (&str, &str),
        response: &Json,
    ) -> VcResult<Result<(), AnswerRefusal>> {
        let bench = Arc::new(Bench::new(self, base, prefix).await?);
        let admitted = answers!(bench, |answers| {
            answers.admit_dc_api(state, origin, response).await
        });
        let admitted = match admitted {
            Ok(admitted) => admitted,
            Err(refused) => return Ok(Err(refused)),
        };
        let admitted = match bench.declined(admitted) {
            Ok(admitted) => admitted,
            Err(kept) => return kept.map(|_| Ok(())),
        };
        let (admitted, judged) = self.judged(&bench, admitted).await?;
        match judged.presented {
            Some(Ok(one)) => {
                let verdict = verdict_of(&one, bench.now_ms);
                let outcome = bench.holder(Some(&one));
                bench.record(admitted, verdict, Some(outcome))?;
            }
            other => {
                let why = other.and_then(Result::err).unwrap_or_default();
                bench.no_answer(admitted, &why)?;
            }
        }
        Ok(Ok(()))
    }

    /// The answer when this service could not judge one: nothing is
    /// recorded, and nothing was accepted.
    fn not_judged(&self, e: &VcError) -> Response {
        let code = e.code.unwrap_or(codes::STS_VC_0041);
        tracing::error!("{}oid4vp: an answer was not judged: {e}", tag(code));
        let said = "The answer could not be checked.";
        refused(500, code, "server_error", said, &[])
    }

    async fn presentation(
        &self,
        asked: &Arrived,
        bench: &Bench,
        admitted: Admitted,
        presented: &Presented,
    ) -> Response {
        let format = format_of(admitted.transaction());
        let client_id = admitted.transaction().client_id.clone();
        let signs_in = admitted.transaction().sign_in.is_some();
        let outcome = signs_in.then(|| bench.holder(Some(presented)));
        let verdict = verdict_of(presented, bench.now_ms);
        let next = match bench.record(admitted, verdict, outcome.clone()) {
            Ok(next) => next,
            Err(e) => return self.not_judged(&e),
        };
        let nobody = match outcome.as_ref().map(Outcome::person) {
            None => Some(
                "it was made for a verification, which signs nobody in — a \
                 wallet signs in at /authn/wallet."
                    .to_string(),
            ),
            Some(Err(why)) => Some(format!(
                "it was made to sign in, and {}",
                why.sentence().text()
            )),
            // Its session records it, in the browser that comes back.
            Some(Ok(_)) => None,
        };
        let facts = presented.facts();
        tracing::info!(
            "oid4vp: a presentation of {format} was {}.",
            if presented.verified() {
                "accepted"
            } else {
                "REFUSED"
            }
        );
        if !presented.verified() {
            let failed = failures(presented.checks());
            let mut said = format!("The presentation was refused: {failed}");
            let status = presented
                .checks()
                .list()
                .iter()
                .any(|one| one.name == "Credential status" && !one.ok);
            let own = facts.issuer_certificate_pem.is_none();
            let register = Issued {
                store: &*self.stores,
                withdrawn: &ByStatus(self.statuses(), &self.issues.0),
                now_ms: bench.now_ms,
            };
            let row = register.lookup(&facts.credential_digest);
            let why = row
                .filter(|_| status && own)
                .and_then(|row| register.disowned(&row, &row.credentials));
            if let Some(why) = why {
                if !failed.contains(&why.reason) {
                    said += &format!(
                        " | Credential register — why: {}",
                        why.reason
                    );
                }
                if why.reissue {
                    said += &format!(
                        ". Get a new credential issued at {}{REISSUE_PATH}",
                        asked.base
                    );
                }
            }
            return invalid(presented.refusal_code(), &said);
        }
        if let Some(why) = nobody.filter(|_| !facts.sub.is_empty()) {
            let row = json!({
                "presented": facts.sub,
                "protocol": "OpenID4VP",
                "method": format!("verifiable presentation ({format})"),
                "client_id": client_id,
                "applicationKind": "oid4vp-verifier",
                "note": format!(
                    "A presentation that verified against every check this \
                     Verifier makes. It started no session: {why}"
                ),
            });
            self.record(&asked.address, row).await;
        }
        taken(&next)
    }

    /// `answerSelfIssued()`.
    async fn self_issued(
        &self,
        asked: &Arrived,
        bench: &Bench,
        admitted: Admitted,
        id_token: IdTokenReport,
        presented: Option<Result<Presented, String>>,
    ) -> Response {
        let tx = admitted.transaction().clone();
        let mut checks = id_token.checks.clone();
        let mut verdict = Verdict {
            at_ms: bench.now_ms,
            sub: id_token.subject().to_string(),
            format: "siopv2".to_string(),
            ..Verdict::default()
        };
        match &presented {
            None => {}
            Some(Err(why)) => {
                checks.add("vp_token", false, why.clone());
            }
            Some(Ok(one)) => {
                checks.extend(one.checks());
                one_holder(&id_token, one, &mut checks);
                verdict.claims = one.facts().claims.clone();
                verdict.format = one.facts().format.as_str().to_string();
            }
        }
        verdict.ok = checks.ok() && id_token.verified().is_some();
        verdict.self_issued = Some(json!({
            "subject": id_token.subject(),
            "claims": id_token.said(),
        }));
        verdict.checks = checks.clone();
        let ok = verdict.ok;
        let outcome = bench.self_issued(&tx, &id_token, presented.as_ref(), ok);
        let signs_in = outcome.as_ref().is_some_and(|o| o.person().is_ok());
        if let Some(Err(why)) = outcome.as_ref().map(Outcome::person) {
            if ok {
                tracing::info!(
                    "{}oid4vp: a self-issued ID Token verified and signs \
                     nobody in: {}",
                    tag(why.code),
                    why.sentence().text()
                );
            }
        }
        let next = match bench.record(admitted, verdict, outcome) {
            Ok(next) => next,
            Err(e) => return self.not_judged(&e),
        };
        if ok && !signs_in && !id_token.subject().is_empty() {
            let row = json!({
                "presented": id_token.subject(),
                "protocol": "SIOPv2",
                "method": format!("self-issued ID Token ({})",
                                  tx.response_type.as_str()),
                "client_id": tx.client_id,
                "applicationKind": "oid4vp-verifier",
                "note": "A self-issued ID Token that verified. It started no \
                         session.",
            });
            self.record(&asked.address, row).await;
        }
        let marked = |out: Response| {
            if ok {
                out
            } else {
                sts_http::mark(out, codes::STS_VC_0090)
            }
        };
        if tx.response_mode == ResponseMode::FormPost {
            // The person's own browser posted it.
            return marked(if next.is_empty() {
                plain(
                    200,
                    None,
                    &[NO_STORE],
                    "The Verifier received your wallet's answer. You may \
                     close this page.",
                )
            } else {
                answer(303, "text/plain", &[("location", &next)], "", true)
            });
        }
        if ok {
            return taken(&next);
        }
        invalid(
            codes::STS_VC_0090,
            &format!(
                "The self-issued answer was refused: {}",
                failures(&checks)
            ),
        )
    }
}

/// `OID4VC_QUERY`: a member an act may name, one of a few words.
fn one_of(
    body: &Json,
    name: &str,
    allowed: &[&str],
) -> Result<String, Refused> {
    let given = js::or_empty(body.get(name));
    if given.is_empty() || allowed.contains(&given.as_str()) {
        return Ok(given);
    }
    let said = format!(
        "the body parameter \"{name}\" is not acceptable: Invalid input."
    );
    Err((400, codes::STS_VC_0032, said))
}

const BY: [&str; 2] = ["value", "reference"];
const MODES: [&str; 2] = ["same-device", "cross-device"];
const FORMATS: [&str; 4] = ["dc+sd-jwt", "jwt_vc_json", "ldp_vc", "mso_mdoc"];
const RESPONSE_TYPES: [&str; 3] = ["vp_token", "id_token", "vp_token id_token"];
const RESPONSE_MODES: [&str; 3] =
    ["direct_post", "direct_post.jwt", "form_post"];

/// `START_VOCABULARY`.
#[tracing::instrument(level = "debug")]
pub(super) fn start_vocabulary() -> Json {
    json!({ "format": FORMATS, "by": BY, "mode": MODES,
            "response_type": RESPONSE_TYPES, "response_mode": RESPONSE_MODES,
            "client_id_prefix": SIGNED_CLIENT_ID_PREFIXES })
}

/// An `id_token` request asks for no credential, and its answer has no
/// query.
fn without_absent_query(out: &mut Json) {
    if let Some(out) = out.as_object_mut() {
        if out.get("dcql_query").is_some_and(Json::is_null) {
            out.shift_remove("dcql_query");
        }
    }
}

fn no(refusal: Refused) -> Answered {
    let (status, code, why) = refusal;
    Answered {
        status,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

impl Vc {
    /// `POST /admin-api/verifications/{action}`. It is an act of
    /// `/admin-api`: on a crypto thread, holding the registers' lock, so it
    /// waits for nothing and dials nobody.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn verifications_action(&self, asked: &Asked<'_>) -> Answered {
        if asked.action != "start" {
            return no((
                400,
                codes::STS_API_0014,
                format!(
                    "Unknown action \"{}\". The actions here are: start.",
                    asked.action
                ),
            ));
        }
        match self.started(asked) {
            Ok(body) => Answered {
                status: 200,
                body,
                code: None,
            },
            Err(refusal) => no(refusal),
        }
    }

    fn completion(&self, asked: &Asked<'_>) -> Result<String, Refused> {
        let d = &self.shared.deps;
        let client = asked.caller.map_or("", |one| one.client_id.as_str());
        let registered: Vec<String> = Some(client)
            .filter(|client| !client.is_empty())
            .and_then(|client| self.shared.registers.apps.get(client))
            .map(|row| super::ports::texts(&row["fields"]["oauthRedirectUri"]))
            .unwrap_or_default();
        vp_request::completion_uri(
            &js::or_empty(asked.body.get("redirect_uri")),
            client,
            &registered,
            d.mode.accepts_unregistered_addresses(),
        )
        .map_err(|why| (400, codes::STS_VC_0123, why))
    }

    /// A request and its transaction, over the realm's settings and keys.
    /// Its keys are made on the thread that asks, one of the crypto pool's.
    async fn request(&self, new: NewRequest<'_>) -> VcResult<BuiltRequest> {
        self.requests(async |requests| requests.build(new).await)
            .await
    }

    async fn requests<T>(
        &self,
        work: impl AsyncFnOnce(&Requests<'_>) -> VcResult<T>,
    ) -> VcResult<T> {
        let settings = &self.shared.deps.settings;
        let wanted = Wanted::of(self);
        work(&Requests {
            settings: &**settings,
            config: wanted.config(settings),
            formats_supported: dcql::formats_supported(
                &self.algorithms,
                &self.mdoc_verifier().cose_algs(),
            ),
            id_token_algs: self
                .algorithms
                .offered(&Registry::get().asymmetric_jose_names()),
            keys: &AnswerKeys {
                keys: &self.keys,
                stores: &self.stores,
            },
            random: &self.random(),
            stamp: &|id| id,
        })
        .await
    }

    fn keep(&self, tx: &Transaction, object: Option<String>) {
        TransactionStore::put(&*self.stores, tx);
        if let Some(object) = object {
            self.stores.requests.set(
                &tx.id,
                json!({ "state": tx.state, "requestObject": object }),
            );
        }
    }

    /// The request a sign-in at this realm, or the enrolment of a key, asks
    /// a wallet: signed, kept, and offered to the Digital Credentials API of
    /// this origin too where it asks for a presentation.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn sign_in_request(
        self: &Arc<Self>,
        base: &str,
        origin: &str,
        self_issued: bool,
        sign_in: NewSignIn,
    ) -> VcResult<Transaction> {
        let settings = self.shared.deps.settings.clone();
        let prefix = vp_request::sign_in_client_id_prefix(&*settings);
        // Its key set is made on first use, and what follows only reads it.
        let alg = if X509_PREFIXES.contains(&prefix.as_str()) {
            self.x509_algorithm()?
        } else {
            self.request_algorithm()?
        };
        self.keys.realm_key(&alg).await?;
        let (me, one) = (self.clone(), realm::current());
        let (base, origin) = (base.to_string(), origin.to_string());
        let work = realm::run(one, async move {
            let signer = me.signer(&base, &origin, &prefix)?;
            let now_ms = now_ms();
            let made = me
                .request(NewRequest {
                    base: &base,
                    response_type: if self_issued {
                        ResponseType::IdToken
                    } else {
                        ResponseType::VpToken
                    },
                    response_mode: ResponseMode::of(""),
                    format: "",
                    sign_in: Some(sign_in),
                    signed: Some(signer.client.clone()),
                    now_ms,
                })
                .await?;
            let mut tx = made.transaction;
            let object = made.request_object;
            let object = object.map(|one| signer.sign(one)).transpose()?;
            if !self_issued {
                let client = signer.client.clone();
                let asked = me
                    .requests(async |requests| {
                        let tx = &mut tx;
                        requests.dc_api(tx, client, &origin, "", now_ms).await
                    })
                    .await?;
                let request = signer.sign(asked)?;
                let offered = tx.sign_in.as_mut();
                if let Some(dc) = offered.and_then(|one| one.dc_api.as_mut()) {
                    dc.request = request;
                }
            }
            me.keep(&tx, object);
            Ok(tx)
        });
        let pool = &self.shared.deps.threads.crypto;
        crate::family_kerberos::on_pool(pool, work)
            .await
            .map_err(VcError::new)?
    }

    /// `startVerification()`, and the answer of its operation.
    fn started(&self, asked: &Asked<'_>) -> Result<Json, Refused> {
        let settings = &self.shared.deps.settings;
        let (base, body) = (asked.base, asked.body);
        let completion = self.completion(asked)?;
        let mut body = body.clone();
        // A `+` in a form is a space.
        if let Some(format) = body["format"].as_str() {
            body["format"] = json!(format.replace(' ', "+"));
        }
        let prefix =
            one_of(&body, "client_id_prefix", &SIGNED_CLIENT_ID_PREFIXES)?;
        let by = one_of(&body, "by", &BY)?;
        let mode = one_of(&body, "mode", &MODES)?;
        let format = one_of(&body, "format", &FORMATS)?;
        let response_type = one_of(&body, "response_type", &RESPONSE_TYPES)?;
        let response_mode = one_of(&body, "response_mode", &RESPONSE_MODES)?;
        let by_reference = by == "reference" || !prefix.is_empty();
        let failed = |e: VcError| {
            let code = e.code.unwrap_or(codes::STS_VC_0092);
            let asked_for = !prefix.is_empty()
                && [codes::STS_VC_0110, codes::STS_VC_0111].contains(&code);
            (if asked_for { 400 } else { 500 }, code, e.message)
        };
        let origin = base
            .strip_suffix(&self.shared.deps.http.registry().current_prefix())
            .unwrap_or(base);
        let signer = by_reference
            .then(|| self.signer(base, origin, &prefix))
            .transpose()
            .map_err(failed)?;
        let made = self.request(NewRequest {
            base,
            response_type: match response_type.as_str() {
                "id_token" => ResponseType::IdToken,
                "vp_token id_token" => ResponseType::Both,
                _ => ResponseType::VpToken,
            },
            response_mode: ResponseMode::of(&response_mode),
            format: &format,
            sign_in: None,
            signed: signer.as_ref().map(|one| one.client.clone()),
            now_ms: now_ms(),
        });
        // Its keys are made on this thread, so it has nothing to wait for.
        let made = made
            .now_or_never()
            .unwrap_or_else(|| Err(VcError::new("the request was not built")))
            .map_err(failed)?;
        let mut tx = made.transaction;
        let object = match (made.request_object, &signer) {
            (Some(object), Some(signer)) => {
                Some(signer.sign(object).map_err(failed)?)
            }
            _ => None,
        };
        let query = vp_request::request_query(base, &tx, false);
        let accepts = self.shared.deps.mode.accepts_unregistered_addresses();
        let wallet = js::or_empty(body.get("wallet"));
        let wallet = vp_request::wallet_address(&**settings, &wallet, accepts)
            .map_err(|(code, address)| {
                (
                    400,
                    code,
                    format!(
                        "The wallet URL \"{address}\" is neither \
                         oid4vp.walletUrl nor one listed in \
                         oid4vp.allowedWalletUrls, and this realm does not \
                         send a presentation request to an address the \
                         request named. Add it to that setting, or leave the \
                         wallet parameter off."
                    ),
                )
            })?;
        let scheme = vp_request::wallet_scheme(&**settings, tx.response_type);
        let wallet = if wallet.is_empty() {
            scheme.to_string()
        } else {
            wallet
        };
        tx.completion_uri = completion.clone();
        self.keep(&tx, object);
        let wallet_url = format!("{wallet}?{query}");
        let request_uri = format!("{scheme}?{query}");
        let state = sts_oauth::js::encode_uri_component(&tx.state);
        let mut out = json!({
            "ok": true,
            "message": format!(
                "Verification {} started. Send the wallet to {wallet_url} — \
                 or show it {request_uri} — and read the outcome with GET \
                 /admin-api/verifications?state={state}.",
                tx.state
            ),
            "state": tx.state,
            "nonce": tx.nonce,
            "mode": if mode.is_empty() { "same-device" } else { &mode },
            "format": format_of(&tx),
            "responseType": tx.response_type.as_str(),
            "responseMode": tx.response_mode.as_str(),
            "byReference": tx.by_reference,
            "clientId": tx.client_id,
            "requested": tx.requested,
            "dcql_query": tx.request.get("dcql_query"),
            "expiresAt": js::iso(tx.expires_ms),
            "wallet": wallet,
            "walletUrl": wallet_url,
            "requestUri": request_uri,
            "query": query,
            "redirectUri": completion,
        });
        without_absent_query(&mut out);
        if tx.by_reference {
            let at = format!("{base}/oid4vp/request/{}", tx.id);
            out["request_uri"] = json!(at);
        }
        Ok(out)
    }

    /// `GET /admin-api/verifications`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn verifications(&self, asked: &Asked<'_>) -> Answered {
        let state = js::or_empty(asked.query.get("state"));
        if state.is_empty() {
            return Answered {
                status: 200,
                body: with_protocol_endpoints(
                    self.recent_verifications(),
                    asked,
                ),
                code: None,
            };
        }
        let Some(tx) = TransactionStore::get(&*self.stores, &state) else {
            return Answered {
                status: 404,
                body: json!({ "ok": false, "found": false, "state": state,
                    "errors": [format!(
                        "No such presentation: this realm holds no \
                         verification with state \"{state}\". An expired one is \
                         removed by the sweep.")] }),
                code: Some(codes::STS_VC_0042),
            };
        };
        let mut out = json!({
            "found": true,
            "state": tx.state,
            "nonce": tx.nonce,
            "client_id": tx.client_id,
            "requested": tx.requested,
            "dcql_query": tx.request.get("dcql_query"),
            "received": tx.verdict.is_some(),
            "verdict": verdict_json(&tx),
        });
        without_absent_query(&mut out);
        Answered {
            status: 200,
            body: with_protocol_endpoints(out, asked),
            code: None,
        }
    }

    /// `recentVerifications()`: the newest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn recent_verifications(&self) -> Json {
        let mut all = self.stores.open_transactions(now_ms());
        all.retain(|one| one.sign_in.is_none());
        all.sort_by_key(|one| std::cmp::Reverse(one.expires_ms));
        let rows: Vec<Json> = all
            .iter()
            .take(SHOWN)
            .map(|tx| {
                let verdict = tx.verdict.as_ref();
                let failed: Vec<&str> = verdict
                    .into_iter()
                    .flat_map(|one| one.checks.list())
                    .filter(|one| !one.ok)
                    .map(|one| one.name.as_ref())
                    .collect();
                let claims: Vec<&String> =
                    verdict.into_iter().flat_map(|v| v.claims.keys()).collect();
                json!({
                    "state": tx.state,
                    "format": format_of(tx),
                    "responseType": tx.response_type.as_str(),
                    "responseMode": tx.response_mode.as_str(),
                    "byReference": tx.by_reference,
                    "clientId": tx.client_id,
                    "requested": tx.requested,
                    "expiresAt": js::iso(tx.expires_ms),
                    "received": verdict.is_some(),
                    "ok": verdict.map(|one| one.ok),
                    "decidedAt": verdict.map(|one| js::iso(one.at_ms)),
                    "claims": claims,
                    "failedChecks": failed,
                    "error": verdict.map_or("", |one| one.refused.as_str()),
                })
            })
            .collect();
        json!({ "verifications": rows, "total": all.len(), "limit": SHOWN })
    }
}
