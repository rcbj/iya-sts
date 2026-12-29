// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SIGNING IN WITH THE CLIENT CERTIFICATE OF THE CONNECTION: `GET
//! /tls/sign-in` (`tls_server.js`'s `answerCertificateSignIn()` and
//! `startCertificateSession()`), and what the sign-in screen is told of the
//! certificate on its own connection ([`screen`]).
//!
//! THE SESSION IS THE CERTIFICATE'S REALM'S, whichever realm the request
//! named: a realm's authority vouches for that realm's people.
//!
//! WHAT IS NOT HERE REFUSES. The hand-over of a certificate sign-in from the
//! mutual-TLS name to the public one (`certificate_handoff.ts`) is not in
//! this runtime. So a navigation token is one nobody issued, and a browser
//! that opened the address itself is sent to the sign-in screen of the
//! public name, as one is that names no arrival there.

use std::sync::Arc;

use axum::extract::{Request as HttpRequest, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_authn::ports::{self as authn, People as _};
use sts_authn_api::flow::StartedHere;
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::errors::{codes, known, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_credentials::evidence::Evidence;
use sts_mgmt_api::identity_verifications::Verified;
use sts_trust::revocation::Verdict;

use crate::family::{Family, Opened, Shared};
use crate::family_page::Arrived;
use crate::trust::sign_in::{Held, Holder, HolderNames, Peer};

mod screen;

const PATH: &str = "/tls/sign-in";
const PROTOCOL: &str = "TLS";
const METHOD: &str = "client certificate (GET /tls/sign-in)";
const VIA: &str =
    "a client certificate on the optional-client-certificate listener";

/// The family.
#[derive(Clone)]
pub struct CertificateSignIn {
    shared: Arc<Shared>,
}

/// The entries of the ambient realm.
pub(crate) struct Entries<'a>(pub(crate) &'a DirectoryPorts);

impl HolderNames for Entries<'_> {
    fn name_of(&self, subject: &str) -> Option<String> {
        Some(self.0.name_for_subject(subject)).filter(|name| !name.is_empty())
    }

    fn is_service_account(&self, name: &str) -> bool {
        let held = self.0.person_attribute(name, "stsServiceAccount");
        held.into_iter()
            .flatten()
            .any(|one| one.eq_ignore_ascii_case("true"))
    }
}

/// Why a certificate starts no session (`certificateRefusal()`).
struct NotTaken {
    /// The members beside `why`, as the answer has them.
    said: Json,
    why: String,
    code: Option<ErrorCode>,
    kind: Reason,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reason {
    Revocation,
    NotStored,
    NotAnIdentity,
    Application,
}

/// What a certificate earns beside its holder's name.
struct Card {
    amr: Vec<String>,
    smart_card: bool,
    card_auth: bool,
}

impl CertificateSignIn {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        Arc::new(CertificateSignIn { shared })
    }

    fn holder_of(&self, peer: &Peer) -> Holder {
        let deps = &self.shared.deps;
        deps.trust.holder_of(peer, &Entries(&deps.people))
    }

    /// `certificateRefusal()`: the rules that name nobody, in their order.
    fn refusal(
        &self,
        verdict: Option<&Verdict>,
        holder: &Holder,
    ) -> Option<NotTaken> {
        if let Some(status) = verdict.filter(|one| one.refused) {
            tracing::info!(
                "tls: a verified client certificate was refused a session on \
                 revocation: {}",
                status.why
            );
            return Some(NotTaken {
                said: json!({ "refusedOnRevocation": true }),
                why: format!(
                    "the certificate verified and was REFUSED ON REVOCATION \
                     (pki.revocationCheck is {}): {}",
                    status.policy, status.why
                ),
                code: Some(status.code_of()),
                kind: Reason::Revocation,
            });
        }
        if let Some(why) = self.shared.deps.trust.unverified_status(verdict) {
            tracing::info!(
                "{}tls: a verified client certificate started no session: \
                 {why}.",
                tag(codes::STS_TLS_0071)
            );
            return Some(NotTaken {
                said: json!({ "refusedOnRevocation": true,
                              "revocationRequired": true }),
                why: format!(
                    "the certificate verified and its revocation status was \
                     NOT VERIFIED: {why}"
                ),
                code: Some(codes::STS_TLS_0071),
                kind: Reason::Revocation,
            });
        }
        match holder {
            Holder::NotStored { twice, why } => {
                tracing::info!(
                    "tls: a verified client certificate from an outside \
                     certificate authority started no session: {why}."
                );
                let (error, code) = if *twice {
                    ("STORED_TWICE", codes::STS_TLS_0055)
                } else {
                    ("NOT_STORED", codes::STS_TLS_0054)
                };
                Some(NotTaken {
                    said: json!({ "refusedAsStored": error }),
                    why: format!(
                        "the certificate verified and is NOT AN IDENTITY \
                         here: {why}"
                    ),
                    code: Some(code),
                    kind: Reason::NotStored,
                })
            }
            Holder::NotOne { why, code } => {
                tracing::info!(
                    "tls: a verified client certificate was issued by this \
                     service and is not a TLS client identity, so no session \
                     was started: {why}."
                );
                Some(NotTaken {
                    said: json!({ "refusedAsIdentity": true }),
                    why: format!(
                        "the certificate verified and is NOT AN IDENTITY \
                         here: {why}"
                    ),
                    code: *code,
                    kind: Reason::NotAnIdentity,
                })
            }
            Holder::One(held) if held.kind == "application" => {
                tracing::info!(
                    "tls: a verified client certificate was issued to the \
                     application {}, which authenticates at the token \
                     endpoint (RFC 8705) and signs nobody in, so no session \
                     was started.",
                    held.name
                );
                Some(NotTaken {
                    said: json!({ "application": held.name }),
                    why: format!(
                        "the certificate verified and was issued to the \
                         application \"{}\"; an application presents it at \
                         the token endpoint under RFC 8705, and it is not a \
                         browser sign-in",
                        held.name
                    ),
                    code: None,
                    kind: Reason::Application,
                })
            }
            Holder::One(_) => None,
        }
    }

    /// `smartCardOf()` and `certificateAmrOf()`, or why the certificate of a
    /// key that works without a PIN is not taken (`cardAuthRefusalOf()`). It
    /// is asked in the certificate's realm.
    fn card_of(&self, peer: &Peer, username: &str) -> Result<Card, String> {
        let deps = &self.shared.deps;
        let enrolled = self.enrolled_piv(peer);
        let card_auth = enrolled == Some(true);
        let facts = &deps.signin.facts;
        if card_auth && !facts.authn_allows("smartCardCardAuth", "primary") {
            return Err("A PIV Card Authentication (slot 9e) certificate \
                        works without a PIN and does not sign in here (the \
                        authentication policy's PIV card authentication key \
                        row, piv.cardAuthSignIn while it is unset)."
                .to_string());
        }
        let family = self.shared.hardware_tokens.get();
        let amr: Vec<String> = family
            .and_then(std::sync::Weak::upgrade)
            .map_or_else(
                || vec!["swk"],
                |family| {
                    family.tokens.certificate_amr(
                        username,
                        &peer.fingerprint,
                        &peer.serial,
                    )
                },
            )
            .into_iter()
            .map(String::from)
            .collect();
        Ok(Card {
            smart_card: enrolled.is_some() || amr.iter().any(|one| one == "sc"),
            card_auth,
            amr,
        })
    }

    /// `enrolledPivOf()`: whether the certificate was enrolled for a key of a
    /// PIV card, and for the one that works without a PIN.
    fn enrolled_piv(&self, peer: &Peer) -> Option<bool> {
        let core = self.shared.deps.trust.enrollment()?;
        let found = core.find_enrolled(&peer.serial, None)?;
        let text = |value: &Json| {
            value.as_str().map(str::to_lowercase).unwrap_or_default()
        };
        let thumbprint = text(&found.record["thumbprint"]);
        let mine = peer.fingerprint.replace(':', "").to_lowercase();
        // A serial is one issuer's: another certificate may carry it.
        if !thumbprint.is_empty() && thumbprint != mine {
            return None;
        }
        let profile = text(&found.record["profile"]);
        let slot = text(&found.record["attestation"]["slot"]);
        if !profile.starts_with("piv-") && slot.is_empty() {
            return None;
        }
        Some(profile == "piv-card-auth" || slot == "9e")
    }

    /// `recordAutomatic(username, 'certificate', certificateFacts(cert))`,
    /// in the ambient realm.
    async fn keep(self, peer: Peer, username: String, address: String) {
        let deps = &self.shared.deps;
        let around = sts_http::call_log::carried();
        let at = realm::current();
        let (family, who) = (self.clone(), username.clone());
        let done = deps.threads.blocking.run(move || {
            let mut work = || family.record_verified(&peer, &who);
            realm::run_sync(at, || {
                sts_audit::AuditLog::with_source(&address, || match around {
                    Some(around) => around(&mut work),
                    None => work(),
                });
            });
        });
        if let Err(e) = done.await {
            tracing::error!(
                "{}identity-assurance: recording a certificate verification \
                 for {username} failed and was ignored; the sign-in stands: \
                 {e}",
                tag(codes::STS_OAUTH_0623)
            );
        }
    }

    fn record_verified(&self, peer: &Peer, username: &str) {
        let family = self.shared.verifications.get();
        let Some(family) = family.and_then(std::sync::Weak::upgrade) else {
            return;
        };
        let not_before = peer
            .not_before_ms
            .and_then(chrono::DateTime::from_timestamp_millis)
            .map(|at| at.format("%Y-%m-%dT%H:%M:%SZ").to_string());
        let by = Verified::Certificate {
            issuer: &peer.issuer,
            serial: &peer.serial,
            not_before: &json!(not_before),
        };
        family.record_automatic(username, &by, &peer.claims());
    }

    /// `recordRefusedCertificate()`, in the certificate's realm. The answer's
    /// own row carries the code where it has one.
    fn record_refused(
        &self,
        arrived: &Arrived,
        name: &str,
        code: Option<ErrorCode>,
        note: &str,
    ) {
        let who = sts_directory::funnel::identity_of(name, &|_| None);
        if who.key.is_empty() {
            return;
        }
        let deps = &self.shared.deps;
        let mut row = json!({
            "action": "authentication.refused", "outcome": "refused",
            "actor": who.key, "actorForm": who.form,
            "protocol": PROTOCOL, "channel": "tls",
            "address": arrived.address, "target": "",
            "summary": format!(
                "{} was refused through {PROTOCOL} ({METHOD})", who.key
            ),
            "detail": {
                "method": METHOD, "presented": who.form, "realm": who.realm,
                "sub": deps.people.subject_for_name(&who.key),
                "client_id": "", "application": "", "amr": "", "acr": "",
                "sessionId": "", "isClient": false, "note": note,
                "code": code.map(|one| one.to_string()).unwrap_or_default(),
            },
        });
        if code.is_none() {
            row["errorCode"] = json!(codes::STS_TLS_0060.as_str());
        }
        deps.audit.audit(&row);
    }
}

/// A session, or why there is none, as the answer's `session` says it.
struct Outcome {
    said: Json,
    code: Option<ErrorCode>,
    response: authn::Response,
}

impl Outcome {
    fn none(said: Json, why: &str, code: Option<ErrorCode>) -> Outcome {
        let mut all = json!({ "started": false });
        if let (Some(all), Json::Object(said)) = (all.as_object_mut(), said) {
            all.extend(said);
            all.insert("why".into(), json!(why));
        }
        Outcome {
            said: all,
            code,
            response: authn::Response::default(),
        }
    }

    fn is_started(&self) -> bool {
        self.said["started"] == true
    }
}

impl CertificateSignIn {
    /// `startCertificateSessionIn()`, in the certificate's realm.
    fn start(
        &self,
        arrived: &Arrived,
        peer: &Peer,
        verdict: Option<&Verdict>,
        held: &Held,
    ) -> Outcome {
        let deps = &self.shared.deps;
        let sessions = &deps.sessions;
        let request = arrived.session_request();
        let several = sessions.multiple_accounts();
        let username = held.name.as_str();
        if let Some(existing) = (!several)
            .then(|| sessions.session_of(&request, false))
            .flatten()
        {
            return Outcome::none(
                json!({ "id": existing["id"],
                        "username": existing["user"]["username"] }),
                "this browser already holds a sign-on session, and presenting \
                 a certificate to this listener does not start a second one",
                None,
            );
        }
        if username.is_empty() {
            let why = format!(
                "the certificate ({}) names nobody here: an outside \
                 certificate authority's certificate names only the one entry \
                 it is stored on (userCertificate), and nothing is read off \
                 its common name or subject",
                if peer.subject.is_empty() {
                    "no subject"
                } else {
                    &peer.subject
                }
            );
            return Outcome::none(json!({}), &why, None);
        }
        let card = match self.card_of(peer, username) {
            Ok(card) => card,
            Err(why) => {
                let code = Some(codes::STS_PIV_0013);
                return Outcome::none(json!({}), &why, code);
            }
        };
        // This door cannot ask for a second factor; the screen can.
        let required = deps.credentials.mfa_requirement_for(username);
        if deps.mode.verifies_credentials() && required["required"] == true {
            return Outcome::none(
                json!({}),
                "a second factor is required, so sign in on the sign-in \
                 screen and choose your certificate there",
                Some(codes::STS_TLS_0060),
            );
        }
        let is_held = several
            && sessions.account_sessions_of(&request).iter().any(|one| {
                one["user"]["username"].as_str().is_some_and(|name| {
                    name.to_lowercase() == username.to_lowercase()
                })
            });
        let evidence = Evidence {
            amr: card.amr.clone(),
            acr: "1".to_string(),
            credential: credential_of(peer, &card),
        };
        let mut detail = Map::new();
        detail.insert("protocol".into(), json!(PROTOCOL));
        detail.insert("method".into(), json!(METHOD));
        // Its risk is assessed once the session exists: what the policy reads
        // before that is the person's standing.
        let mut response = authn::Response::default();
        let session = evidence.start_session(
            sessions,
            &mut response,
            username,
            VIA,
            &mut detail,
            Some(&request),
        );
        let Some(session) = session else {
            tracing::info!(
                "tls: the issuance policy refused a session for {username} on \
                 a verified client certificate. The handshake and the chain \
                 are unaffected and are still reported."
            );
            let why = format!(
                "the issuance policy refused a session for \"{username}\". \
                 The certificate verified and the connection is unaffected — \
                 this is a POLICY decision about the SESSION. See \
                 /admin/roles and /admin/xacml."
            );
            let with = detail.get("refusedWith").and_then(Json::as_str);
            let code = with.and_then(known).unwrap_or(codes::STS_AUTHN_0010);
            return Outcome {
                response,
                ..Outcome::none(json!({}), &why, Some(code))
            };
        };
        let revocation = match verdict.filter(|one| one.checked) {
            Some(one) => format!(
                "its revocation was consulted ({}): {}",
                one.policy, one.why
            ),
            None => "NO REVOCATION WAS CHECKED (pki.revocationCheck is off)"
                .to_string(),
        };
        tracing::info!(
            "tls: {username} is signed in on a verified client certificate. \
             The chain verified and {revocation}"
        );
        let mut said = json!({
            "started": true, "id": session["id"], "username": username,
            "subject": peer.subject, "realm": realm::current_id(),
            "note": format!(
                "the chain verified against an anchor in this service's \
                 truststore and {revocation}. The session is this service \
                 tracking that the holder got in, which is what lets a \
                 global sign-out end it."
            ),
        });
        if several {
            let what = if is_held { "reauthenticated" } else { "added" };
            said["account"] = json!(what);
        }
        Outcome {
            said,
            code: None,
            response,
        }
    }

    /// `answerCertificateSignIn()`.
    async fn sign_in(
        &self,
        arrived: &Arrived,
        tls: Option<&sts_tls::TlsFacts>,
    ) -> Response {
        let deps = &self.shared.deps;
        let presented = tls.and_then(|one| one.peer_chain.first());
        let peer = tls.and_then(|one| deps.trust.verified_peer(one));
        let mut verdict = None;
        let mut outcome = Outcome::none(
            json!({}),
            "no verified client certificate on this connection, so there is \
             nobody to sign in",
            None,
        );
        let mut refused_source = None;
        if let Some(peer) = &peer {
            verdict = deps.trust.revocation_of(peer).await;
            let holder = self.holder_of(peer);
            let held = match &holder {
                Holder::One(held) => Some(held),
                _ => None,
            };
            let at = held
                .and_then(|one| deps.registry.get(&one.realm))
                .unwrap_or_else(realm::current);
            let refusal = self.refusal(verdict.as_ref(), &holder);
            let is_revoked = refusal
                .as_ref()
                .is_some_and(|one| one.kind == Reason::Revocation);
            outcome = match (refusal, held) {
                (Some(no), _) => Outcome::none(no.said, &no.why, no.code),
                (None, Some(held)) => realm::run_sync(at.clone(), || {
                    self.start(arrived, peer, verdict.as_ref(), held)
                }),
                (None, None) => outcome,
            };
            let person = held.filter(|one| one.kind == "person");
            if let Some(held) = person.filter(|one| !one.name.is_empty()) {
                let name = held.name.clone();
                if outcome.is_started() {
                    refused_source = realm::run(
                        at,
                        self.after(arrived, peer, name, &outcome.response),
                    )
                    .await;
                } else if outcome.said["id"].is_null() {
                    let note =
                        if is_revoked { "revoked" } else { "no-session" };
                    realm::run_sync(at, || {
                        self.record_refused(arrived, &name, outcome.code, note);
                    });
                }
            }
        }
        let mut answer = json!({
            "signedIn": outcome.is_started(),
            "session": outcome.said,
            "clientCertificate": {
                "presented": presented.is_some(),
                "verified": tls.is_some_and(|one| one.authorized),
                "thumbprint": presented.map(|der| {
                    sts_crypto::b64::encode(
                        &sts_crypto::jws_alg::Hash::Sha256.digest(der),
                    )
                }).unwrap_or_default(),
            },
            "revocation": verdict,
            "note": if presented.is_some() {
                "This port asks for a client certificate and requires none. \
                 What arrived is above; what it is worth is decided here for \
                 a session, and at each door that reads one for everything \
                 else."
            } else {
                "No client certificate arrived. This port asks every \
                 connection for one and requires none, so presenting it is \
                 the client's own doing — send one and this route will sign \
                 its holder in."
            },
        });
        if let Some(direct) = self.direct_base() {
            answer["mtls_sign_in"] =
                json!(format!("{direct}{}{PATH}", arrived.prefix));
        }
        let mut code = outcome.code;
        let mut sent = if let Some((why, no)) = refused_source {
            answer["signedIn"] = json!(false);
            answer["session"] = json!({ "started": false, "why": why });
            code = Some(no);
            said(StatusCode::FORBIDDEN, &answer)
        } else if outcome.is_started() && is_navigation(arrived) {
            // Nobody arrived at the public name first, so there is no
            // browser there to hand the session to.
            let (page, no) = self.to_public_login();
            tracing::info!(
                "{}tls: a certificate sign-in opened as a page carried no \
                 navigation token, so it names no arrival browser and no \
                 transfer to the public name was made.",
                tag(codes::STS_TLS_0098)
            );
            code = no.or(code);
            page
        } else {
            said(StatusCode::OK, &answer)
        };
        for line in &outcome.response.cookies {
            if let Ok(value) = HeaderValue::from_str(line) {
                sent.headers_mut().append(header::SET_COOKIE, value);
            }
        }
        match code {
            Some(code) => sts_http::mark(sent, code),
            None => sent,
        }
    }

    /// What follows a session, in its realm: what the certificate verified
    /// is kept, and the person is read from their sources (#94). `Some` where
    /// one of those refuses the sign-in, which has ended the session.
    async fn after(
        &self,
        arrived: &Arrived,
        peer: &Peer,
        name: String,
        response: &authn::Response,
    ) -> Option<(String, ErrorCode)> {
        let address = arrived.address.clone();
        self.clone().keep(peer.clone(), name, address).await;
        let started = StartedHere::of(response, &Json::Null)?;
        let request = arrived.session_request();
        let signin = &self.shared.deps.signin;
        let read = signin.read_sources(&started, &request).await;
        read.err().map(|no| (no.why, no.code))
    }

    /// `mtlsDirectBase()`.
    fn direct_base(&self) -> Option<String> {
        let held = self.shared.deps.settings.value_of("global.mtlsBaseUrl");
        let base = held.as_str().trim().trim_end_matches('/').to_string();
        (!base.is_empty()).then_some(base)
    }

    /// `redirectToPublicLogin()`: never to an address the request named.
    fn to_public_login(&self) -> (Response, Option<ErrorCode>) {
        let settings = &self.shared.deps.settings;
        let pinned =
            ["global.publicBaseUrl", "oauth2.issuer"]
                .iter()
                .find_map(|key| {
                    let held = settings.value_of(key);
                    let url = url::Url::parse(held.as_str().trim()).ok()?;
                    url.has_host().then(|| url.origin().ascii_serialization())
                });
        let Some(origin) = pinned else {
            let mut out = Response::new(axum::body::Body::from(
                "This name has no pinned public issuer.\n",
            ));
            *out.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            put(&mut out, "content-type", "text/plain; charset=utf-8");
            put(&mut out, "cache-control", "no-store");
            return (out, Some(codes::STS_TLS_0091));
        };
        let prefix = self.shared.deps.registry.current_prefix();
        let to = format!("{origin}{prefix}/authn/login");
        let mut out = sts_http::redirect_with(StatusCode::SEE_OTHER, &to);
        put(&mut out, "cache-control", "no-store");
        put(&mut out, "referrer-policy", "no-referrer");
        (out, None)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn get(self, request: HttpRequest) -> Response {
        let arrived = Arrived::of(&self.shared.deps, &request);
        let tls = facts_of(request.extensions());
        if self.shared.deps.mode.binds_sign_in_steps() && is_foreign(&arrived) {
            let refused = said(
                StatusCode::FORBIDDEN,
                &json!({ "signedIn": false, "error": "access_denied",
                    "error_description": "Open this address directly to sign \
                                          in with a certificate." }),
            );
            return sts_http::mark(refused, codes::STS_TLS_0059);
        }
        let presented =
            tls.as_ref().is_some_and(|one| !one.peer_chain.is_empty());
        if is_navigation(&arrived) && !presented && self.direct_base().is_some()
        {
            let (page, code) = self.to_public_login();
            return match code {
                Some(code) => sts_http::mark(page, code),
                None => page,
            };
        }
        self.sign_in(&arrived, tls.as_ref()).await
    }

    /// The form of the hand-over. No token was issued here, so whatever is
    /// posted is none.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn post(self, request: HttpRequest) -> Response {
        let peer = request
            .extensions()
            .get::<sts_http::client_address::Peer>()
            .copied();
        let http = &self.shared.deps.http;
        let (status, code) = if http.peer_in_edge_proxies(peer.as_ref()) {
            (StatusCode::FORBIDDEN, codes::STS_TLS_0094)
        } else {
            (StatusCode::BAD_REQUEST, codes::STS_TLS_0095)
        };
        let refused = json!({ "signedIn": false, "error": "access_denied" });
        sts_http::mark(said(status, &refused), code)
    }
}

fn credential_of(peer: &Peer, card: &Card) -> Json {
    let mut out = json!({ "kind": "certificate", "id": peer.fingerprint,
                          "serial": peer.serial });
    if card.smart_card {
        out["smartCard"] = json!(true);
    }
    if card.card_auth {
        out["cardAuth"] = json!(true);
    }
    out
}

fn facts_of(found: &axum::http::Extensions) -> Option<sts_tls::TlsFacts> {
    found.get::<sts_tls::ConnectionFacts>()?.tls.clone()
}

fn put(response: &mut Response, name: &'static str, value: &'static str) {
    let value = HeaderValue::from_static(value);
    response.headers_mut().insert(name, value);
}

fn said(status: StatusCode, body: &Json) -> Response {
    let mut out = Response::new(axum::body::Body::from(body.to_string()));
    *out.status_mut() = status;
    put(&mut out, "content-type", "application/json; charset=utf-8");
    put(&mut out, "cache-control", "no-store");
    out
}

/// `documentNavigation()`: a browser that opened the address as a page.
fn is_navigation(arrived: &Arrived) -> bool {
    let of = |name: &str| arrived.header(name).to_lowercase();
    of("sec-fetch-dest") == "document" && of("sec-fetch-mode") == "navigate"
}

/// `foreignCertificateSignIn()`: a browser that did not open the address
/// itself. One that says nothing is no browser of today.
fn is_foreign(arrived: &Arrived) -> bool {
    let of = |name: &str| arrived.header(name).to_lowercase();
    let site = of("sec-fetch-site");
    let is_said = [&site, &of("sec-fetch-dest"), &of("sec-fetch-mode")]
        .iter()
        .any(|one| !one.is_empty());
    let own = site == "none" || site == "same-origin";
    is_said && !(own && is_navigation(arrived))
}

impl Family for CertificateSignIn {
    fn name(&self) -> &'static str {
        "certificate-sign-in"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        type At = State<CertificateSignIn>;
        let get = |State(me): At, request: HttpRequest| me.get(request);
        let post = |State(me): At, request: HttpRequest| me.post(request);
        axum::Router::new()
            .route(PATH, axum::routing::get(get).post(post))
            .with_state((*self).clone())
    }

    fn opened(&self, services: &Opened) {
        services.authn.set_certificates(Arc::new(self.clone()));
    }
}
