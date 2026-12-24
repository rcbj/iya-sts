// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SINGLE SIGN-ON SERVICE: an AuthnRequest on the Redirect, POST or
//! SimpleSign binding, and the sign-in this identity provider starts itself
//! (`/saml2/unsolicited`, saml-profiles-2.0-os section 4.1.5).
//!
//! **AN AUTHNREQUEST IS ANSWERED ONCE** (#1451): its issuer and ID are
//! claimed for the realm before anything is decided, and one that was
//! claimed before is refused. While the person is at the sign-in screen it
//! is held (`saml2_sso.pendingRequests`) and comes back as `?rid=`.

use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js;
use sts_credentials::phishing::PhishingResistance;
use sts_oauth::signin::Begin;
use sts_pdp::answer::Answer;
use sts_pdp::issuance::Kind;
use sts_saml::binding::{self as wire, encode_uri_component};
use sts_saml::request::{read_authn_request, AuthnRequest};
use sts_ws_federation::return_address::is_http_url;

use super::issue::{no_store, reading_of, Asked, Status, To};
use super::parties::{
    deliverable, name_id_policy_problem, registered_acs_for, AcsAsked, Signed,
};
use super::{
    binding, name_id_format, number_of, status, text, truthy_of, Said, Saml,
    Scoped, CLAIM_SKEW_MS, PROTOCOL, SLO_PATH, SSO_PATH, UNSOLICITED_PATH,
};
use crate::browser_sso::{Agreement, Asking, Visit};
use crate::family_oid4vc::now_ms;

const SETTING: &str = "saml2.ssoConsent";
const REPROMPTED: &str = "reprompted";

/// A message's envelope, as saml-core-2.0-os section 3.2 has it checked.
pub(crate) struct Envelope<'a> {
    pub what: &'a str,
    pub version: &'a str,
    pub issue_instant: &'a str,
    pub destination: &'a str,
    pub signed: bool,
}

/// Why a message is not answered.
pub(crate) struct Problem {
    pub code: ErrorCode,
    pub title: String,
    pub why: String,
}

/// The parameters of a request, each given once.
pub(crate) struct Params(Vec<(String, String)>);

impl Params {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn of(visit: &Visit) -> Params {
        Params(visit.params())
    }
    /// '' for one that was not given.
    // A hot path, a read of one parameter: no span.
    pub(crate) fn get(&self, name: &str) -> &str {
        let held = self.0.iter().find(|(n, _)| n == name);
        held.map_or("", |(_, v)| v.as_str())
    }
}

/// A request on its way to an answer.
struct Flow<'a> {
    visit: &'a Visit,
    request: AuthnRequest,
    /// The row it is held as while the person is somewhere else. It is
    /// stored only when it has to be.
    row: Json,
    /// It came back as `?rid=`.
    returned_row: bool,
    to: To,
    acs_from: String,
    binding_stated: bool,
}

fn username(session: &Json) -> String {
    text(&session["user"]["username"])
}

// A hot path, a row of the sign-in screen: no span.
pub(super) fn detail(label: &str, value: &str, note: &str) -> Json {
    json!({ "label": label, "value": value, "note": note })
}

fn without(query: &str, names: &[&str]) -> String {
    query
        .split('&')
        .filter(|part| {
            let name = part.split('=').next().unwrap_or("");
            !part.is_empty() && !names.contains(&name)
        })
        .collect::<Vec<_>>()
        .join("&")
}

impl Saml {
    // `requestTtlMs()`.
    fn request_ttl_ms(&self) -> i64 {
        (self.number("saml2.requestTtlMin") * 60_000.0) as i64
    }

    /// `envelopeProblem()`: the version, how old it is, and where it was
    /// sent to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn envelope_problem(
        &self,
        visit: &Visit,
        e: &Envelope<'_>,
    ) -> Option<Problem> {
        let problem =
            |code, title: String, why| Some(Problem { code, title, why });
        if e.version != "2.0" {
            return problem(
                codes::STS_SAML_0087,
                format!("That {} is not SAML 2.0", e.what),
                format!(
                    "Its Version is \"{}\"; this endpoint speaks SAML 2.0 \
                     (saml-core-2.0-os section 3.2.2.1).",
                    e.version
                ),
            );
        }
        let now = now_ms();
        let window = self.request_ttl_ms();
        let issued = sts_saml::sp_metadata::instant_of(e.issue_instant);
        let fresh = issued.is_some_and(|at| {
            at <= now + CLAIM_SKEW_MS && at >= now - window - CLAIM_SKEW_MS
        });
        if !fresh {
            return problem(
                codes::STS_SAML_0086,
                format!("That {} is not fresh", e.what),
                format!(
                    "Its IssueInstant is \"{}\". A request is accepted from a \
                     minute in the future to {} minute(s) in the past \
                     (saml2.requestTtlMin, plus a minute of clock \
                     disagreement); an older one is a replay or a stale page, \
                     and a missing one is not a SAML message.",
                    e.issue_instant,
                    (window as f64 / 60_000.0).round()
                ),
            );
        }
        let arrived = format!("{}{}", visit.base, visit.path);
        let elsewhere = if e.destination.is_empty() {
            e.signed
        } else {
            e.destination != arrived
        };
        if !elsewhere {
            return None;
        }
        problem(
            codes::STS_SAML_0085,
            format!("That {} was addressed elsewhere", e.what),
            if e.destination.is_empty() {
                "It is signed and carries no Destination, which \
                 saml-bindings-2.0-os sections 3.4.5.2 and 3.5.5.2 require of \
                 a signed message, so what it was signed for cannot be told."
                    .to_string()
            } else {
                format!(
                    "Its Destination is \"{}\", and it arrived at \
                     \"{arrived}\". saml-core-2.0-os section 3.2.1 has the \
                     recipient discard a message whose Destination is not the \
                     location it was received at — a signature over a message \
                     sent to another endpoint is not a signature about this \
                     one.",
                    e.destination
                )
            },
        )
    }

    /// `singleSignOn()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn single_sign_on(
        self: &std::sync::Arc<Self>,
        visit: &Visit,
        segment: &str,
    ) -> Response {
        if let Some(refused) = self.refused_repeat(visit) {
            return refused;
        }
        let params = Params::of(visit);
        let scoped = self.scoped(segment);
        // The claim is taken before anything is decided, and stands whatever
        // is: an ID that was refused is not presented again.
        let claimed = self.claim_request(&params, &scoped);
        let place = format!("{SSO_PATH}/{{sp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        let rid = params.get("rid");
        let held = match rid {
            "" => None,
            rid => {
                let row = self.stack.pending.get(rid).filter(|row| {
                    number_of(row.get("expires")) >= now_ms() as f64
                });
                if row.is_none() {
                    return self.held_no_longer(visit);
                }
                row
            }
        };
        let of_row = |name: &str| held.as_ref().map(|row| text(&row[name]));
        let encoded = of_row("samlRequest")
            .unwrap_or_else(|| params.get("SAMLRequest").to_string());
        if encoded.is_empty() {
            return self.page(
                "SAML 2.0 Single Sign-On service",
                &self.describe_sso(visit, &scoped.entity_id),
                " lang=\"en\"",
            );
        }
        let relay_state = of_row("relayState")
            .unwrap_or_else(|| params.get("RelayState").to_string());
        let arrived_by = of_row("arrivedBy").unwrap_or_else(|| {
            binding(if visit.method != "POST" {
                "redirect"
            } else if params.get("Signature").is_empty() {
                "post"
            } else {
                "simpleSign"
            })
            .to_string()
        });
        let xml = wire::decode_message(&encoded);
        let request = match read_authn_request(&xml) {
            Ok(request) => request,
            Err(why) => {
                return self.error(
                    visit,
                    &Said {
                        status: 400,
                        code: Some(codes::STS_SAML_0002),
                        title: "That is not an AuthnRequest",
                        detail: format!(
                            "{why}. The Single Sign-On service reads \
                             <samlp:AuthnRequest> (saml-core-2.0-os section \
                             3.4.1); a <samlp:LogoutRequest> goes to \
                             {SLO_PATH}."
                        ),
                        ..Said::default()
                    },
                );
            }
        };
        let sp = if request.issuer.is_empty() {
            scoped.entity_id.clone()
        } else {
            request.issuer.clone()
        };
        let returned_row = held.is_some();
        let row = match held {
            Some(row) => row,
            None => match self.admitted(
                visit,
                &params,
                &request,
                &xml,
                &sp,
                &relay_state,
                claimed,
            ) {
                Err(refused) => return *refused,
                Ok(verification) => json!({
                    "id": sts_saml::assertion::gen_id(),
                    "samlRequest": encoded,
                    "relayState": relay_state,
                    "arrivedBy": arrived_by,
                    "signature": params.get("Signature"),
                    "sigAlg": params.get("SigAlg"),
                    "verification": verification,
                }),
            },
        };
        // A POST from another site carries no SameSite cookie: the browser
        // comes back by GET, where the session can be read.
        if !returned_row && arrived_by != binding("redirect") {
            let to =
                format!("{}{}", visit.prefix, self.hold(visit, row, false));
            return no_store(sts_http::redirect_with(
                axum::http::StatusCode::SEE_OTHER,
                &to,
            ));
        }
        self.answered(visit, &params, sp, request, row, returned_row)
    }

    // What comes back to a request that is held no longer, or was answered.
    fn held_no_longer(&self, visit: &Visit) -> Response {
        self.error(
            visit,
            &Said {
                status: 400,
                code: Some(codes::STS_SAML_0001),
                title: "This sign-in request has expired",
                detail: format!(
                    "A request is held for {} minute(s) \
                     (saml2.requestTtlMin) while the browser is at the \
                     sign-in screen. Start the AuthnRequest again from the \
                     service provider.",
                    self.number("saml2.requestTtlMin")
                ),
                ..Said::default()
            },
        )
    }

    // The claim of an AuthnRequest that names itself and its issuer. Only a
    // message arriving is claimed: a held one was.
    fn claim_request(
        &self,
        params: &Params,
        scoped: &Scoped,
    ) -> Result<(), ClaimRefused> {
        let encoded = params.get("SAMLRequest");
        if !params.get("rid").is_empty() || encoded.is_empty() {
            return Ok(());
        }
        let Ok(request) = read_authn_request(&wire::decode_message(encoded))
        else {
            return Ok(());
        };
        let issuer = if request.issuer.is_empty() {
            &scoped.entity_id
        } else {
            &request.issuer
        };
        if request.id.is_empty() || issuer.is_empty() {
            return Ok(());
        }
        let claim = self.claim(
            "saml2.authnrequest",
            &format!("{issuer}\n{}", request.id),
            self.request_ttl_ms() + CLAIM_SKEW_MS,
        )?;
        // One that was not answered has not been used: the browser sends it
        // again when the page is loaded again.
        release_unless_committed(&self.deps().claims, &claim);
        Ok(())
    }

    // Holds a request, and says where it comes back to. `asked` is a person
    // sent to be asked something, after which an answer is owed.
    fn hold(&self, visit: &Visit, mut row: Json, asked: bool) -> String {
        let now = now_ms();
        row["expires"] = json!(now + self.request_ttl_ms());
        if asked {
            row["forcedAt"] = json!(now / 1000);
        }
        let id = text(&row["id"]);
        let pending = &self.stack.pending;
        pending.set(&id, row);
        pending
            .in_realm(&sts_core::realm::current_id())
            .retain(|_, one| number_of(one.get("expires")) >= now as f64);
        // Without the realm's segment, as every address the sign-in service
        // comes back to: the ticket it adds is for the path it is read at.
        format!("{}?rid={}", visit.path, encode_uri_component(&id))
    }

    // A request seen for the first time: who sent it, whether it is signed
    // by them, and whether it is new.
    #[allow(clippy::too_many_arguments)]
    fn admitted(
        &self,
        visit: &Visit,
        params: &Params,
        request: &AuthnRequest,
        xml: &str,
        sp: &str,
        relay_state: &str,
        claimed: Result<(), ClaimRefused>,
    ) -> Result<Json, Box<Response>> {
        let refuse = |status, code, title: &str, detail: String| {
            Box::new(self.error(
                visit,
                &Said {
                    status,
                    code: Some(code),
                    title,
                    detail,
                    sp,
                    relay_state: Some(relay_state),
                    ..Said::default()
                },
            ))
        };
        if !self.deps().mode.issues_to_unregistered_applications()
            && !self.registered_ahead(sp)
        {
            if !sp.is_empty() && self.apps().get(sp).is_none() {
                self.metadata.queue_lookup(sp);
            }
            let named = if sp.is_empty() {
                "The AuthnRequest names no Issuer, so no ".to_string()
            } else {
                format!("The AuthnRequest's Issuer is \"{sp}\", and no ")
            };
            return Err(refuse(
                403,
                codes::STS_SAML_0103,
                "That service provider is not registered",
                format!(
                    "{named}SAML 2.0 service provider is registered under it \
                     in this realm. In product mode this identity provider \
                     answers only a service provider registered ahead of time \
                     (the console, /admin-api, RFC 7591, an LDAP add under \
                     ou=applications or verified metadata); one that was only \
                     seen is not registered, and no Response is sent anywhere."
                ),
            ));
        }
        let checked = self.check_signature(
            visit,
            &Signed {
                what: "AuthnRequest",
                field: "SAMLRequest",
                xml,
                sp,
            },
        );
        let a = &checked.assessment;
        if let Some((code, title, why)) = &checked.refusal {
            if !sp.is_empty() && self.apps().get(sp).is_some() {
                self.record(json!({
                    "identifier": sp,
                    "kind": "saml2-service-provider",
                    "protocol": PROTOCOL,
                    "counts": false,
                    "note": "sent an AuthnRequest to the Web Browser SSO \
                             profile",
                    "fields": {
                        "samlAuthnRequestSigned":
                            if a.signed { "TRUE" } else { "FALSE" },
                        "samlAuthnRequestVerification": checked.summary,
                    },
                }));
            }
            let title = match *title {
                "" => "That AuthnRequest's signature is not accepted",
                title => title,
            };
            return Err(refuse(403, *code, title, why.clone()));
        }
        let problem = self
            .envelope_problem(
                visit,
                &Envelope {
                    what: "AuthnRequest",
                    version: &request.version,
                    issue_instant: &request.issue_instant,
                    destination: &request.destination,
                    signed: a.signed,
                },
            )
            .or_else(|| replayed(claimed, &request.id, sp));
        if let Some(p) = problem {
            self.audit(json!({
                "action": "saml2.authnrequest",
                "outcome": "refused",
                "errorCode": p.code.as_str(),
                "protocol": PROTOCOL,
                "channel": "http",
                "target": sp,
                "summary": format!("An AuthnRequest was refused: {}", p.title),
                "detail": { "id": request.id,
                            "issueInstant": request.issue_instant,
                            "destination": request.destination },
            }));
            tracing::warn!(
                "saml2: refused an AuthnRequest from \"{sp}\": {}",
                p.why
            );
            return Err(refuse(400, p.code, &p.title, p.why));
        }
        tracing::debug!(
            "saml2: admitted with SigAlg {:?}",
            params.get("SigAlg")
        );
        Ok(json!({
            "signed": a.signed,
            "outcome": a.outcome,
            "binding": a.binding,
            "sigAlg": a.sig_alg,
            "weak": a.weak,
            "why": a.why,
            "summary": checked.summary,
            "observed": checked.observed,
        }))
    }

    // Where the answer goes, and on what: refused as a page, because there
    // is nowhere yet to send a Response to.
    fn answered(
        &self,
        visit: &Visit,
        params: &Params,
        sp: String,
        request: AuthnRequest,
        row: Json,
        returned_row: bool,
    ) -> Response {
        let relay_state = text(&row["relayState"]);
        let refuse = |code, title: &str, detail, acs: &str, on: &str, more| {
            self.error(
                visit,
                &Said {
                    status: 400,
                    code: Some(code),
                    title,
                    detail,
                    background: more,
                    sp: &sp,
                    acs,
                    binding: on,
                    relay_state: Some(&relay_state),
                    ..Said::default()
                },
            )
        };
        if sp.is_empty() {
            return refuse(
                codes::STS_SAML_0003,
                "The AuthnRequest names no issuer",
                "A <saml:Issuer> is what says which service provider this \
                 request is from, and it becomes the assertion's audience \
                 restriction. An assertion with no audience is one any \
                 service provider would be entitled to accept."
                    .to_string(),
                "",
                "",
                "",
            );
        }
        const UNREGISTERED: &str =
            "That assertion consumer service is not registered";
        let known = self.fields_of(&sp);
        let consumed = match registered_acs_for(
            &AcsAsked {
                index: &request.acs_index,
                url: &request.acs_url,
                binding: &request.protocol_binding,
            },
            &known,
        ) {
            Some(Err(no)) => {
                return refuse(
                    no.code,
                    UNREGISTERED,
                    no.why,
                    &request.acs_url,
                    "",
                    "",
                );
            }
            Some(Ok(one)) => Some(one),
            None => None,
        };
        let requested = consumed.as_ref().map_or(&request.acs_url, |c| &c.url);
        let place = match self.return_address(
            &sp,
            &known,
            requested,
            "AssertionConsumerServiceURL",
        ) {
            Ok(place) => place,
            Err(no) => {
                return refuse(
                    no.code.unwrap_or(codes::STS_SAML_0005),
                    UNREGISTERED,
                    no.why,
                    &request.acs_url,
                    "",
                    "",
                );
            }
        };
        if !is_http_url(&place.url) {
            return refuse(
                codes::STS_SAML_0006,
                "The assertion consumer service URL must be absolute",
                format!(
                    "It is \"{}\". The response is delivered to that address \
                     by form POST, by redirect or as an artifact, and a \
                     relative value addresses this service instead — which \
                     looks exactly like a service provider that ignored the \
                     response.",
                    place.url
                ),
                &place.url,
                "",
                "",
            );
        }
        let asked = request.protocol_binding.as_str();
        let able = sts_saml::model::terms("saml2.binding", Some("response"));
        if !asked.is_empty() && !able.contains(&asked) {
            return refuse(
                codes::STS_SAML_0007,
                "That response binding is not implemented",
                format!(
                    "This request asked for ProtocolBinding=\"{asked}\". This \
                     identity provider delivers a response over HTTP POST, \
                     HTTP Redirect and HTTP Artifact, which are the three its \
                     metadata advertises."
                ),
                &place.url,
                asked,
                "paos",
            );
        }
        let (on, stated, from) = match consumed {
            Some(c) if deliverable(&c.binding) => (c.binding, true, c.from),
            other => (
                if asked.is_empty() {
                    binding("post").to_string()
                } else {
                    asked.to_string()
                },
                !asked.is_empty(),
                other.map_or(place.from, |c| c.from),
            ),
        };
        let verification = &row["verification"];
        self.record(json!({
            "identifier": sp,
            "kind": "saml2-service-provider",
            "protocol": PROTOCOL,
            "note": "sent an AuthnRequest to the Web Browser SSO profile",
            "counts": false,
            "fields": {
                "samlEntityId": sp,
                "samlAssertionConsumerService": place.url,
                "samlNameIdFormat": request.name_id_format,
                "samlResponseBinding": on,
                "samlAuthnRequestSigned":
                    if verification["signed"] == json!(true) {
                        "TRUE"
                    } else {
                        "FALSE"
                    },
                "samlAuthnRequestVerification": text(&verification["summary"]),
                "samlObservedSigningCertificate":
                    text(&verification["observed"]),
            },
        }));
        let to = To {
            idp: self.entity_id(visit),
            acs: place.url,
            binding: on,
            relay_state,
            in_response_to: request.id.clone(),
            sp,
        };
        let problem = name_id_policy_problem(&request.name_id_format, &known);
        self.signed_on(
            Flow {
                visit,
                request,
                row,
                returned_row,
                to,
                acs_from: from,
                binding_stated: stated,
            },
            params,
            problem,
        )
    }

    // Lets go of the held request and tells the service provider why.
    fn told(
        &self,
        flow: &Flow<'_>,
        code: ErrorCode,
        said: Status<'_>,
        title: &str,
        note: String,
    ) -> Response {
        if flow.returned_row {
            self.stack.pending.delete(&text(&flow.row["id"]));
        }
        self.tell(flow.visit, &flow.to, code, said, (title, note))
    }

    // The answer a service provider gets: the person's sign-in, or a status.
    fn signed_on(
        &self,
        flow: Flow<'_>,
        params: &Params,
        policy_problem: String,
    ) -> Response {
        const REFUSED: &str = "Refused — SAML 2.0";
        let (visit, request) = (flow.visit, &flow.request);
        let sp = flow.to.sp.as_str();
        if !self.on(sp, "saml2.spInitiatedSso") {
            return self.told(
                &flow,
                codes::STS_SAML_0111,
                Status {
                    code: status("Responder"),
                    sub: status("RequestDenied"),
                    message: "This identity provider does not answer a \
                              sign-in this service provider starts \
                              (saml2.spInitiatedSso is off for it)."
                        .to_string(),
                },
                REFUSED,
                "A <samlp:Response> carrying RequestDenied. \
                 Service-provider-initiated sign-in is turned off for this \
                 service provider."
                    .to_string(),
            );
        }
        if !policy_problem.is_empty() {
            return self.told(
                &flow,
                codes::STS_SAML_0071,
                Status {
                    code: status("Requester"),
                    sub: status("InvalidNameIDPolicy"),
                    message: policy_problem.clone(),
                },
                REFUSED,
                format!(
                    "A <samlp:Response> carrying InvalidNameIDPolicy. \
                     {policy_problem}"
                ),
            );
        }
        if !params.get("authn_error").is_empty() {
            let why = match params.get("authn_error_description") {
                "" => params.get("authn_error"),
                why => why,
            };
            return self.told(
                &flow,
                codes::STS_SAML_0009,
                Status {
                    code: status("Responder"),
                    sub: status("AuthnFailed"),
                    message: why.to_string(),
                },
                "Sign-in failed — SAML 2.0",
                "A <samlp:Response> carrying AuthnFailed. Unlike \
                 WS-Federation's passive profile, this one has somewhere to \
                 report a cancellation to."
                    .to_string(),
            );
        }
        let sessions = &self.deps().sessions;
        let hint = if request.subject_hint_format == name_id_format("transient")
        {
            json!({})
        } else {
            json!({ "loginHint": request.subject_hint })
        };
        sessions.hint_account(&visit.request, &hint);
        let session = self.browser.session(visit);
        let demands =
            sts_saml::model::terms("saml2.authnContext", Some("mfaDemand"));
        let contexts = json!(request.requested_authn_contexts);
        let wants_mfa = request
            .requested_authn_contexts
            .iter()
            .any(|one| demands.contains(&one.as_str()));
        let (force_key, class, _) = PhishingResistance::sign_in_for(&contexts);
        let mfa_unmet = wants_mfa
            && session
                .as_ref()
                .is_some_and(|s| !reading_of(s).multi_factor);
        let eap_unmet = session
            .as_ref()
            .is_some_and(|s| !PhishingResistance::eap_demand_met(s, &contexts));
        let forced_at = number_of(flow.row.get("forcedAt"));
        let returned = flow.returned_row && forced_at > 0.0;
        let role_owed = session
            .as_ref()
            .is_some_and(|s| self.shared.issuance.role_choice_owed(s, sp));
        let stale = mfa_unmet || eap_unmet || role_owed;
        if !returned && (session.is_none() || request.force_authn || stale) {
            if request.is_passive {
                return self.no_passive(&flow, session.is_some(), {
                    eap_unmet && !mfa_unmet
                });
            }
            let begin = Begin {
                hint: request.subject_hint.clone(),
                application: sp.to_string(),
                force_mfa: wants_mfa,
                force_key,
                phishing_class: class,
                account_choice: if request.force_authn { "never" } else { "" }
                    .to_string(),
                protocol: PROTOCOL.to_string(),
                details: self.details(&flow, stale, mfa_unmet),
                ..Begin::default()
            };
            return self.sent_to_sign_in(visit, begin, flow.row);
        }
        if returned {
            let fresh = session
                .as_ref()
                .is_some_and(|s| number_of(s.get("authTime")) >= forced_at);
            let unmet = if session.is_none() || (request.force_authn && !fresh)
            {
                Some(codes::STS_SAML_0055)
            } else if mfa_unmet {
                Some(codes::STS_SAML_0056)
            } else if eap_unmet {
                Some(codes::STS_SAML_0116)
            } else {
                None
            };
            if let Some(code) = unmet {
                return self.came_back_short(&flow, code, session.is_none());
            }
        }
        let Some(session) = session else {
            // Not reached: with no session the person was sent to sign in,
            // or came back short.
            return self.came_back_short(&flow, codes::STS_SAML_0055, true);
        };
        let gate = self.gate(sp, &session, GivenTo::Browser);
        if !gate.allowed {
            let again = !returned && !request.is_passive;
            if let Some(allowed) =
                again.then(|| other_mechanisms(&gate, &session)).flatten()
            {
                let begin = Begin {
                    hint: username(&session),
                    application: sp.to_string(),
                    force_key,
                    phishing_class: class,
                    protocol: PROTOCOL.to_string(),
                    details: mechanism_details(sp, &allowed.1),
                    ..Begin::default()
                };
                let out = self.sent_to_sign_in(visit, begin, flow.row);
                return sts_http::mark(out, allowed.0);
            }
            return self.told(
                &flow,
                denied_code(&gate, true),
                Status {
                    code: status("Responder"),
                    sub: status("RequestDenied"),
                    message: gate.why.to_string(),
                },
                "Refused by policy — SAML 2.0",
                "A <samlp:Response> carrying RequestDenied. The person signed \
                 in; the XACML issuance policy would not let this service \
                 provider have an assertion for them."
                    .to_string(),
            );
        }
        match self.browser.agreement(&Asking {
            application: sp,
            username: &username(&session),
            setting: SETTING,
            denied: !params.get("consent_error").is_empty(),
            passive: request.is_passive,
        }) {
            Agreement::Given => {}
            Agreement::Ask(scopes) => {
                let back = self.hold(visit, flow.row.clone(), false);
                return self
                    .asked_to_agree(visit, &session, &flow.to, &scopes, &back);
            }
            Agreement::Refused { passive, why } => {
                return self.told(
                    &flow,
                    if passive {
                        codes::STS_SAML_0119
                    } else {
                        codes::STS_SAML_0120
                    },
                    Status {
                        code: status("Responder"),
                        sub: status(if passive {
                            "NoPassive"
                        } else {
                            "RequestDenied"
                        }),
                        message: why.to_string(),
                    },
                    "No consent — SAML 2.0",
                    why.to_string(),
                );
            }
        }
        if flow.returned_row {
            let first = self.answers_held("saml2.held", &flow.row);
            self.stack.pending.delete(&text(&flow.row["id"]));
            match first {
                Ok(()) => {}
                Err(ClaimRefused::Held) => return self.held_no_longer(visit),
                Err(store) => {
                    let said = Status {
                        code: status("Responder"),
                        sub: "",
                        message: String::new(),
                    };
                    return match replayed(Err(store), &request.id, sp) {
                        Some(p) => {
                            self.told(&flow, p.code, said, &p.title, p.why)
                        }
                        None => self.held_no_longer(visit),
                    };
                }
            }
        }
        sessions.note_presented(
            &text(&session["id"]),
            PROTOCOL,
            Some(&visit.request),
            sp,
        );
        self.issue(
            visit,
            &session,
            &Asked {
                name_id_format: request.name_id_format.clone(),
                contexts: request.requested_authn_contexts.clone(),
            },
            &flow.to,
        )
    }

    // IsPassive, and somebody would have to be asked.
    fn no_passive(
        &self,
        flow: &Flow<'_>,
        signed_in: bool,
        eap_only: bool,
    ) -> Response {
        let sessions = &self.deps().sessions;
        let visit = flow.visit;
        let choice = match signed_in {
            true => None,
            false => sessions.account_choice_needed(&visit.request),
        };
        if choice.as_ref().is_some_and(|c| c["reason"] == "ambiguous") {
            sessions.note_account_ambiguous(
                &visit.request,
                PROTOCOL,
                "NoPassive was answered (IsPassive)",
            );
        }
        let message = if signed_in && eap_only {
            "The session here does not meet the RequestedAuthnContext, and \
             IsPassive forbids asking for it."
        } else if signed_in {
            "The session here has one factor and this request asked for more, \
             and IsPassive forbids asking for it."
        } else if choice.is_some() {
            "This request cannot be answered without asking the person at the \
             browser, and IsPassive forbids asking."
        } else {
            "There is no browser session here, and IsPassive forbids asking \
             for one."
        };
        // The held row stays, as Node leaves it: nobody was asked.
        self.tell(
            visit,
            &flow.to,
            codes::STS_SAML_0008,
            Status {
                code: status("Responder"),
                sub: status("NoPassive"),
                message: message.to_string(),
            },
            (
                "Refused — SAML 2.0",
                "A <samlp:Response> carrying NoPassive. IsPassive=\"true\" \
                 forbids this identity provider from taking control of the \
                 user interface, so it reports rather than asks."
                    .to_string(),
            ),
        )
    }

    // Back from the sign-in screen without what was asked for: a status,
    // rather than the screen a second time.
    fn came_back_short(
        &self,
        flow: &Flow<'_>,
        code: ErrorCode,
        nobody: bool,
    ) -> Response {
        let failed = code == codes::STS_SAML_0055;
        let why = if nobody {
            "The person came back from the sign-in screen with no session."
                .to_string()
        } else if failed {
            "ForceAuthn asked for a fresh authentication and the person came \
             back from the sign-in screen without authenticating again."
                .to_string()
        } else {
            format!(
                "The person signed in, and the session still does not meet \
                 the RequestedAuthnContext ({}).",
                flow.request.requested_authn_contexts.join(" ")
            )
        };
        let sub = if failed {
            "AuthnFailed"
        } else {
            "NoAuthnContext"
        };
        tracing::info!(
            "saml2: {why} Answering \"{}\" with a status rather than sending \
             the person to the sign-in screen a second time.",
            flow.to.sp
        );
        self.told(
            flow,
            code,
            Status {
                code: status("Responder"),
                sub: status(sub),
                message: why.clone(),
            },
            "Refused — SAML 2.0",
            format!("A <samlp:Response> carrying {sub}. {why}"),
        )
    }

    // What the sign-in screen shows of the request.
    fn details(&self, flow: &Flow<'_>, stale: bool, mfa_unmet: bool) -> Json {
        let (request, to) = (&flow.request, &flow.to);
        let v = &flow.row["verification"];
        let outcome = match text(&v["outcome"]) {
            o if o.is_empty() => "unsigned".to_string(),
            o => o,
        };
        let mut rows = vec![
            detail(
                "Service provider",
                &to.sp,
                "the <saml:Issuer> of the AuthnRequest, and the audience of \
                 the assertion.",
            ),
            detail(
                "Assertion consumer service",
                &to.acs,
                &format!(
                    "where the response is delivered — {}{}",
                    flow.acs_from,
                    if self.deps().mode.accepts_unregistered_addresses() {
                        ". Not checked against any registration in this mode."
                    } else {
                        ". Checked against the registration, which this mode \
                         requires."
                    }
                ),
            ),
            detail(
                "Response binding",
                &to.binding,
                if flow.binding_stated {
                    "asked for by ProtocolBinding."
                } else {
                    "the default, because the request named none."
                },
            ),
            detail(
                "Request signature",
                &outcome,
                &format!("{}.", text(&v["why"])),
            ),
            detail(
                "NameID format",
                &self.name_id_format_for(&request.name_id_format, &to.sp),
                if request.name_id_format.is_empty() {
                    "this service's default: the request asked for none."
                } else {
                    "asked for by NameIDPolicy."
                },
            ),
        ];
        if request.force_authn {
            rows.push(detail(
                "ForceAuthn",
                "true",
                "why this screen appeared even though a session already \
                 existed.",
            ));
        }
        if stale {
            rows.push(detail(
                "RequestedAuthnContext",
                &request.requested_authn_contexts.join(" "),
                if mfa_unmet {
                    "more than one factor was asked for and this session has \
                     one."
                } else {
                    "a phishing-resistant class was required and this session \
                     has not earned it."
                },
            ));
        }
        json!(rows)
    }

    // Holds the request and sends the browser to the sign-in screen.
    fn sent_to_sign_in(
        &self,
        visit: &Visit,
        mut begin: Begin,
        row: Json,
    ) -> Response {
        begin.return_to = self.hold(visit, row, true);
        self.to_sign_in(visit, &begin)
    }

    /// To the sign-in screen.
    #[tracing::instrument(level = "debug", skip_all)]
    fn to_sign_in(&self, visit: &Visit, begin: &Begin) -> Response {
        self.sent(visit, self.browser.begin(begin, visit))
    }

    fn sent(&self, visit: &Visit, place: Result<String, String>) -> Response {
        match place {
            Ok(place) => no_store(sts_http::redirect_with(
                axum::http::StatusCode::SEE_OTHER,
                &place,
            )),
            Err(why) => {
                tracing::error!("saml2: no screen could be begun: {why}");
                self.error(
                    visit,
                    &Said {
                        status: 503,
                        code: Some(codes::STS_AUTHN_0338),
                        title: "The sign-in could not be started",
                        detail: "This service could not start a sign-in just \
                                 now. Try again shortly."
                            .to_string(),
                        ..Said::default()
                    },
                )
            }
        }
    }

    fn asked_to_agree(
        &self,
        visit: &Visit,
        session: &Json,
        to: &To,
        scopes: &[Json],
        back: &str,
    ) -> Response {
        let place = self.browser.ask_agreement(
            &to.sp,
            &username(session),
            scopes,
            back,
            PROTOCOL,
            json!([
                { "label": "Service provider", "value": to.sp },
                { "label": "Assertion consumer service", "value": to.acs },
            ]),
        );
        self.deps()
            .sessions
            .hold_presentation(&text(&session["id"]));
        self.sent(visit, place)
    }

    /// `gate.check()` for an assertion about a session.
    #[tracing::instrument(level = "debug", skip(self, session))]
    pub(crate) fn gate(
        &self,
        sp: &str,
        session: &Json,
        given: GivenTo,
    ) -> Answer {
        self.gate_for("saml2", sp, session, given)
    }

    /// The same, for either version of SAML.
    #[tracing::instrument(level = "debug", skip(self, session))]
    pub(crate) fn gate_for(
        &self,
        family: &str,
        sp: &str,
        session: &Json,
        given: GivenTo,
    ) -> Answer {
        self.shared.issuance.check(
            Kind::SamlAssertion,
            &json!({
                "application": sp,
                "protocolFamilies": [family],
                "subject": {
                    "kind": "user",
                    "name": username(session),
                    "authenticated": session["authenticated"] != json!(false),
                },
                "claims": null,
                "session": session,
                "browser": given == GivenTo::Browser,
            }),
        )
    }

    /// `unsolicitedSignOn()`: `/saml2/unsolicited?providerId=…`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn unsolicited(
        self: &std::sync::Arc<Self>,
        visit: &Visit,
        segment: &str,
    ) -> Response {
        if let Some(refused) = self.refused_repeat(visit) {
            return refused;
        }
        let params = Params::of(visit);
        let scoped = self.scoped(segment);
        let place = format!("{UNSOLICITED_PATH}/{{sp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        let sp = match params.get("providerId") {
            "" => scoped.entity_id,
            named => named.to_string(),
        };
        let refuse =
            |status, code, title: &str, detail, acs: &str, on: &str| {
                self.error(
                    visit,
                    &Said {
                        status,
                        code: Some(code),
                        title,
                        detail,
                        sp: &sp,
                        acs,
                        binding: on,
                        ..Said::default()
                    },
                )
            };
        if sp.is_empty() {
            return refuse(
                400,
                codes::STS_SAML_0092,
                "Which service provider?",
                "An unsolicited sign-in names the service provider it is for, \
                 as providerId or as the path segment, because that entityID \
                 is the assertion's audience."
                    .to_string(),
                "",
                "",
            );
        }
        let named = Scoped {
            entity_id: sp.clone(),
            known: false,
        };
        if let Some(refused) =
            self.refused_unregistered(&named, UNSOLICITED_PATH)
        {
            return refused;
        }
        if !self.on(&sp, "saml2.idpInitiatedSso") {
            return refuse(
                403,
                codes::STS_SAML_0091,
                "Identity-provider-initiated sign-in is turned off for this \
                 service provider",
                format!(
                    "saml2.idpInitiatedSso is off for \"{sp}\" (the realm \
                     setting, or saml2IdpInitiatedSso on its entry), so this \
                     identity provider sends it a Response only in answer to \
                     an AuthnRequest. Start the sign-in from the service \
                     provider, or turn identity-provider-initiated sign-in on \
                     for it."
                ),
                "",
                "",
            );
        }
        let asked_for = params.get("binding").to_lowercase();
        // Node compares the lowered value with the URN as it is written, so
        // a URN in full is never recognised; the short names are the door's.
        let asked = match asked_for.as_str() {
            "" => "",
            "artifact" => binding("artifact"),
            "post" => binding("post"),
            "simplesign" => binding("simpleSign"),
            _ => {
                return refuse(
                    400,
                    codes::STS_SAML_0093,
                    "That binding is not one a Response goes on",
                    format!(
                        "binding=\"{asked_for}\": an unsolicited Response \
                         goes on HTTP-POST, HTTP-POST-SimpleSign or \
                         HTTP-Artifact — never HTTP-Redirect, which \
                         saml-profiles-2.0-os section 4.1.2 forbids for a \
                         Response."
                    ),
                    "",
                    &asked_for,
                );
            }
        };
        let known = self.fields_of(&sp);
        let shire = params.get("shire");
        let consumed = match registered_acs_for(
            &AcsAsked {
                index: "",
                url: shire,
                binding: asked,
            },
            &known,
        ) {
            Some(Err(no)) => {
                return refuse(
                    400,
                    no.code,
                    "That assertion consumer service is not registered",
                    no.why,
                    shire,
                    asked,
                );
            }
            Some(Ok(one)) => Some(one),
            None => None,
        };
        let requested = consumed.as_ref().map_or(shire, |c| c.url.as_str());
        let place = self.return_address(&sp, &known, requested, "shire");
        let place = match place {
            Ok(place) if is_http_url(&place.url) => place,
            other => {
                let (code, why) = match other {
                    Ok(_) => (
                        None,
                        "This service provider has no registered assertion \
                         consumer service and the link named no shire."
                            .to_string(),
                    ),
                    Err(no) => (no.code, no.why),
                };
                return refuse(
                    400,
                    code.unwrap_or(codes::STS_SAML_0005),
                    "There is nowhere to send it",
                    why,
                    shire,
                    asked,
                );
            }
        };
        let on = match &consumed {
            Some(c)
                if c.binding != binding("redirect")
                    && deliverable(&c.binding) =>
            {
                c.binding.clone()
            }
            _ if asked.is_empty() => binding("post").to_string(),
            _ => asked.to_string(),
        };
        let from = consumed.map_or(place.from, |c| c.from);
        let to = To {
            idp: self.entity_id(visit),
            acs: place.url,
            binding: on,
            relay_state: match params.get("target") {
                "" => params.get("RelayState").to_string(),
                target => target.to_string(),
            },
            in_response_to: String::new(),
            sp,
        };
        self.unsolicited_to(visit, &params, &to, &from)
    }

    fn unsolicited_to(
        &self,
        visit: &Visit,
        params: &Params,
        to: &To,
        from: &str,
    ) -> Response {
        let sp = to.sp.as_str();
        let here = |query: String| {
            let path = visit.path.clone();
            if query.is_empty() {
                path
            } else {
                format!("{path}?{query}")
            }
        };
        let forced = params.get("forceAuthn").eq_ignore_ascii_case("true");
        let session = self.browser.session(visit);
        let owed = !forced
            && session
                .as_ref()
                .is_some_and(|s| self.shared.issuance.role_choice_owed(s, sp));
        let session = match session {
            Some(session) if !forced && !owed => session,
            _ => {
                let begin = Begin {
                    return_to: here(without(&visit.query, &["forceAuthn"])),
                    application: sp.to_string(),
                    protocol: PROTOCOL.to_string(),
                    account_choice: if forced { "never" } else { "" }
                        .to_string(),
                    details: json!([
                        detail(
                            "Service provider",
                            sp,
                            "named by the link — an \
                             identity-provider-initiated sign-in \
                             (saml-profiles-2.0-os section 4.1.5); the \
                             service provider did not ask.",
                        ),
                        detail("Assertion consumer service", &to.acs, from),
                        detail("Response binding", &to.binding, ""),
                    ]),
                    ..Begin::default()
                };
                return self.to_sign_in(visit, &begin);
            }
        };
        self.record(json!({
            "identifier": sp,
            "kind": "saml2-service-provider",
            "protocol": PROTOCOL,
            "counts": false,
            "note": "was sent an unsolicited Response \
                     (identity-provider-initiated)",
            "fields": { "samlEntityId": sp },
        }));
        let gate = self.gate(sp, &session, GivenTo::Browser);
        let reprompted = params.get(REPROMPTED) == "1";
        if !gate.allowed {
            let back = {
                let query = visit.query.as_str();
                let and = if query.is_empty() { "" } else { "&" };
                here(format!("{query}{and}{REPROMPTED}=1"))
            };
            let ask = !reprompted && session["authenticated"] != json!(false);
            if let Some((code, allowed)) =
                ask.then(|| other_mechanisms(&gate, &session)).flatten()
            {
                let begin = Begin {
                    return_to: back,
                    hint: username(&session),
                    application: sp.to_string(),
                    protocol: PROTOCOL.to_string(),
                    details: mechanism_details(sp, &allowed),
                    ..Begin::default()
                };
                return sts_http::mark(self.to_sign_in(visit, &begin), code);
            }
            let factor = step_up(&gate);
            if let (true, Some(factor)) = (ask, &factor) {
                let begin = Begin {
                    return_to: back,
                    hint: username(&session),
                    force_mfa: factor == "second-factor",
                    force_key: factor == "security-key",
                    application: sp.to_string(),
                    protocol: PROTOCOL.to_string(),
                    ..Begin::default()
                };
                return sts_http::mark(
                    self.to_sign_in(visit, &begin),
                    codes::STS_RISK_0017,
                );
            }
            let code = match denied_code(&gate, reprompted) {
                code if code == codes::STS_SAML_0010
                    && reprompted
                    && factor.is_some() =>
                {
                    codes::STS_SAML_0112
                }
                code => code,
            };
            return self.tell(
                visit,
                to,
                code,
                Status {
                    code: status("Responder"),
                    sub: status("RequestDenied"),
                    message: gate.why.to_string(),
                },
                (
                    "Refused by policy — SAML 2.0",
                    "A <samlp:Response> carrying RequestDenied.".to_string(),
                ),
            );
        }
        match self.browser.agreement(&Asking {
            application: sp,
            username: &username(&session),
            setting: SETTING,
            denied: !params.get("consent_error").is_empty(),
            passive: false,
        }) {
            Agreement::Given => {}
            Agreement::Ask(scopes) => {
                let back = here(without(
                    &visit.query,
                    &["consent_error", "consent_error_description"],
                ));
                return self
                    .asked_to_agree(visit, &session, to, &scopes, &back);
            }
            Agreement::Refused { why, .. } => {
                return self.tell(
                    visit,
                    to,
                    codes::STS_SAML_0120,
                    Status {
                        code: status("Responder"),
                        sub: status("RequestDenied"),
                        message: why.to_string(),
                    },
                    ("No consent — SAML 2.0", why.to_string()),
                );
            }
        }
        self.deps().sessions.note_presented(
            &text(&session["id"]),
            PROTOCOL,
            Some(&visit.request),
            sp,
        );
        self.issue(visit, &session, &Asked::default(), to)
    }
}

// Why a request that was claimed before, or could not be, is not answered.
fn replayed(
    claimed: Result<(), ClaimRefused>,
    id: &str,
    sp: &str,
) -> Option<Problem> {
    match claimed {
        Ok(()) => None,
        Err(ClaimRefused::Held) => Some(Problem {
            code: codes::STS_SAML_0088,
            title: "That AuthnRequest has already been answered".to_string(),
            why: format!(
                "Its ID \"{id}\" from \"{sp}\" arrived before. \
                 saml-core-2.0-os section 3.2.1 makes a request ID unique, \
                 and one arriving twice is a replay — of a page from a \
                 browser's history, or of a message captured on its way here. \
                 Start again from the service provider."
            ),
        }),
        Err(ClaimRefused::Store(why)) => Some(Problem {
            code: codes::STS_SAML_0089,
            title: "That AuthnRequest could not be checked for a replay"
                .to_string(),
            why: format!(
                "The store that remembers which requests were answered could \
                 not be asked ({why}), and a request that cannot be shown to \
                 be new is refused rather than answered."
            ),
        }),
    }
}

/// Who is handed the assertion. How the person signed in is asked about for
/// a browser only: there is nobody to send to sign in again behind a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GivenTo {
    Browser,
    Service,
}

// A member the gate's answer carries, where it says anything.
// A hot path, a read of one member: no span.
pub(super) fn held<'a>(gate: &'a Answer, name: &str) -> Option<&'a Json> {
    gate.detail.get(name).filter(|v| js::truthy(v))
}

fn mechanism_details(sp: &str, allowed: &str) -> Json {
    json!([detail(
        "Service provider",
        sp,
        &format!("it allows signing in with {allowed} only."),
    )])
}

// The mechanisms the application allows, where the refusal is that the
// session used none of them and signing in again could help.
fn other_mechanisms(
    gate: &Answer,
    session: &Json,
) -> Option<(ErrorCode, String)> {
    let mechanism = held(gate, "mechanism")?;
    if session["authenticated"] == json!(false) {
        return None;
    }
    let code = if truthy_of(mechanism.get("secondFactor")) {
        codes::STS_SAML_0106
    } else {
        codes::STS_SAML_0099
    };
    let allowed = sts_saml::sp_metadata::values_of(mechanism.get("allowed"));
    Some((code, allowed.join(", ")))
}

// The factor the policy asks for on a session's risk.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn step_up(gate: &Answer) -> Option<String> {
    let risk = held(gate, "risk")?;
    (risk["action"] == "step-up" && !truthy_of(risk.get("observed")))
        .then(|| text(&risk["factor"]))
}

fn denied_code(gate: &Answer, asked_already: bool) -> ErrorCode {
    match held(gate, "mechanism") {
        _ if held(gate, "retiring").is_some() => codes::STS_CORE_0121,
        Some(m) if asked_already && truthy_of(m.get("secondFactor")) => {
            codes::STS_SAML_0107
        }
        Some(_) if asked_already => codes::STS_SAML_0100,
        _ => codes::STS_SAML_0010,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parameter_is_taken_out_whole() {
        let query = "providerId=a&forceAuthn=true&forceAuthnX=1&&target=b";
        assert_eq!(
            without(query, &["forceAuthn"]),
            "providerId=a&forceAuthnX=1&target=b"
        );
        assert_eq!(without("", &["forceAuthn"]), "");
    }

    #[test]
    fn a_request_claimed_before_or_not_claimable_is_refused() {
        let code = |claimed| replayed(claimed, "_1", "sp").map(|p| p.code);
        assert_eq!(code(Ok(())), None);
        assert_eq!(code(Err(ClaimRefused::Held)), Some(codes::STS_SAML_0088));
        assert_eq!(
            code(Err(ClaimRefused::Store("down".to_string()))),
            Some(codes::STS_SAML_0089)
        );
    }
}
