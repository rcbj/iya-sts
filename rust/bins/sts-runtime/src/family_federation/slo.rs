// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SIGN-OUT THAT A BROWSER CARRIES, IN BOTH DIRECTIONS
//! (`federation_slo.ts`): `/federation/slo/{id}`, where a partner's SAML 2.0
//! and WS-Federation sign-outs arrive and a browser comes back to from an
//! OpenID Provider's; `/federation/frontchannel-logout/{id}`; and what
//! `/logout` tells a partner ([`FederationSloPort`]).
//!
//! * **A sign-out is authenticated as a sign-in is**, and is accepted once,
//!   at every node.
//! * **It ends the sessions it names**, of its own relationship, and ending
//!   them is `sts-logout`'s.
//! * **WS-Federation's is not signed, so the person confirms it**, in the
//!   browser that holds the session.
//! * **Front-Channel Logout is framed by the partner and by nobody else.**

use axum::http::{Method, StatusCode};
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::time::{iso_seconds, now_ms_f64};
use sts_crypto::xmldsig::Placement;
use sts_federation::record::Record;
use sts_federation::relying::asks;
use sts_federation::relying::encryption::{decrypt_xml, Legacy};
use sts_federation::relying::flow::Flow;
use sts_federation::relying::oauth::{sent, Sent};
use sts_federation::relying::slo::{self, status, Message, Subject, Target};
use sts_federation::rules;
use sts_federation::rules::Facts as _;
use sts_http::i18n::Translator;
use sts_logout::ports::FederationSloPort;
use sts_registers::js;
use sts_registers::people::encode_uri_component;
use sts_saml::assertion::XmlSigner;
use sts_saml::binding::QuerySigner;
use sts_saml::sp_signature::{assess, AssessSpec};

use super::pages::{framed, html, unkept, words};
use super::ports::{relationship, Rules};
use super::signout::{no, Ended, No};
use super::{Federation, Step, Turn};

/// What a row of the sign-ins in flight is of, where it is a sign-out's.
const TOLD_SAML: &str = "slo-request";
const TOLD_OIDC: &str = "end-session";
const TO_CONFIRM: &str = "wsfed-signout";
/// The id of a form that goes back to a partner.
const FORM: &str = "federation-slo-form";

fn is_signed_out() -> String {
    "handoff.common.signedOut".to_string()
}

/// How a `<LogoutRequest>` is answered.
struct Verdict {
    status: &'static str,
    sub: &'static str,
    message: &'static str,
    code: Option<ErrorCode>,
}

/// The `<LogoutRequest>` that is answered.
struct Asked<'a> {
    record: &'a Record,
    relay: &'a str,
    id: String,
}

impl Turn<'_> {
    /// `sloEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn slo(&mut self) -> Step<Response> {
        let done = self.browser_sign_out();
        Ok(done.unwrap_or_else(|no| self.sign_out_refused(&no)))
    }

    /// `frontchannelEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn front_channel_logout(&mut self) -> Step<Response> {
        let mut origins = None;
        let done = self.front_channel(&mut origins);
        Ok(done.unwrap_or_else(|no| {
            let out = self.sign_out_refused(&no);
            match &origins {
                Some(origins) => unkept(framed(out, origins, &[])),
                None => out,
            }
        }))
    }

    // `refuse()` and `errorPage()`: a page, and the relationship's own note
    // of it where there is one that is in use.
    fn sign_out_refused(&self, no: &No) -> Response {
        let id = match &self.record {
            Some(record) => {
                let said = format!("sign-out: {}: {}", no.what, no.why);
                let status = no.status.as_u16();
                self.fed.not_used(self.rt, record.id(), said, status);
                record.id().to_string()
            }
            None => self.arrived.last_segment(),
        };
        let page = self.pages().sign_out_refusal(&id, self.record.as_ref(), no);
        sts_http::mark(page, no.code)
    }

    fn browser_sign_out(&mut self) -> Result<Response, No> {
        let record = self.signs_out_here()?;
        self.one_of_each()?;
        let params = self.arrived.params();
        let has = |name: &str| !sent(&params, name).is_empty();
        let posted = self.arrived.method == Method::POST;
        let cleanup =
            matches!(sent(&params, "wa"), "wsignoutcleanup1.0" | "wsignout1.0");
        match record.protocol() {
            "saml2" if has("SAMLRequest") => self.asked(&record, &params),
            "saml2" if has("SAMLResponse") => self.answered(&record, &params),
            "wsfed" if cleanup && posted => self.confirmed(&record, &params),
            "wsfed" if cleanup => self.confirmation(&record, &params),
            "oidc" if !posted && params.contains_key("state") => {
                self.returned(&record, sent(&params, "state"))
            }
            _ => Err(no(
                codes::STS_FED_0135,
                slo::not_a_sign_out(&record, !params.is_empty()),
            )
            .called("This endpoint cannot read that")),
        }
    }

    fn one_of_each(&self) -> Result<(), No> {
        self.once_each().map_err(|refused| {
            let pages = self.pages();
            no(refused.code, pages.english(&refused.why))
                .called(&pages.english(&refused.what))
        })
    }

    // `readSamlMessage()`: a message of the partner's, for here.
    fn message(
        &self,
        record: &Record,
        params: &Sent,
        field: &'static str,
        what: &'static str,
    ) -> Result<Message, No> {
        let xml = sts_saml::binding::decode_message(sent(params, field));
        let message = Message::read(&xml, field, what).map_err(|why| {
            no(codes::STS_FED_0114, why)
                .called(&format!("That is not a {what}"))
        })?;
        let forbidden = |code, called: &str, why: String| {
            no(code, why).called(called).with(StatusCode::FORBIDDEN)
        };
        let deps = self.deps();
        let policy = crate::saml::xml_policy(&deps.settings, &deps.mode);
        let binding = match self.arrived.method == Method::POST {
            true => "post",
            false => "redirect",
        };
        let raw_query = self.arrived.raw_query.clone();
        let registered = [record.text("fedSigningCertificate").to_string()];
        let all: Vec<(String, Vec<String>)> = params
            .iter()
            .map(|(name, v)| (name.clone(), vec![js::string(v)]))
            .collect();
        let trust = deps.trust.clone();
        let checked = self
            .with_vault(move |_| {
                let spec = AssessSpec {
                    binding,
                    raw_query: &raw_query,
                    params: &all,
                    xml: &xml,
                    root_local_name: what,
                    message_field: field,
                    registered: &registered,
                    purpose: "federation-partner",
                };
                assess(&spec, &policy, trust.as_ref())
            })
            .map_err(|refused| self.not_done(&refused))?;
        if checked.outcome == "failed" {
            return Err(forbidden(
                codes::STS_FED_0116,
                "The signature did not verify",
                format!(
                    "The {what}'s signature was checked against \
                     fedSigningCertificate on this relationship, and against \
                     nothing else: {}.",
                    checked.why
                ),
            ));
        }
        let signed = checked.outcome == "verified";
        let id = record.id();
        if signed {
            self.certificate_stands(record).map_err(|refused| {
                let pages = self.pages();
                forbidden(
                    refused.code,
                    &pages.english(&refused.what),
                    pages.english(&refused.why),
                )
            })?;
        } else if record.on("fedRequireSignedLogout", true)
            || !Rules(deps).mode("acceptsUnsignedFederatedLogout")
        {
            let found = match checked.outcome {
                "no-certificate" => {
                    "could not be checked: the relationship has no certificate"
                }
                _ => "carries no signature",
            };
            return Err(forbidden(
                codes::STS_FED_0115,
                &format!("The {what} is not signed"),
                format!(
                    "saml-profiles-2.0-os section 4.4.4.1 says a logout \
                     message on the Redirect or POST binding MUST be signed, \
                     and this one {found}. An unsigned sign-out is anybody \
                     signing anybody out."
                ),
            ));
        } else {
            tracing::warn!(
                "federation: {id} accepted an UNSIGNED {what} from its \
                 partner, because fedRequireSignedLogout is off in \
                 development mode."
            );
        }
        let (issuer, peer) = (message.issuer(), record.trimmed("fedPeer"));
        if issuer.is_empty() || issuer != peer {
            let shown = match issuer.as_str() {
                "" => "(no issuer)",
                issuer => issuer,
            };
            return Err(forbidden(
                codes::STS_FED_0117,
                "It was issued by somebody else",
                format!(
                    "The {what} names {shown} and this relationship's \
                     partner is {peer}."
                ),
            ));
        }
        let here = asks::slo_url(&self.arrived.base, record);
        match slo::sent_elsewhere(&message, what, &here, signed) {
            Some((code, why)) => {
                Err(forbidden(code, "It was sent somewhere else", why))
            }
            None => Ok(message),
        }
    }

    // `samlLogoutRequest()`: the partner signs somebody out.
    fn asked(
        &mut self,
        record: &Record,
        params: &Sent,
    ) -> Result<Response, No> {
        let request =
            self.message(record, params, "SAMLRequest", "LogoutRequest")?;
        let until = request.expires(&self.fresh()).map_err(|why| {
            no(codes::STS_FED_0119, why)
                .called("The LogoutRequest is not valid now")
                .with(StatusCode::FORBIDDEN)
        })?;
        let name = match request.subject() {
            Subject::Clear(name) => name,
            Subject::Encrypted(xml) => self.decrypted_name(record, xml)?,
            Subject::Nobody => {
                let why = "It carries no <NameID> and no <EncryptedID>, one \
                           of which saml-core-2.0-os section 3.7.1 requires.";
                return Err(no(codes::STS_FED_0114, why)
                    .called("The LogoutRequest names nobody"));
            }
        };
        let indexes = request.indexes();
        let asked = Asked {
            record,
            relay: sent(params, "RelayState"),
            id: request.attr("ID"),
        };
        if self.accepts(record, "SAML 2.0 LogoutRequest").is_err() {
            let denied = Verdict {
                status: status::RESPONDER,
                sub: status::REQUEST_DENIED,
                message: "This relationship does not accept its partner's \
                          sign-out (fedAcceptSignout is off).",
                code: Some(codes::STS_FED_0123),
            };
            return self.answer(&asked, &denied, None);
        }
        let what = "The LogoutRequest";
        let id = asked.id.clone();
        self.spent_once("saml-message", record, &id, until, what, |turn| {
            let how = "SAML 2.0 Single Logout";
            let ended = turn.ends(record, how, true, &|held| {
                slo::names(record.id(), &name, &indexes, held)
            })?;
            if ended.none() {
                let at = match indexes.is_empty() {
                    true => String::new(),
                    false => format!(" SessionIndex {}", indexes.join(", ")),
                };
                let named = format!("{}{at}", name.value);
                turn.matched_nobody(record, "SAML 2.0 LogoutRequest", &named);
                let unknown = Verdict {
                    status: status::REQUESTER,
                    sub: status::UNKNOWN_PRINCIPAL,
                    message: match indexes.is_empty() {
                        true => "No session here carries that principal.",
                        false => {
                            "No session here carries that principal and \
                             session index."
                        }
                    },
                    code: Some(codes::STS_FED_0122),
                };
                return turn.answer(&asked, &unknown, None);
            }
            let partial = ended.partial();
            let done = Verdict {
                status: status::SUCCESS,
                sub: if partial { status::PARTIAL_LOGOUT } else { "" },
                message: if partial {
                    "The session ended here; the SAML service providers it \
                     was signed into were offered a LogoutRequest this \
                     service cannot observe."
                } else {
                    ""
                },
                code: None,
            };
            turn.answer(&asked, &done, Some(&ended))
        })
    }

    fn decrypted_name(
        &self,
        record: &Record,
        xml: String,
    ) -> Result<slo::Name, No> {
        let is = |name: &str| self.deps().mode.predicate(name).unwrap_or(false);
        let legacy = Legacy {
            broken_algorithms: is("usesBrokenAlgorithms"),
            legacy_hashes: is("allowsLegacyHashes"),
        };
        let its = record.clone();
        let opened = self
            .with_vault(move |vault| {
                decrypt_xml(vault, &its, &xml, legacy, now_ms_f64())
            })
            .map_err(|refused| self.not_done(&refused))?;
        let called = "The LogoutRequest's EncryptedID could not be read";
        let inside = opened.map_err(|(code, why)| no(code, why).called(called));
        slo::decrypted_name(&inside?).ok_or_else(|| {
            let why = "It decrypted to something that is not a <NameID>.";
            no(codes::STS_FED_0138, why).called(called)
        })
    }

    // `answerLogoutRequest()`: a `<LogoutResponse>`, and what the browser
    // still has to do on the way.
    fn answer(
        &self,
        asked: &Asked<'_>,
        verdict: &Verdict,
        ended: Option<&Ended>,
    ) -> Result<Response, No> {
        let (record, pages) = (asked.record, self.pages());
        let marked = |out: Response| match verdict.code {
            Some(code) => sts_http::mark(out, code),
            None => out,
        };
        let t = pages.translator("", "");
        let partner = [("partner", record.label())];
        let summary = match ended {
            Some(ended) => format!(
                "<h1>{}</h1><p class=\"ok\">{}</p><ul>{}</ul>",
                html(&t, &is_signed_out(), &[]),
                html(
                    &t,
                    "handoff.federation.slo.partnerSignedYouOut",
                    &partner
                ),
                ended.summary(&t)
            ),
            None => format!(
                "<h1>Nothing was signed out</h1><p>{}</p>",
                sts_xml::dom::escape_attr(verdict.message)
            ),
        };
        let fan = ended.map(|e| e.fan(&self.deps().logout));
        let (fan, policy) =
            fan.map_or_else(Default::default, |fan| (fan.html, fan.policy));
        let title = "handoff.federation.slo.title";
        let to = record.trimmed("fedSloUrl");
        if to.is_empty() {
            let nowhere = html(
                &t,
                "handoff.federation.slo.nowhere",
                &[("element", "<LogoutResponse>")],
            );
            let body = format!("{summary}{fan}<p class=\"note\">{nowhere}</p>");
            let title = words(&t, title, &[]);
            return Ok(marked(pages.signed_out(&t, &title, &body, &policy)));
        }
        let id = asks::request_id().map_err(|e| self.failed(&e))?;
        let xml = sts_saml::response::logout_response(
            &id,
            &iso_seconds(chrono::Utc::now()),
            &asks::our_entity_id(&self.arrived.base, record),
            to,
            &asked.id,
            verdict.status,
            verdict.message,
            verdict.sub,
            None,
        )
        .map_err(|e| self.failed(e.to_string()))?;
        let signer = self.fed.xml_signer().map_err(|e| self.failed(&e))?;
        let (its, relay) = (record.clone(), asked.relay.to_string());
        let target = self
            .computed(move || {
                signed(&signer, &its, "SAMLResponse", &id, &xml, &relay)
            })
            .map_err(|refused| self.not_done(&refused))?
            .map_err(|e| self.failed(&e))?;
        if let (Target::Link(url), true) = (&target, fan.is_empty()) {
            return Ok(marked(self.leaves(StatusCode::SEE_OTHER, url)));
        }
        let label = words(&t, "handoff.federation.slo.continueToPartner", &[]);
        let body = format!(
            "{summary}{fan}<h2>{}</h2>{}{}<p class=\"note\">{}</p>",
            html(&t, "handoff.federation.slo.backTo", &partner),
            target.control(&label, FORM),
            self.held(&t, target.address(), FORM),
            html(&t, "handoff.federation.slo.noScript", &[]),
        );
        let title = words(&t, title, &[]);
        Ok(marked(pages.signed_out(&t, &title, &body, &policy)))
    }

    // `samlLogoutResponse()`: the partner answers ours.
    fn answered(
        &mut self,
        record: &Record,
        params: &Sent,
    ) -> Result<Response, No> {
        let response =
            self.message(record, params, "SAMLResponse", "LogoutResponse")?;
        let (answers, handle) =
            (response.attr("InResponseTo"), sent(params, "RelayState"));
        let flow = self.taken(record, handle, TOLD_SAML, |flow| {
            !answers.is_empty() && flow.request_id == answers
        })?;
        let Some(flow) = flow else {
            let shown = match answers.as_str() {
                "" => "nothing",
                answers => answers,
            };
            let relay = match handle {
                "" => " and carries no RelayState".to_string(),
                handle => format!(" under RelayState {handle}"),
            };
            return Err(no(
                codes::STS_FED_0124,
                format!(
                    "The LogoutResponse answers {shown}{relay}, and this \
                     service is waiting for no such answer: it sent none, it \
                     was already answered, or it expired \
                     (federation.requestTtlMin)."
                ),
            )
            .called("This service did not ask for that answer"));
        };
        let (id, pages) = (record.id(), self.pages());
        let (said, message) = response.status();
        let title = "handoff.federation.slo.title";
        if said == status::SUCCESS {
            self.deps().audit.audit(&json!({
                "action": "federation.signout-answered",
                "actor": flow.username, "protocol": "Federation",
                "channel": "http", "target": id,
                "summary": format!(
                    "the partner of {id} confirmed this service's \
                     LogoutRequest"
                ),
                "detail": { "relationship": id, "request": answers },
            }));
            let t = pages.translator("", &flow.username);
            let body = self.done(&t, record, "partnerConfirmed");
            let title = words(&t, title, &[]);
            return Ok(pages.signed_out(&t, &title, &body, &[]));
        }
        let shown = if said.is_empty() { "no status" } else { &said };
        self.deps().audit.failure(
            codes::STS_FED_0125.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http", "target": id,
                "outcome": "refused",
                "summary": format!(
                    "the partner of {id} answered this service's \
                     LogoutRequest with {shown}"
                ),
                "detail": { "relationship": id, "status": said,
                            "message": message, "request": answers },
            }),
        );
        let t = pages.translator(id, &flow.username);
        let of = |name: &str| {
            format!("federationSloErrors.outcome.partnerRefused.{name}")
        };
        let unnamed = words(&t, &of("noStatus"), &[]);
        let named = [
            ("partner", record.label()),
            ("status", if said.is_empty() { &unnamed } else { &said }),
            ("message", message.as_str()),
        ];
        let lead = match message.as_str() {
            "" => html(&t, &of("lead"), &named),
            _ => html(&t, &of("leadMessage"), &named),
        };
        let here = format!("{}/", self.arrived.prefix);
        let body = format!(
            "{}<h1>{}</h1><p>{lead}</p>",
            pages.chooser(&t, &here),
            html(&t, &of("heading"), &[]),
        );
        let title = words(&t, &of("title"), &[]);
        let out = pages.signed_out(&t, &title, &body, &[]);
        Ok(sts_http::mark(out, codes::STS_FED_0125))
    }

    // "Signed out", and one line of the partner.
    fn done(&self, t: &Translator<'_>, record: &Record, line: &str) -> String {
        format!(
            "<h1>{}</h1><p class=\"ok\">{}</p>",
            html(t, &is_signed_out(), &[]),
            html(
                t,
                &format!("handoff.federation.slo.{line}"),
                &[("partner", record.label())]
            )
        )
    }

    // What was kept of a sign-out under a handle, once; `None` where it is
    // not one of this kind, of this relationship.
    fn taken(
        &self,
        record: &Record,
        handle: &str,
        kind: &str,
        fits: impl Fn(&Flow) -> bool,
    ) -> Result<Option<Flow>, No> {
        use super::stores::NotTaken;
        match self.fed.stores.take(self.rt, handle) {
            Ok(flow) => Ok(Some(flow).filter(|flow| {
                flow.kind == kind && flow.id == record.id() && fits(flow)
            })),
            Err(NotTaken::Unknown) => Ok(None),
            Err(NotTaken::Unasked) => {
                Err(self.not_done(&super::answer::not_now()))
            }
        }
    }

    // `browserFederatedSession()`: the session of this browser's that the
    // partner signed in, or the one of them that is named.
    fn theirs(&self, record: &Record, named: Option<&str>) -> Option<Json> {
        let sessions = &self.deps().sessions;
        let request = self.arrived.session_request();
        let is = |one: &Json| {
            one["fedPartnerSession"]["relationship"] == record.id()
        };
        let current = sessions.session_of(&request, false).filter(is);
        if !sessions.multiple_accounts() {
            return current;
        }
        let mut all = sessions.account_sessions_of(&request);
        all.retain(is);
        match named {
            Some(id) => all.into_iter().find(|one| one["id"] == id),
            None => current.or_else(|| all.pop()),
        }
    }

    // `wsfedConfirmation()`: anybody's page can send a browser here, so the
    // person is asked.
    fn confirmation(
        &mut self,
        record: &Record,
        params: &Sent,
    ) -> Result<Response, No> {
        self.accepts(record, "WS-Federation cleanup")?;
        let wa = sent(params, "wa");
        let (id, pages) = (record.id(), self.pages());
        let partner = ("partner", record.label());
        let Some(session) = self.theirs(record, None) else {
            let how = format!("WS-Federation {wa}");
            let what = "no federated session in this browser";
            self.matched_nobody(record, &how, what);
            let t = pages.translator(id, &pages.person());
            let of = |name: &str| {
                format!("federationSloErrors.outcome.nothing.{name}")
            };
            let here = format!("{}{}", self.arrived.prefix, self.arrived.url());
            let body = format!(
                "{}<h1>{}</h1><p>{}</p>",
                pages.chooser(&t, &here),
                html(&t, &of("title"), &[]),
                html(&t, &of("lead"), &[partner]),
            );
            let title = words(&t, &of("title"), &[]);
            let out = pages.signed_out(&t, &title, &body, &[]);
            return Ok(sts_http::mark(out, codes::STS_FED_0122));
        };
        let flow = Flow {
            kind: TO_CONFIRM.to_string(),
            id: id.to_string(),
            session_id: js::or_empty(session.get("id")),
            ..Flow::default()
        };
        let handle = self.fed.keep(flow).map_err(|e| self.failed(&e))?;
        let person = js::or_empty(session["user"].get("username"));
        let t = pages.translator("", &person);
        let of = |name: &str| format!("handoff.federation.slo.confirm.{name}");
        let at = asks::slo_url(&self.arrived.base, record);
        let here = format!(
            "{}{}/{}?wa={}",
            self.arrived.prefix,
            sts_federation::surface::path("slo"),
            encode_uri_component(id),
            encode_uri_component(wa)
        );
        let form = Target::Form {
            action: at,
            fields: vec![
                ("wa".into(), "wsignoutcleanup1.0".into()),
                ("confirm".into(), handle),
            ],
        };
        let body = format!(
            "{}<h1>{}</h1><p>{}</p>{}<p class=\"note\">{}</p>",
            pages.chooser(&t, &here),
            html(&t, &of("heading"), &[]),
            html(&t, &of("lead"), &[partner, ("wa", wa)]),
            form.control(&words(&t, &of("button"), &[]), ""),
            html(&t, &of("note"), &[]),
        );
        let title = words(&t, &of("title"), &[]);
        Ok(pages.signed_out(&t, &title, &body, &[]))
    }

    // `wsfedConfirmed()`: the button was pressed, in the browser it was
    // drawn for.
    fn confirmed(
        &mut self,
        record: &Record,
        params: &Sent,
    ) -> Result<Response, No> {
        let handle = sent(params, "confirm");
        let flow = self.taken(record, handle, TO_CONFIRM, |_| true)?;
        let session = flow.and_then(|flow| {
            let id = Some(flow.session_id).filter(|id| !id.is_empty())?;
            self.theirs(record, Some(&id)).filter(|s| s["id"] == id)
        });
        let Some(session) = session else {
            let carried = match handle {
                "" => "no confirmation",
                _ => {
                    "a confirmation this service did not draw, one already \
                     used or expired, or one drawn for another browser's \
                     session"
                }
            };
            return Err(no(
                codes::STS_FED_0126,
                format!(
                    "A WS-Federation sign-out ends a session only when the \
                     person presses the button this service drew for it, in \
                     the browser it was drawn for. This request carries \
                     {carried}."
                ),
            )
            .called("The sign-out was not confirmed")
            .with(StatusCode::FORBIDDEN));
        };
        self.accepts(record, "WS-Federation cleanup")?;
        let ended = self.ends_these(
            record,
            "WS-Federation sign-out, confirmed",
            true,
            vec![session.clone()],
        )?;
        let sessions = self.deps().sessions.clone();
        if sessions.multiple_accounts() {
            let request = self.arrived.session_request();
            sessions.after_account_sign_out(&request, &mut self.out);
            let mut more =
                std::mem::take(&mut request.accounts.lock().appended);
            self.out.cookies.append(&mut more);
        } else {
            sessions.clear_session_cookie(&mut self.out, "");
        }
        let pages = self.pages();
        let person = js::or_empty(session["user"].get("username"));
        let t = pages.translator("", &person);
        let fan = ended.fan(&self.deps().logout);
        let body = format!(
            "{}<ul>{}</ul>{}",
            self.done(&t, record, "sessionEnded"),
            ended.summary(&t),
            fan.html
        );
        let title = words(&t, "handoff.federation.slo.title", &[]);
        Ok(pages.signed_out(&t, &title, &body, &fan.policy))
    }

    // `endSessionReturned()`: back from an OpenID Provider's sign-out.
    fn returned(
        &mut self,
        record: &Record,
        state: &str,
    ) -> Result<Response, No> {
        let Some(flow) = self.taken(record, state, TOLD_OIDC, |_| true)? else {
            return Err(no(
                codes::STS_FED_0134,
                format!(
                    "The state \"{state}\" is not one this service sent to \
                     the partner's end_session_endpoint, or it was already \
                     used or expired (federation.requestTtlMin)."
                ),
            )
            .called("This service did not send you there"));
        };
        let pages = self.pages();
        let t = pages.translator("", &flow.username);
        let body = self.done(&t, record, "sentBack");
        let title = words(&t, "handoff.federation.slo.title", &[]);
        Ok(pages.signed_out(&t, &title, &body, &[]))
    }

    // `partner` is who may frame the answer, once that is known.
    fn front_channel(
        &mut self,
        partner: &mut Option<Vec<String>>,
    ) -> Result<Response, No> {
        const HOW: &str = "Front-Channel Logout";
        let record = self.signs_out_here()?;
        self.one_of_each()?;
        let id = record.id();
        if record.protocol() != "oidc" {
            return Err(no(
                codes::STS_FED_0135,
                format!(
                    "Front-Channel Logout belongs to an OpenID Connect \
                     relationship, and \"{id}\" is {}.",
                    slo::protocol_words(record.protocol())
                ),
            )
            .called("That relationship is not OpenID Connect"));
        }
        let origins = slo::origins(&record);
        *partner = Some(origins.clone());
        let (iss, sid) = (
            self.arrived.asked("iss").to_string(),
            self.arrived.asked("sid").to_string(),
        );
        let peer = record.trimmed("fedPeer");
        if iss.is_empty() || sid.is_empty() || iss != peer {
            let why = if iss.is_empty() || sid.is_empty() {
                "A front-channel logout here needs iss and sid (register \
                 this URI with frontchannel_logout_session_required): \
                 without them the only session it could name is whatever \
                 this browser holds, and a URL any page can load must not \
                 end that."
                    .to_string()
            } else {
                format!(
                    "iss is {iss} and this relationship's partner is {peer}."
                )
            };
            return Err(no(codes::STS_FED_0130, why)
                .called("The request does not name the partner's session"));
        }
        self.accepts(&record, HOW)?;
        let ended = self.ends(&record, HOW, true, &|held| {
            held["relationship"] == id
                && held["protocol"] == "oidc"
                && held["sid"] == sid.as_str()
        })?;
        let pages = self.pages();
        let t = pages.translator("", "");
        let of =
            |name: &str| format!("federationSloErrors.outcome.nothing.{name}");
        let none = ended.none();
        let (body, policy) = if none {
            self.matched_nobody(&record, HOW, &format!("sid {sid}"));
            let body = format!(
                "<h1>{}</h1><p>{}</p>",
                html(&t, &of("title"), &[]),
                html(&t, &of("frameLead"), &[])
            );
            (body, Vec::new())
        } else {
            let fan = ended.fan(&self.deps().logout);
            let body = format!(
                "<h1>{}</h1><ul>{}</ul>{}",
                html(&t, &is_signed_out(), &[]),
                ended.summary(&t),
                fan.html
            );
            (body, fan.policy)
        };
        let body = format!(
            "{body}<p class=\"note\">{}</p>",
            html(
                &t,
                "handoff.federation.slo.frontchannelNote",
                &[("partner", record.label())]
            )
        );
        let title = words(&t, "handoff.federation.slo.title", &[]);
        let out = pages.signed_out(&t, &title, &body, &[]);
        let out = framed(out, &origins, &policy);
        Ok(match none {
            true => sts_http::mark(out, codes::STS_FED_0122),
            false => out,
        })
    }
}

// A message of ours to a partner, signed, by the binding its relationship
// names. One that cannot be signed is not sent.
fn signed(
    signer: &XmlSigner,
    record: &Record,
    field: &str,
    id: &str,
    xml: &str,
    relay: &str,
) -> Result<Target, String> {
    let to = record.trimmed("fedSloUrl");
    if record.text("fedSloBinding") == "HTTP-POST" {
        let xml = signer.sign_referenced(
            xml,
            Placement::AfterIssuer,
            &format!("#{id}"),
        );
        let xml = xml.map_err(|e| e.to_string())?;
        let mut fields =
            vec![(field.to_string(), sts_saml::binding::encode_post(&xml))];
        if !relay.is_empty() {
            fields.push(("RelayState".to_string(), relay.to_string()));
        }
        return Ok(Target::Form {
            action: to.to_string(),
            fields,
        });
    }
    let algorithm = QuerySigner::sig_alg(signer);
    let octets = slo::redirect_octets(field, xml, relay, &algorithm);
    let signature = QuerySigner::sign(signer, &octets, &algorithm)?;
    Ok(slo::redirected(to, &octets, &signature))
}

impl Federation {
    fn xml_signer(&self) -> Result<XmlSigner, String> {
        let signer = self.shared.deps.saml.signer("saml");
        let signer = signer.map(|(signer, _)| signer);
        signer.ok_or_else(|| "this realm has no key to sign XML with".into())
    }

    // Keeps what a sign-out comes back to, and answers its handle.
    fn keep(&self, flow: Flow) -> Result<String, String> {
        let started = flow.start(false).map_err(|e| e.to_string())?;
        self.stores.put(&started)?;
        Ok(started.handle)
    }

    // The relationship a session came through, where its partner can be
    // told, or why not (`canTellPartner()`).
    fn tells(&self, held: &Json) -> Result<Record, String> {
        // Whoever signs out does it at a door that is not this family's, and
        // brought no copy of the directory up to date.
        self.shared.door.refresh();
        let id = js::or_empty(held.get("relationship"));
        let record = relationship(&self.shared, &id)
            .filter(|one| one.is_relying() && one.signs_in())
            .filter(|one| rules::usable(&Rules(&self.shared.deps), one));
        let record = record.ok_or(
            "the relationship it came through is gone, disabled or not \
             fully configured",
        )?;
        match slo::untold(&record) {
            why if why.is_empty() => Ok(record),
            why => Err(why),
        }
    }

    // `partnerLogoutFor()`.
    fn telling(&self, session: &Json, base: &str) -> Result<Json, String> {
        let held = &session["fedPartnerSession"];
        let record = self.tells(held)?;
        let flow = |kind: &str| Flow {
            kind: kind.to_string(),
            id: record.id().to_string(),
            username: js::or_empty(session["user"].get("username")),
            ..Flow::default()
        };
        match record.protocol() {
            "saml2" => {
                let id = asks::request_id().map_err(|e| e.to_string())?;
                let minutes = self
                    .shared
                    .deps
                    .settings
                    .value_of("federation.requestTtlMin");
                let now = chrono::Utc::now();
                let until = now + chrono::Duration::minutes(minutes.as_int());
                let xml = slo::logout_request(
                    base,
                    &record,
                    held,
                    &id,
                    &iso_seconds(now),
                    &iso_seconds(until),
                );
                let signer = self.xml_signer()?;
                let handle = self.keep(Flow {
                    request_id: id.clone(),
                    ..flow(TOLD_SAML)
                })?;
                let field = "SAMLRequest";
                let target =
                    signed(&signer, &record, field, &id, &xml, &handle)?;
                let to = record.trimmed("fedSloUrl");
                let what = format!("a signed LogoutRequest to {to}");
                Ok(target.row(&record, "SAML 2.0", what))
            }
            "oidc" => {
                let handle = self.keep(flow(TOLD_OIDC))?;
                let target = slo::end_session(base, &record, held, &handle);
                let to = record.trimmed("fedEndSessionUrl");
                let what = format!("RP-Initiated Logout at {to}");
                Ok(target.row(&record, "OpenID Connect", what))
            }
            _ => {
                let to = record.trimmed("fedSsoUrl");
                let what = format!("wsignout1.0 to {to}");
                Ok(slo::wsignout(&record).row(&record, "WS-Federation", what))
            }
        }
    }
}

/// What `/logout` tells the partner that signed somebody in.
impl FederationSloPort for Federation {
    #[tracing::instrument(level = "debug", skip_all)]
    fn can_tell_partner(&self, held: &Json) -> Json {
        match self.tells(held) {
            Ok(_) => json!({ "ok": true, "why": "" }),
            Err(why) => json!({ "ok": false, "why": why }),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn partner_logout_for(&self, session: &Json, base: &str) -> Json {
        match self.telling(session, base) {
            Ok(target) => json!({ "ok": true, "target": target }),
            Err(why) => json!({ "ok": false, "why": why }),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn render_partner_logouts(
        &self,
        targets: &[Json],
        t: &Translator<'_>,
    ) -> String {
        if targets.is_empty() {
            return String::new();
        }
        let of = |name: &str| format!("handoff.federation.partners.{name}");
        let escape = sts_xml::dom::escape_attr;
        let rows: String = targets
            .iter()
            .map(|row| {
                let said = |name: &str| js::or_empty(row.get(name));
                let label = said("label");
                let go = words(t, &of("signOutAt"), &[("partner", &label)]);
                format!(
                    "<tr><td><code>{}</code><br><span class=\"sub\">{}</span>\
                     </td><td>{}<span class=\"sub\">{}</span></td></tr>",
                    escape(&label),
                    escape(&said("protocol")),
                    Target::of_row(row).control(&go, ""),
                    escape(&said("what")),
                )
            })
            .collect();
        format!(
            "<h2>{}</h2><table><thead><tr><th>{}</th><th>{}</th></tr>\
             </thead><tbody>{rows}</tbody></table><p class=\"sub\">{}</p>",
            html(t, &of("heading"), &[]),
            html(t, &of("partner"), &[]),
            html(t, &of("signOutThere"), &[]),
            html(t, &of("note"), &[]),
        )
    }
}
