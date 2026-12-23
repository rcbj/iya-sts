// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE INTER-SITE TRANSFER SERVICE (`interSiteTransfer()` in
//! `saml11_sso.ts`): a browser arrives with a `TARGET` and leaves with an
//! assertion for the relying party that owns it.
//!
//! A flow is held (`saml11_sso.pendingFlows`) while the person is at a
//! screen and comes back as `?fid=`. The row remembers what they were sent
//! to be asked, so that each is asked once.

use std::sync::Arc;

use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::phishing::PhishingResistance;
use sts_oauth::signin::Begin;
use sts_pdp::answer::Answer;
use sts_saml::binding::encode_uri_component;
use sts_saml::sp_metadata::values_of;
use sts_ws_federation::return_address::is_http_url;

use super::super::issue::no_store;
use super::super::sso::{detail, held, step_up, GivenTo};
use super::super::{number_of, text, truthy_of, Fields, Scoped};
use super::issue::To;
use super::{Profile, Said, Saml11, PROTOCOL, RP_KIND, SSO_PATH};
use crate::browser_sso::{Agreement, Asking, Visit};
use crate::family_oid4vc::now_ms;

const SETTING: &str = "saml11.ssoConsent";

/// `originOf()`: an http(s) address up to its path, or ''.
#[tracing::instrument(level = "debug")]
pub(super) fn origin_of(url: &str) -> &str {
    let after = ["http://", "https://"].into_iter().find(|scheme| {
        url.get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
    });
    let Some(scheme) = after else { return "" };
    let rest = &url[scheme.len()..];
    match rest.find(['/', '?', '#']).unwrap_or(rest.len()) {
        0 => "",
        end => &url[..scheme.len() + end],
    }
}

/// Which relying party a flow is for, and what said so.
struct Who {
    id: String,
    from: &'static str,
    guessed: bool,
}

/// One flow.
struct Flow<'a> {
    visit: &'a Visit,
    /// The parameters it started with.
    carried: Map<String, Json>,
    /// The row it came back as.
    row: Option<Json>,
    who: Who,
    to: To,
    /// `authnContextClassRef`'s, a parameter of this service's own.
    contexts: Vec<String>,
    /// The profile is the one registered for the address.
    by_shire: bool,
}

impl Flow<'_> {
    fn named(&self, name: &str) -> String {
        text(self.carried.get(name).unwrap_or(&Json::Null))
    }
    fn asked(&self, name: &str) -> bool {
        self.row.as_ref().is_some_and(|r| truthy_of(r.get(name)))
    }
}

fn param(params: &Map<String, Json>, name: &str) -> String {
    params.get(name).map(text).unwrap_or_default()
}

fn username(session: &Json) -> String {
    text(&session["user"]["username"])
}

/// A consumer of the entry on a browser profile: its default mark, its
/// binding and where it is.
fn consumers(fields: &Fields) -> Vec<(String, Profile, String)> {
    values_of(fields.get("samlAcsEndpoint"))
        .iter()
        .filter_map(|value| {
            let parts: Vec<&str> = value.split_whitespace().collect();
            let on = [Profile::Post, Profile::Artifact]
                .into_iter()
                .find(|p| parts.get(2) == Some(&p.uri()))?;
            Some((parts[1].to_string(), on, parts.get(3..)?.join(" ")))
        })
        .collect()
}

/// `defaultConsumerOf()`.
fn default_consumer(fields: &Fields) -> String {
    let all = consumers(fields);
    let found = all
        .iter()
        .find(|one| one.0 == "true")
        .or_else(|| all.iter().find(|one| one.0 != "false"))
        .or_else(|| all.first());
    found.map(|one| one.2.clone()).unwrap_or_default()
}

/// `relyingPartyFor()`: the providerId, the path, or a guess.
fn relying_party(
    carried: &Map<String, Json>,
    scoped: &Scoped,
    acs: &str,
) -> Who {
    let sure = |id: String, from| Who {
        id,
        from,
        guessed: false,
    };
    let named = param(carried, "providerId");
    if !named.is_empty() {
        return sure(named, "the providerId parameter");
    }
    if !scoped.entity_id.is_empty() {
        return sure(scoped.entity_id.clone(), "the path segment");
    }
    let target = param(carried, "TARGET");
    let origin = match origin_of(&target) {
        "" => origin_of(acs),
        origin => origin,
    };
    if origin.is_empty() {
        return sure(String::new(), "");
    }
    tracing::warn!(
        "saml11: this flow names no relying party — SAML 1.1 has no request \
         message for one to identify itself in, and neither providerId nor a \
         path segment was supplied. The audience of the assertion is being \
         GUESSED as \"{origin}\", from the origin of the TARGET. Send \
         providerId, or use /saml11/sso/{{rp}}, to make it exact."
    );
    Who {
        id: origin.to_string(),
        from: "the origin of the TARGET, which is a guess",
        guessed: true,
    }
}

impl Saml11 {
    fn flow_ttl_ms(&self) -> i64 {
        (self.saml.number("saml11.requestTtlMin") * 60_000.0) as i64
    }

    /// `interSiteTransfer()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn transfer(
        self: &Arc<Self>,
        visit: &Visit,
        segment: &str,
    ) -> Response {
        if let Some(refused) = self.refused_repeat(visit) {
            return refused;
        }
        let params: Map<String, Json> = visit
            .params()
            .into_iter()
            .map(|(name, value)| (name, Json::String(value)))
            .collect();
        let scoped = self.saml.scoped(segment);
        let place = format!("{SSO_PATH}/{{rp}}");
        if let Some(refused) = self.refused_unregistered(&scoped, &place) {
            return refused;
        }
        let fid = param(&params, "fid");
        let row = match fid.as_str() {
            "" => None,
            fid => {
                let row = self.saml.stack.flows11.get(fid).filter(|row| {
                    number_of(row.get("expires")) >= now_ms() as f64
                });
                if row.is_none() {
                    return self.held_no_longer(visit);
                }
                row
            }
        };
        let mut carried = match &row {
            Some(row) => row["params"].as_object().cloned().unwrap_or_default(),
            None => params.clone(),
        };
        // `target`, for whoever wrote it as SAML 2.0's unsolicited does.
        if param(&carried, "TARGET").is_empty() {
            let lower = param(&carried, "target");
            if !lower.is_empty() {
                carried.insert("TARGET".to_string(), json!(lower));
            }
        }
        let asked = ["TARGET", "shire", "providerId"];
        if asked.iter().all(|name| param(&carried, name).is_empty()) {
            return self.page(
                "SAML 1.1 inter-site transfer service",
                &self.describe_sso(visit, &scoped),
            );
        }
        match self.placed(visit, carried, row, &scoped) {
            Ok(flow) => self.signed_on(&flow, &params),
            Err(refused) => *refused,
        }
    }

    // Where the assertion goes and who it is for, or the refusal.
    fn placed<'a>(
        &self,
        visit: &'a Visit,
        carried: Map<String, Json>,
        row: Option<Json>,
        scoped: &Scoped,
    ) -> Result<Flow<'a>, Box<Response>> {
        let target = param(&carried, "TARGET");
        let shire = param(&carried, "shire");
        let refuse = |status, code, title, detail, rp: &str, acs: &str| {
            Box::new(self.error(
                visit,
                &Said {
                    status,
                    code: Some(code),
                    title,
                    detail,
                    rp,
                    acs,
                    target: Some(&target),
                    ..Said::default()
                },
            ))
        };
        let mode = &self.saml.deps().mode;
        let mut acs = shire.clone();
        if mode.accepts_unregistered_addresses() {
            if acs.is_empty() {
                acs = self.recorded_consumer(&scoped.entity_id);
            }
        } else {
            let early = relying_party(&carried, scoped, &shire);
            if !mode.issues_to_unregistered_applications()
                && !self.saml.registered_ahead(&early.id)
            {
                let named = match early.id.as_str() {
                    "" => "Nothing in the request names a relying party, so \
                           no "
                    .to_string(),
                    id => format!(
                        "The relying party is \"{id}\" ({}), and no ",
                        early.from
                    ),
                };
                return Err(refuse(
                    403,
                    codes::STS_SAML_0105,
                    "That relying party is not registered",
                    format!(
                        "{named}SAML 1.1 relying party is registered under it \
                         in this realm. In product mode this identity \
                         provider answers only a relying party registered \
                         ahead of time (the console, /admin-api, RFC 7591 or \
                         an LDAP add under ou=applications); one that was \
                         only seen is not registered."
                    ),
                    &early.id,
                    &shire,
                ));
            }
            let fields = self.saml.fields_of(&early.id);
            let place = self
                .saml
                .return_address(&early.id, &fields, &shire, "shire");
            match place {
                Ok(place) => acs = place.url,
                Err(no) => {
                    return Err(refuse(
                        400,
                        no.code.unwrap_or(codes::STS_SAML_0028),
                        "That assertion consumer is not registered",
                        no.why,
                        &early.id,
                        &shire,
                    ));
                }
            }
        }
        if acs.is_empty() {
            return Err(refuse(
                400,
                codes::STS_SAML_0028,
                "There is nowhere to send it",
                "The request named no shire, and the relying party has no \
                 samlAssertionConsumerService registered, so there is no \
                 address to deliver the response to. Send a shire, or \
                 register one on the relying party's entry (the console, \
                 POST /admin-api/applications/add, or an ldapmodify)."
                    .to_string(),
                "",
                "",
            ));
        }
        if !is_http_url(&acs) {
            return Err(refuse(
                400,
                codes::STS_SAML_0029,
                "The assertion consumer URL must be absolute",
                format!(
                    "It is \"{acs}\". The response is delivered there by form \
                     POST or as an artifact on a redirect, and a relative \
                     value addresses this service instead — which looks \
                     exactly like a relying party that ignored the response."
                ),
                "",
                &acs,
            ));
        }
        let who = relying_party(&carried, scoped, &acs);
        if who.id.is_empty() {
            return Err(refuse(
                400,
                codes::STS_SAML_0030,
                "Nothing here names a relying party",
                "SAML 1.1 has no request message, so there is no \
                 <saml:Issuer> for a relying party to identify itself in. \
                 This service takes the audience from the providerId \
                 parameter, from the {rp} path segment, or — failing both — \
                 from the origin of the TARGET. This request carried none of \
                 the three, and an assertion with no audience restriction is \
                 one any relying party would be entitled to accept."
                    .to_string(),
                "",
                &acs,
            ));
        }
        // `profileFor()`: the binding this address is registered on.
        let fields = self.saml.fields_of(&who.id);
        let listed = consumers(&fields).into_iter().find(|one| one.2 == acs);
        let default = self.saml.apps().setting_for("", "saml11.defaultProfile");
        let profile = match &listed {
            Some(one) => one.1,
            None if default == "artifact" => Profile::Artifact,
            None => Profile::Post,
        };
        let contexts = param(&carried, "authnContextClassRef")
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect();
        Ok(Flow {
            to: To {
                rp: who.id.clone(),
                provider: self.provider(visit),
                acs,
                profile,
                target: target.clone(),
                scoped: scoped.entity_id.clone(),
            },
            visit,
            carried,
            row,
            who,
            contexts,
            by_shire: listed.is_some(),
        })
    }

    // The entry's default consumer, or the last address it holds.
    fn recorded_consumer(&self, rp: &str) -> String {
        let fields = self.saml.fields_of(rp);
        match default_consumer(&fields) {
            none if none.is_empty() => {
                values_of(fields.get("samlAssertionConsumerService"))
                    .pop()
                    .unwrap_or_default()
            }
            found => found,
        }
    }

    fn refused(
        &self,
        flow: &Flow<'_>,
        code: ErrorCode,
        title: &str,
        detail: String,
        background: &str,
    ) -> Response {
        self.forget(flow);
        self.error(
            flow.visit,
            &Said {
                status: 403,
                code: Some(code),
                title,
                detail,
                background,
                rp: &flow.to.rp,
                acs: &flow.to.acs,
                target: Some(&flow.to.target),
                ..Said::default()
            },
        )
    }

    // What comes back to a flow that is held no longer, or was answered.
    fn held_no_longer(&self, visit: &Visit) -> Response {
        self.error(
            visit,
            &Said {
                status: 400,
                code: Some(codes::STS_SAML_0025),
                title: "This sign-in has expired",
                detail: format!(
                    "A flow is held for {} minute(s) (saml11.requestTtlMin) \
                     while the browser is at the sign-in screen. Start again \
                     from the relying party.",
                    self.saml.number("saml11.requestTtlMin")
                ),
                ..Said::default()
            },
        )
    }

    fn forget(&self, flow: &Flow<'_>) {
        if let Some(row) = &flow.row {
            self.saml.stack.flows11.delete(&text(&row["id"]));
        }
    }

    // Holds the flow, remembering what the person is sent to be asked, and
    // says where it comes back to.
    fn hold(&self, flow: &Flow<'_>, asked: &str) -> String {
        let now = now_ms();
        let mut row = flow.row.clone().unwrap_or_else(|| {
            json!({
                "id": sts_saml::assertion::gen_id(),
                "params": flow.carried,
            })
        });
        row["expires"] = json!(now + self.flow_ttl_ms());
        if !asked.is_empty() {
            row[asked] = json!(now);
        }
        let id = text(&row["id"]);
        let flows = &self.saml.stack.flows11;
        flows.set(&id, row);
        flows
            .in_realm(&sts_core::realm::current_id())
            .retain(|_, one| number_of(one.get("expires")) >= now as f64);
        // Without the realm's segment: see `Saml::hold`.
        format!("{}?fid={}", flow.visit.path, encode_uri_component(&id))
    }

    // To a screen, or to the page that says there is none just now.
    fn sent(&self, visit: &Visit, place: Result<String, String>) -> Response {
        match place {
            Ok(place) => no_store(sts_http::redirect_with(
                axum::http::StatusCode::SEE_OTHER,
                &place,
            )),
            Err(why) => {
                tracing::error!("saml11: no screen could be begun: {why}");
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

    // To the sign-in screen, with what every trip there says.
    fn to_sign_in(
        &self,
        flow: &Flow<'_>,
        asked: &str,
        session: Option<&Json>,
        more: Begin,
    ) -> Response {
        let (force_key, class, _) =
            PhishingResistance::sign_in_for(&json!(flow.contexts));
        let begin = Begin {
            return_to: self.hold(flow, asked),
            hint: session.map(username).unwrap_or_default(),
            application: flow.to.rp.clone(),
            protocol: PROTOCOL.to_string(),
            force_key: more.force_key || force_key,
            phishing_class: class,
            ..more
        };
        self.sent(flow.visit, self.saml.browser.begin(&begin, flow.visit))
    }

    fn signed_on(
        self: &Arc<Self>,
        flow: &Flow<'_>,
        params: &Map<String, Json>,
    ) -> Response {
        let (visit, rp) = (flow.visit, flow.to.rp.as_str());
        if let Some(refused) = self.not_started_so(flow) {
            return refused;
        }
        self.record(json!({
            "identifier": rp,
            "kind": RP_KIND,
            "protocol": PROTOCOL,
            "note": if flow.who.guessed {
                "arrived at the SAML 1.1 inter-site transfer service, and \
                 its identity was guessed from the TARGET"
            } else {
                "arrived at the SAML 1.1 inter-site transfer service"
            },
            "counts": false,
            "fields": {
                "samlEntityId": rp,
                "samlAssertionConsumerService": flow.to.acs,
                "samlResponseBinding": flow.to.profile.uri(),
            },
        }));
        let contexts = json!(flow.contexts);
        let fresh = flow.row.is_none();
        let forced = fresh
            && sts_oauth::js::form_decode(&visit.query)
                .iter()
                .any(|(n, v)| {
                    n == "forceAuthn" && v.eq_ignore_ascii_case("true")
                });
        let session = self.saml.browser.session(visit).filter(|s| {
            let owed = fresh
                && !forced
                && self.saml.shared.issuance.role_choice_owed(s, rp);
            !forced && !owed
        });
        let Some(session) = session else {
            let (_, _, class_only) = PhishingResistance::sign_in_for(&contexts);
            let begin = Begin {
                details: self.details(flow),
                ..Begin::default()
            };
            let asked = if class_only { "contextAt" } else { "" };
            return self.to_sign_in(flow, asked, None, begin);
        };
        let failed = param(params, "authn_error");
        if !failed.is_empty() {
            self.forget(flow);
            let why = param(params, "authn_error_description");
            return self.error(
                visit,
                &Said {
                    status: 400,
                    code: Some(codes::STS_SAML_0031),
                    title: "The sign-in did not complete",
                    detail: if why.is_empty() { failed } else { why },
                    background: "authnFailed",
                    rp: &flow.named("providerId"),
                    target: Some(&flow.to.target),
                    ..Said::default()
                },
            );
        }
        if !PhishingResistance::eap_demand_met(&session, &contexts) {
            let asked_for = flow.contexts.join(" ");
            if flow.asked("contextAt") {
                return self.refused(
                    flow,
                    codes::STS_SAML_0117,
                    "The sign-in does not meet the requested class",
                    format!(
                        "authnContextClassRef asked for {asked_for}, and the \
                         session does not earn it."
                    ),
                    "noAuthnContext",
                );
            }
            let begin = Begin {
                details: json!([detail(
                    "authnContextClassRef",
                    &asked_for,
                    "a non-spec parameter. The class was required and this \
                     session has not earned it.",
                )]),
                ..Begin::default()
            };
            return self.to_sign_in(flow, "contextAt", Some(&session), begin);
        }
        let gate = self.saml.gate_for("saml11", rp, &session, GivenTo::Browser);
        if !gate.allowed {
            return self.not_allowed(flow, &session, &gate);
        }
        match self.saml.browser.agreement(&Asking {
            application: rp,
            username: &username(&session),
            setting: SETTING,
            denied: !param(params, "consent_error").is_empty(),
            passive: false,
        }) {
            Agreement::Given => {}
            Agreement::Ask(scopes) => {
                let place = self.saml.browser.ask_agreement(
                    rp,
                    &username(&session),
                    &scopes,
                    &self.hold(flow, ""),
                    PROTOCOL,
                    json!([
                        { "label": "Relying party", "value": rp },
                        { "label": "Assertion consumer service",
                          "value": flow.to.acs },
                    ]),
                );
                let sessions = &self.saml.deps().sessions;
                sessions.hold_presentation(&text(&session["id"]));
                return self.sent(visit, place);
            }
            Agreement::Refused { why, .. } => {
                return self.refused(
                    flow,
                    codes::STS_SAML_0120,
                    "Not signed in",
                    why.to_string(),
                    "",
                );
            }
        }
        if let Some(row) = &flow.row {
            let first = self.saml.answers_held("saml11.held", row);
            self.forget(flow);
            if let Err(why) = first {
                if let ClaimRefused::Store(why) = why {
                    tracing::warn!(
                        "saml11: whether a held sign-in was answered could \
                         not be asked, so it is not answered: {why}"
                    );
                }
                return self.held_no_longer(visit);
            }
        }
        self.saml.deps().sessions.note_presented(
            &text(&session["id"]),
            PROTOCOL,
            Some(&visit.request),
            rp,
        );
        self.issue(visit, &session, &flow.contexts, &flow.to)
    }

    // The two switches: who may start a sign-in for this relying party.
    fn not_started_so(&self, flow: &Flow<'_>) -> Option<Response> {
        let rp = flow.to.rp.as_str();
        let theirs = !flow.named("shire").is_empty();
        let key = match theirs {
            true => "saml11.spInitiatedSso",
            false => "saml11.idpInitiatedSso",
        };
        if self.saml.on(rp, key) {
            return None;
        }
        Some(if theirs {
            self.refused(
                flow,
                codes::STS_SAML_0114,
                "Sign-in started by this relying party is turned off",
                format!(
                    "{key} is off for \"{rp}\" (the realm setting, or \
                     saml11SpInitiatedSso on its entry), so a request \
                     carrying a shire — the Shibboleth AuthnRequest profile \
                     — is not answered for it. It can be signed in to only \
                     from a link here."
                ),
                "",
            )
        } else {
            self.refused(
                flow,
                codes::STS_SAML_0113,
                "Identity-provider-initiated sign-in is turned off for this \
                 relying party",
                format!(
                    "{key} is off for \"{rp}\" (the realm setting, or \
                     saml11IdpInitiatedSso on its entry), so a link carrying \
                     only a TARGET is not answered for it. Start the sign-in \
                     from the relying party, or turn \
                     identity-provider-initiated sign-in on for it."
                ),
                "",
            )
        })
    }

    // The policy said no: ask once for what would change its mind, and
    // refuse after that.
    fn not_allowed(
        &self,
        flow: &Flow<'_>,
        session: &Json,
        gate: &Answer,
    ) -> Response {
        let tripped = flow.asked("mechanismAt") || flow.asked("steppedUpAt");
        let may_ask = !tripped && session["authenticated"] != json!(false);
        let mechanism = held(gate, "mechanism");
        let second =
            mechanism.is_some_and(|m| truthy_of(m.get("secondFactor")));
        if let (Some(mechanism), true) = (mechanism, may_ask) {
            let allowed = values_of(mechanism.get("allowed")).join(", ");
            let begin = Begin {
                details: json!([detail(
                    "Relying party",
                    &flow.to.rp,
                    &format!("it allows signing in with {allowed} only."),
                )]),
                ..Begin::default()
            };
            let out =
                self.to_sign_in(flow, "mechanismAt", Some(session), begin);
            let code = match second {
                true => codes::STS_SAML_0108,
                false => codes::STS_SAML_0101,
            };
            return sts_http::mark(out, code);
        }
        let factor = step_up(gate);
        if let (Some(factor), true) = (&factor, may_ask) {
            let begin = Begin {
                force_mfa: factor == "second-factor",
                force_key: factor == "security-key",
                ..Begin::default()
            };
            let out =
                self.to_sign_in(flow, "steppedUpAt", Some(session), begin);
            return sts_http::mark(out, codes::STS_RISK_0017);
        }
        let code = if held(gate, "retiring").is_some() {
            codes::STS_CORE_0121
        } else if second {
            codes::STS_SAML_0109
        } else if mechanism.is_some() {
            codes::STS_SAML_0102
        } else if factor.is_some() && tripped {
            codes::STS_SAML_0115
        } else {
            codes::STS_SAML_0032
        };
        self.refused(
            flow,
            code,
            "Refused by policy",
            gate.why.to_string(),
            "policy",
        )
    }

    // What the sign-in screen shows of a flow.
    fn details(&self, flow: &Flow<'_>) -> Json {
        let open = self.saml.deps().mode.accepts_unregistered_addresses();
        let who = &flow.who;
        json!([
            detail(
                "Relying party",
                &who.id,
                &if who.guessed {
                    "GUESSED from the origin of the TARGET — SAML 1.1 has no \
                     request message for a relying party to name itself in. \
                     It becomes the assertion's audience."
                        .to_string()
                } else {
                    format!(
                        "from {}. It becomes the assertion's audience \
                         restriction.",
                        who.from
                    )
                },
            ),
            detail(
                "Assertion consumer",
                &flow.to.acs,
                if open {
                    "where the assertion is delivered. Not checked against \
                     any registration in this mode."
                } else {
                    "where the assertion is delivered, registered on the \
                     relying party's entry — which this mode requires."
                },
            ),
            detail(
                "Browser profile",
                match flow.to.profile {
                    Profile::Post => "Browser/POST (section 4.2)",
                    Profile::Artifact => "Browser/Artifact (section 4.1)",
                },
                if flow.by_shire {
                    "the binding registered for this shire on the relying \
                     party's entry (samlAcsEndpoint)."
                } else {
                    "the saml11.defaultProfile setting; nothing in SAML 1.1 \
                     lets a relying party ask."
                },
            ),
            detail(
                "TARGET",
                match flow.to.target.as_str() {
                    "" => "(none)",
                    target => target,
                },
                "the relying party's own state, echoed back untouched. SAML \
                 1.1's RelayState.",
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_origin_ends_where_the_path_starts() {
        assert_eq!(origin_of("https://rp.example/a?b"), "https://rp.example");
        assert_eq!(origin_of("HTTP://rp.example?b"), "HTTP://rp.example");
        assert_eq!(origin_of("https:///x"), "");
        assert_eq!(origin_of("/x"), "");
        assert_eq!(origin_of("é"), "");
    }

    #[test]
    fn a_consumer_marked_default_wins() {
        let on = Profile::Artifact.uri();
        let fields = json!({ "samlAcsEndpoint": [
            format!("0 false {} https://rp/a", Profile::Post.uri()),
            format!("1 - {on} https://rp/b"),
            format!("2 true {on} https://rp/c"),
            "3 true urn:other https://rp/d",
        ] });
        let fields = fields.as_object().cloned().unwrap();
        assert_eq!(default_consumer(&fields), "https://rp/c");
        assert_eq!(consumers(&fields).len(), 3);
    }
}
