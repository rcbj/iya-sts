// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-FEDERATION 1.2'S PASSIVE REQUESTOR PROFILE IN THE RUNTIME
//! (`ws-federation/wsfed.ts`): the endpoint at `/wsfed`, the sign-in this
//! identity provider starts at `/wsfed/initiate`, and the federation
//! metadata. `sts-ws-federation` reads, decides and builds; this module
//! gives it the realm it does so in and acts on the answer.
//!
//! IT ISSUES SAML ASSERTIONS, so it stands on SAML's parts: the realm's XML
//! key, the person's facts, and the one metadata document, of which it
//! serves the view that carries its own role (#524).
//!
//! NOTHING IS HELD BETWEEN REQUESTS. A trip to a screen comes back with the
//! whole request in its address and a marker for what was asked, so there
//! is no row for two requests to race for.

use std::sync::Arc;

use axum::http::Method;
use axum::response::Response;
use axum::routing::get;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::xml_composites::{XmlComposites, XmlSurface};
use sts_http::i18n::Translator;
use sts_http::scripts;
use sts_logout::ports::WsFedPort;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_oauth::signin::Begin;
use sts_pdp::answer::Answer;
use sts_pdp::issuance::Kind;
use sts_registers::applications::write::observed_return_addresses;
use sts_saml::authn_context::SessionFacts;
use sts_saml::sp_metadata::values_of;
use sts_saml::sp_signature::PinnedDoor;
use sts_ws_federation::encryption::Encryption;
use sts_ws_federation::page::{
    self, Post, AUTOPOST_PATH, AUTOPOST_SCRIPT, FEDERATION_METADATA_PATH,
    INITIATE_PATH, PASSIVE_PATH,
};
use sts_ws_federation::refusal::{Asker, Refusal};
use sts_ws_federation::request::{action_of, saml2_token_type, Action, Params};
use sts_ws_federation::response::{self, CustomAttributes, Facts, Person};
use sts_ws_federation::return_address::ReplyAddresses;
use sts_ws_federation::signin::{
    self, after_gate, may_step_up_for_access, relying_party_of_segment,
    Authentication, ConditionalAccess, Consent, Detail, GateAnswer, GateStep,
    Issue, Mechanism, Mode, Outcome, RelyingParties, Risk, Session, SignOn,
    PROTOCOL, REPLY_ATTRIBUTE,
};
use sts_ws_federation::signout::{self, Account, Cleanup, Reached, Whose};

use crate::browser_sso::{Agreement, Asking, Visit};
use crate::family::Family;
use crate::family_oid4vc::{answer, now_ms, plain};
use crate::family_saml::issue::no_store;
use crate::family_saml::{at, Saml, Served};
use crate::saml::note_assertion;
use crate::saml_claims::{About, SamlClaims};

mod metadata_upload;

const SURFACE: &str = "wsfed";
const METADATA_PATH: &str = "/wsfed/metadata";
const HTML: &str = "text/html";
const NO_STORE: (&str, &str) = ("cache-control", "no-store");

/// WS-Federation, built.
pub(crate) struct WsFederation {
    saml: Arc<Saml>,
}

impl Served for WsFederation {
    fn saml(&self) -> &Saml {
        &self.saml
    }
}

// A hot path, a read of one value: no span.
fn text(value: &Json) -> String {
    match value {
        Json::String(s) => s.clone(),
        _ => String::new(),
    }
}

fn username(session: &Json) -> String {
    text(&session["user"]["username"])
}

/// The session as the profile reads it.
#[tracing::instrument(level = "debug", skip_all)]
fn session_of(record: Json) -> Session {
    Session {
        id: text(&record["id"]),
        username: username(&record),
        auth_time: record["authTime"].as_f64().unwrap_or(0.0),
        facts: SessionFacts {
            authenticated: record["authenticated"] != json!(false),
            amr: values_of(record.get("amr")),
            acr: text(&record["acr"]),
            via: text(&record["via"]),
        },
        record,
    }
}

/// `session.wsfedRealms`, in its order.
#[tracing::instrument(level = "debug", skip_all)]
fn reached_by(session: &Json) -> Vec<(String, String)> {
    let held = session["wsfedRealms"].as_object();
    held.into_iter()
        .flatten()
        .map(|(realm, wreply)| (realm.clone(), text(wreply)))
        .collect()
}

fn details_json(rows: &[Detail]) -> Json {
    rows.iter()
        .map(|row| {
            let mut out = json!({ "label": row.label, "value": row.value });
            if !row.note.is_empty() {
                out["note"] = json!(row.note);
            }
            out
        })
        .collect()
}

/// What the issuance policy answered, as the profile reads it.
#[tracing::instrument(level = "debug", skip_all)]
fn gate_answer(gate: &Answer) -> GateAnswer {
    let of = |name: &str| gate.detail.get(name).filter(|v| v.is_object());
    let is = |row: &Json, name: &str| row[name] == json!(true);
    GateAnswer {
        allowed: gate.allowed,
        why: gate.why.to_string(),
        retiring: gate.detail.get("retiring") == Some(&json!(true)),
        mechanism: of("mechanism").map(|m| Mechanism {
            allowed: values_of(m.get("allowed")),
            second_factor: is(m, "secondFactor"),
        }),
        risk: of("risk").map(|r| Risk {
            action: text(&r["action"]),
            factor: text(&r["factor"]),
            observed: is(r, "observed"),
        }),
        conditional_access: of("conditionalAccess").map(|c| {
            ConditionalAccess {
                enforced: is(c, "enforced"),
                action: text(&c["action"]),
                factor: text(&c["factor"]),
                code: gate.code,
            }
        }),
    }
}

/// The realm's applications.
struct Parties<'a>(&'a Saml);

impl RelyingParties for Parties<'_> {
    fn is_registered(&self, identifier: &str) -> bool {
        self.0.registered_ahead(identifier)
    }

    fn named(&self, segment: &str) -> Option<String> {
        let found = self.0.scoped(segment);
        found.known.then_some(found.entity_id)
    }

    fn setting(&self, identifier: &str, key: &str) -> Json {
        self.0.apps().setting_for(identifier, key)
    }

    fn reply_addresses(&self, identifier: &str) -> ReplyAddresses {
        let fields = self.0.fields_of(identifier);
        let known = self.0.apps().return_addresses_of(&fields, REPLY_ATTRIBUTE);
        ReplyAddresses {
            registered: values_of(known.get("registered")),
            unconfirmed: values_of(known.get("unconfirmed")),
            observed: observed_return_addresses(&fields)
                .into_iter()
                .filter(|row| row.attribute == REPLY_ATTRIBUTE)
                .map(|row| row.value)
                .collect(),
        }
    }
}

/// The sign-in service, about this browser's session.
struct Signing<'a> {
    saml: &'a Saml,
    session: Option<&'a Session>,
}

impl SignOn for Signing<'_> {
    fn role_choice_owed(&self, realm: &str) -> bool {
        self.session.is_some_and(|s| {
            self.saml.shared.issuance.role_choice_owed(&s.record, realm)
        })
    }

    fn consent(&self, realm: &str, username: &str, denied: bool) -> Consent {
        match self.saml.browser.agreement(&Asking {
            application: realm,
            username,
            setting: "wsfed.ssoConsent",
            denied,
            passive: false,
        }) {
            Agreement::Given => Consent::Proceed,
            Agreement::Ask(scopes) => Consent::Ask(Json::Array(scopes)),
            Agreement::Refused { why, .. } => Consent::Refuse(why.to_string()),
        }
    }
}

/// The checks a registered certificate is held to.
struct Pins<'a>(&'a Saml);

impl PinnedDoor for Pins<'_> {
    fn pinned(
        &self,
        purpose: &str,
        cert_pem: &str,
    ) -> Result<(), (ErrorCode, String)> {
        self.0.deps().trust.pinned(purpose, cert_pem)
    }
}

/// One request, and what every answer to it reads.
struct Call<'a> {
    visit: &'a Visit,
    params: Params,
    /// `/wsfed/initiate/{rp}`'s segment, or ''.
    segment: &'a str,
    session: Option<Session>,
}

impl WsFederation {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn family(saml: Arc<Saml>) -> Arc<dyn Family> {
        let me = Arc::new(WsFederation { saml });
        let port: Arc<dyn WsFedPort> = me.clone();
        me.saml.deps().logout_wsfed.set(&port);
        Arc::new(WsFederationFamily(me))
    }

    fn mode(&self) -> Mode {
        let mode = &self.saml.deps().mode;
        Mode {
            issues_to_unregistered: mode.issues_to_unregistered_applications(),
            accepts_unregistered: mode.accepts_unregistered_addresses(),
        }
    }

    fn call<'a>(&self, visit: &'a Visit, segment: &'a str) -> Call<'a> {
        let decode = sts_oauth::js::form_decode;
        let body = match visit.method.as_str() {
            "POST" => decode(&visit.body),
            _ => Vec::new(),
        };
        Call {
            visit,
            params: Params::merged(&decode(&visit.query), &body),
            segment,
            session: self.saml.browser.session(visit).map(session_of),
        }
    }

    /// `wsfedError()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn refused(&self, call: &Call<'_>, refusal: &Refusal) -> Response {
        let who = call.session.as_ref().map_or("", |s| s.username.as_str());
        self.saml.browser.refusal_drawn(
            call.visit,
            refusal.status,
            Some(refusal.code),
            |t, chooser, plain_chooser| {
                refusal.page(
                    t,
                    &Asker {
                        params: &call.params,
                        segment: call.segment,
                        username: who,
                        chooser,
                        plain_chooser,
                    },
                )
            },
        )
    }

    // `passiveRequestor()`.
    fn passive(self: &Arc<Self>, visit: &Visit, _: &str) -> Response {
        let call = self.call(visit, "");
        if let Some(name) = visit.repeated() {
            return self.refused(&call, &Refusal::repeated(&name));
        }
        let wa = call.params.get("wa");
        let action = action_of(wa);
        match action {
            Action::Describe => self.describe(visit),
            Action::SignIn => {
                let sign_on = Signing {
                    saml: &self.saml,
                    session: call.session.as_ref(),
                };
                let outcome = signin::sign_in(
                    &call.params,
                    self.mode(),
                    &Parties(&self.saml),
                    call.session.as_ref(),
                    &sign_on,
                    now_ms(),
                );
                self.act_on(&call, outcome)
            }
            Action::SignOut => self.sign_out(&call, false),
            Action::SignOutCleanup => self.sign_out(&call, true),
            other => {
                let refusal =
                    Refusal::of_action(other, wa).unwrap_or_else(|| {
                        Refusal::new(
                            codes::STS_WSFED_0013,
                            400,
                            "Unknown wa",
                            String::new(),
                        )
                    });
                self.refused(&call, &refusal)
            }
        }
    }

    // `initiate()`: a link a person follows, so its parameters are the
    // query's alone.
    fn initiate(self: &Arc<Self>, visit: &Visit, segment: &str) -> Response {
        let call = self.call(visit, segment);
        if let Some(name) = visit.repeated() {
            return self.refused(&call, &Refusal::repeated(&name));
        }
        let sign_on = Signing {
            saml: &self.saml,
            session: call.session.as_ref(),
        };
        let outcome = signin::initiate(
            segment,
            &call.params,
            &Parties(&self.saml),
            call.session.as_ref(),
            &sign_on,
        );
        self.act_on(&call, outcome)
    }

    fn describe(&self, visit: &Visit) -> Response {
        let mode = &self.saml.deps().mode;
        let inner = page::description(
            &self.saml.entity_id(visit),
            &visit.base,
            mode.verifies_credentials(),
            mode.accepts_unregistered_addresses(),
        );
        answer(
            200,
            HTML,
            &[NO_STORE],
            page::page(page::DESCRIPTION_TITLE, &inner, None),
            true,
        )
    }

    fn act_on(&self, call: &Call<'_>, outcome: Outcome) -> Response {
        match outcome {
            Outcome::Refused(refusal) => self.refused(call, &refusal),
            Outcome::Authenticate(asked) => self.to_sign_in(call, &asked),
            Outcome::Consent {
                return_to,
                application,
                decision,
                details,
            } => {
                let Some(session) = &call.session else {
                    return self.ended(call);
                };
                let scopes = decision.as_array().cloned().unwrap_or_default();
                let place = self.saml.browser.ask_agreement(
                    &application,
                    &session.username,
                    &scopes,
                    &return_to,
                    PROTOCOL,
                    details_json(&details),
                );
                self.saml.deps().sessions.hold_presentation(&session.id);
                self.sent(call, place)
            }
            Outcome::Issue(issue) => {
                let Some(session) = &call.session else {
                    return self.ended(call);
                };
                self.saml.deps().sessions.note_presented(
                    &session.id,
                    PROTOCOL,
                    Some(&call.visit.request),
                    &issue.realm,
                );
                self.issue(call, session, &issue)
            }
        }
    }

    // To a screen, or to the page that says there is none just now.
    fn sent(&self, call: &Call<'_>, place: Result<String, String>) -> Response {
        match place {
            Ok(place) => no_store(sts_http::redirect_with(
                axum::http::StatusCode::SEE_OTHER,
                &place,
            )),
            Err(why) => {
                tracing::error!("wsfed: no screen could be begun: {why}");
                self.refused(
                    call,
                    &Refusal::new(
                        codes::STS_AUTHN_0338,
                        503,
                        "The sign-in could not be started",
                        "This service could not start a sign-in just now. \
                         Try again shortly."
                            .to_string(),
                    ),
                )
            }
        }
    }

    fn to_sign_in(&self, call: &Call<'_>, asked: &Authentication) -> Response {
        let begin = Begin {
            return_to: asked.return_to.clone(),
            details: details_json(&asked.details),
            hint: asked.hint.clone(),
            force_mfa: asked.force_mfa,
            force_key: asked.force_key,
            phishing_class: asked.phishing_class.clone(),
            account_choice: if asked.never_offers_accounts {
                "never".to_string()
            } else {
                String::new()
            },
            protocol: PROTOCOL.to_string(),
            application: asked.application.clone(),
            ..Begin::default()
        };
        self.sent(call, self.saml.browser.begin(&begin, call.visit))
    }

    // The session ended while its request was being answered: nobody is
    // signed in to assert anything about.
    fn ended(&self, call: &Call<'_>) -> Response {
        self.refused(
            call,
            &Refusal::new(
                codes::STS_WSFED_0007,
                200,
                "Sign-in cancelled",
                "The session ended while this request was being answered."
                    .to_string(),
            ),
        )
    }

    /// `issueSignInResponse()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn issue(
        &self,
        call: &Call<'_>,
        session: &Session,
        issue: &Issue,
    ) -> Response {
        let gate = self.saml.shared.issuance.check(
            Kind::WsFedToken,
            &json!({
                "application": issue.realm,
                "subject": {
                    "kind": "user",
                    "name": session.username,
                    "authenticated": session.facts.authenticated,
                },
                "claims": null,
                "session": session.record,
                "caStepUp": may_step_up_for_access(issue, session),
            }),
        );
        match after_gate(&gate_answer(&gate), issue, session) {
            GateStep::Again(code, asked) => {
                sts_http::mark(self.to_sign_in(call, &asked), code)
            }
            GateStep::Refused(refusal) => self.refused(call, &refusal),
            GateStep::Issue => self
                .issued(call, session, issue)
                .unwrap_or_else(|refusal| self.refused(call, &refusal)),
        }
    }

    fn issued(
        &self,
        call: &Call<'_>,
        session: &Session,
        issue: &Issue,
    ) -> Result<Response, Refusal> {
        let saml = &self.saml;
        let user = saml.person_for(&session.record["user"]);
        let person = Person {
            sub: text(&user["sub"]),
            username: session.username.clone(),
            given_name: text(&user["given_name"]),
            family_name: text(&user["family_name"]),
            email: text(&user["email"]),
        };
        let certificates = values_of(
            saml.fields_of(&issue.realm)
                .get("samlEncryptionCertificate"),
        );
        let deps = saml.deps();
        let claims = SamlClaims(&deps.oauth.tokens.custom);
        let about = About {
            subject: &person.username,
            audience: &issue.realm,
            session_id: &session.id,
            application: "",
        };
        let custom = if issue.token_type == saml2_token_type() {
            CustomAttributes {
                saml2: claims.saml2(about),
                ..CustomAttributes::default()
            }
        } else {
            CustomAttributes {
                // Node names no session to the SAML 1.1 builder.
                saml11: claims.saml11(About {
                    session_id: "",
                    ..about
                }),
                ..CustomAttributes::default()
            }
        };
        let prepared = response::prepare(
            issue,
            session,
            &Facts {
                person: &person,
                issuer: &saml.entity_id(call.visit),
                lifetime_setting: &saml
                    .apps()
                    .setting_for(&issue.realm, "wsfed.assertionLifetimeMin"),
                skew_s: saml.number("saml.clockSkewS"),
                now_ms: now_ms(),
                assertion_id: sts_saml::assertion::gen_id(),
                custom: &custom,
            },
            &Encryption {
                certificates: &certificates,
                door: &Pins(saml),
                sends_weaker_than_asked: deps.mode.sends_weaker_than_asked(),
                composites: XmlComposites::from_settings(
                    &deps.settings,
                    XmlSurface::WsFed,
                ),
            },
        )?;
        self.record(session, issue);
        let saml2 = issue.token_type == saml2_token_type();
        let (code, what) = match saml2 {
            true => (codes::STS_SAML_0023, "SAML 2.0 assertion"),
            false => (codes::STS_SAML_0024, "SAML 1.1 assertion"),
        };
        let sealing = issue.clone();
        let at = prepared.instants().clone();
        let made = saml
            .key(SURFACE, code, what)
            .and_then(|key| {
                saml.sign(code, what, move || {
                    let signed = prepared.sign(&key)?;
                    Ok(response::finish(&sealing, signed))
                })
            })
            .map_err(|e| Refusal::not_signed(&issue.realm, &e))??;
        let version = if saml2 { "2.0" } else { "1.1" };
        note_assertion(
            &deps.artifacts,
            version,
            &at,
            &person.username,
            &issue.realm,
        );
        let noted = deps.sessions.note_session_changed(&session.id, |held| {
            let there = held.entry("wsfedRealms").or_insert_with(|| json!({}));
            if !there.is_object() {
                *there = json!({});
            }
            there[issue.realm.as_str()] = json!(issue.wreply);
        });
        if !noted {
            return Ok(self.ended(call));
        }
        Ok(saml.browser.translated(call.visit, |t| {
            self.response_page(call.visit, t, issue, &made)
        }))
    }

    // `applications.seen()`: what a sign-in showed of the relying party.
    fn record(&self, session: &Session, issue: &Issue) {
        let saml_kind = match issue.token_type == saml2_token_type() {
            true => "saml2-service-provider",
            false => "saml11-relying-party",
        };
        self.saml.seen(&json!({
            "identifier": issue.realm,
            "kind": ["wsfed-relying-party", saml_kind],
            "protocol": PROTOCOL,
            "sessionId": session.id,
            "user": session.username,
            "note": "issued a wsignin1.0 response",
            "fields": {
                "wsfedRealm": issue.realm,
                // The realm is the audience of the assertion too.
                "samlEntityId": issue.realm,
                "wsfedReplyUrl": issue.wreply,
            },
        }));
    }

    // `signInResponsePage()` and `sendSignInResponse()`.
    fn response_page(
        &self,
        visit: &Visit,
        t: &Translator<'_>,
        issue: &Issue,
        wresult: &str,
    ) -> Response {
        let browser = &self.saml.browser;
        let held = browser.held_form(visit, t, &issue.wreply, "wsfed-form");
        let post = Post {
            wreply: &issue.wreply,
            wresult,
            wctx: issue.params.get("wctx"),
            realm: &issue.realm,
            token_type: &issue.token_type,
            hold: held.as_deref(),
        };
        let mut set = scripts::ScriptSet::new();
        let script = match held {
            Some(_) => String::new(),
            None => set.tag(
                AUTOPOST_PATH,
                &scripts::integrity_of(AUTOPOST_SCRIPT.as_bytes()),
                false,
            ),
        };
        // Built from what was drawn, never from the page: it carries `wctx`.
        let sources = set.sources();
        let policy = match held {
            Some(_) => sts_http::csp::content_security_policy(&[]),
            None => sts_http::csp::content_security_policy(&[(
                "script-src",
                Some(&sources),
            )]),
        };
        answer(
            200,
            HTML,
            &[NO_STORE, ("content-security-policy", &policy)],
            page::sign_in_response_document(&post, t, &script),
            true,
        )
    }

    /// `cleanupTargetsFor(session)`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn cleanups(&self, session: &Json) -> Vec<Cleanup> {
        signout::cleanup_targets(&reached_by(session), &|realm| {
            values_of(self.saml.fields_of(realm).get("wsfedSignOutUri"))
        })
    }

    /// `signOut()`.
    #[tracing::instrument(level = "debug", skip(self, call))]
    fn sign_out(&self, call: &Call<'_>, cleanup_only: bool) -> Response {
        let sessions = &self.saml.deps().sessions;
        let request = &call.visit.request;
        let realm = call.params.get("wtrealm");
        let (mut reached, mut accounts) = (Vec::new(), Vec::new());
        let several = sessions.multiple_accounts();
        if several {
            accounts = sessions
                .signed_in_accounts(request)
                .iter()
                .map(|one| Account {
                    key: text(&one["key"]),
                    session_id: text(&one["sid"]),
                })
                .collect();
            if !realm.is_empty() {
                reached = sessions
                    .account_sessions_of(request)
                    .iter()
                    .filter(|one| one["wsfedRealms"].get(realm).is_some())
                    .map(|one| Reached {
                        session_id: text(&one["id"]),
                        username: username(one),
                    })
                    .collect();
            }
        }
        let browser = &self.saml.browser;
        let whose = signout::whose(
            &call.params,
            cleanup_only,
            several,
            &reached,
            &accounts,
        );
        let mut named = match whose {
            Whose::Ask => {
                let document = browser.translated(call.visit, |t| {
                    signout::choose_account_document(
                        &call.params,
                        &reached,
                        &accounts,
                        t,
                    )
                });
                return answer(200, HTML, &[NO_STORE], document, true);
            }
            Whose::Sessions(named) => named,
        };
        // None named is the browser's current one.
        if named.is_empty() {
            named.push(String::new());
        }
        let mut cookies = sts_authn::ports::Response::default();
        let ended: Vec<Json> = named
            .iter()
            .filter_map(|sid| {
                sessions.end_session_for(request, &mut cookies, sid)
            })
            .collect();
        call.visit.keep(cookies);
        let targets = ended
            .first()
            .map(|session| self.cleanups(session))
            .unwrap_or_default();
        let names: Vec<String> = ended.iter().map(username).collect();
        let document = browser.translated(call.visit, |t| {
            signout::signed_out_document(
                cleanup_only,
                &names,
                &targets,
                call.params.get("wreply"),
                t,
            )
        });
        // The clean-up requests are images at the relying parties' own
        // addresses: the one relaxation the page needs.
        let policy =
            sts_http::csp::content_security_policy(&[("img-src", Some("*"))]);
        answer(
            200,
            HTML,
            &[NO_STORE, ("content-security-policy", &policy)],
            document,
            true,
        )
    }

    // `sendMetadata()`: the realm's one document, with this profile's role.
    fn metadata(self: &Arc<Self>, visit: &Visit, _: &str) -> Response {
        self.saml.federation_document(visit)
    }

    fn metadata_of(self: &Arc<Self>, visit: &Visit, segment: &str) -> Response {
        let rp = relying_party_of_segment(&Parties(&self.saml), segment);
        if rp.is_empty() {
            let (code, said) = page::no_such_metadata(segment);
            return plain(404, Some(code), &[NO_STORE], &said);
        }
        self.metadata(visit, segment)
    }
}

impl WsFedPort for WsFederation {
    fn cleanup_targets_for(&self, session: &Json) -> Vec<Json> {
        self.cleanups(session)
            .into_iter()
            .map(|one| {
                json!({ "realm": one.realm, "wreply": one.address,
                        "url": one.url })
            })
            .collect()
    }
}

struct WsFederationFamily(Arc<WsFederation>);

impl Family for WsFederationFamily {
    fn name(&self) -> &'static str {
        SURFACE
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        self.0.administer(asked)
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let me = &self.0;
        let none = crate::oauth::unrouted;
        let http = &me.saml.deps().http;
        let one = format!("{INITIATE_PATH}/{{rp}}");
        http.declare_repeat_door(Method::GET, PASSIVE_PATH);
        http.declare_repeat_door(Method::POST, PASSIVE_PATH);
        http.declare_repeat_door(Method::GET, INITIATE_PATH);
        http.declare_repeat_door(Method::GET, &one);
        axum::Router::new()
            .route(
                AUTOPOST_PATH,
                get(|| async { crate::saml::script(AUTOPOST_SCRIPT) })
                    .fallback(none),
            )
            .route(
                PASSIVE_PATH,
                get(at(me, true, WsFederation::passive))
                    .post(at(me, true, WsFederation::passive))
                    .fallback(none),
            )
            .route(
                INITIATE_PATH,
                get(at(me, true, WsFederation::initiate)).fallback(none),
            )
            .route(
                &one,
                get(at(me, true, WsFederation::initiate)).fallback(none),
            )
            .route(
                FEDERATION_METADATA_PATH,
                get(at(me, false, WsFederation::metadata)).fallback(none),
            )
            .route(
                &format!("{METADATA_PATH}/{{rp}}"),
                get(at(me, false, WsFederation::metadata_of)).fallback(none),
            )
    }
}

#[cfg(test)]
mod tests;
