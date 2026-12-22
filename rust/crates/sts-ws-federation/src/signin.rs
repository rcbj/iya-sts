// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A SIGN-IN REQUEST COMES TO: `signIn()` for `wa=wsignin1.0`,
//! `initiate()` for a sign-in this identity provider starts, and
//! `issueSignInResponse()`'s reading of the issuance policy.
//!
//! Each answers a value and changes nothing. The endpoint acts on it: draws
//! the refusal, hands the browser to the sign-in or the consent screen, or
//! asks the policy and issues. The checks run in Node's order, because
//! which of two things wrong with a request is reported is behaviour.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js;
use sts_credentials::phishing::PhishingResistance;
use sts_saml::authn_context::{self, AuthnReading, SessionFacts};
use sts_saml::binding::encode_uri_component;

use crate::page::{INITIATE_PATH, PASSIVE_PATH};
use crate::refusal::{After, Refusal, Retry};
use crate::request::{
    accepts_wauth, fresh_enough, read_wauth, saml11_token_type,
    saml2_token_type, token_type_for, uris, wauth_screen_note, Demand,
    Freshness, Params, Wauth, CA_MARKER, MECHANISM_MARKER, RISK_MARKER,
    STEP_UP_MARKER,
};
use crate::return_address::{
    is_http_url, registered_reply_of, resolve, Asked, ReplyAddresses,
};

/// The protocol's name on a screen and in a record.
pub const PROTOCOL: &str = "WS-Federation";
/// The application entry's reply address attribute.
pub const REPLY_ATTRIBUTE: &str = "wsfedReplyUrl";

/// What an identity-provider-initiated link may carry through to the
/// response. Nothing else on it is read, a `wreply` least of all.
const INITIATE_PARAMETERS: [&str; 6] = [
    "wctx",
    "tokenType",
    "trust",
    MECHANISM_MARKER,
    RISK_MARKER,
    CA_MARKER,
];

/// The realm's applications, as this profile asks about them.
pub trait RelyingParties {
    /// `IssuerNames.registeredApplication()`: whether somebody put this
    /// entry here, as opposed to a request having been seen.
    fn is_registered(&self, identifier: &str) -> bool;
    /// `relyingPartyOfSegment()`'s lookup: the identifier of the entry named
    /// by its identifier or its slug, registered or not.
    fn named(&self, segment: &str) -> Option<String>;
    /// `applications.settingFor(realm, key, config)`.
    fn setting(&self, identifier: &str, key: &str) -> Json;
    /// Its `wsfedReplyUrl` values.
    fn reply_addresses(&self, identifier: &str) -> ReplyAddresses;
}

/// What `SsoConsent.check()` answers.
#[derive(Clone, Debug, PartialEq)]
pub enum Consent {
    Proceed,
    /// Ask, with the decision the screen draws.
    Ask(Json),
    /// Refused, in a sentence.
    Refuse(String),
}

/// What the sign-on service knows of the person's session.
pub trait SignOn {
    /// `authn.roleChoiceOwed(session, realm)`.
    fn role_choice_owed(&self, realm: &str) -> bool;
    /// `SsoConsent.check()` under `wsfed.ssoConsent`; `denied` is a return
    /// from the screen with a no.
    fn consent(&self, realm: &str, username: &str, denied: bool) -> Consent;
}

/// The mode's two questions.
#[derive(Clone, Copy, Debug)]
pub struct Mode {
    /// `mode.issuesToUnregisteredApplications()`.
    pub issues_to_unregistered: bool,
    /// `mode.acceptsUnregisteredAddresses()`.
    pub accepts_unregistered: bool,
}

/// The browser's session, where it has one.
#[derive(Clone, Debug, Default)]
pub struct Session {
    pub id: String,
    pub username: String,
    /// `sessionView(session).authTime`, in seconds.
    pub auth_time: f64,
    pub facts: SessionFacts,
    /// The session record, whose events `PhishingResistance` reads.
    pub record: Json,
}

impl Session {
    /// `authnMethodsFor(session)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reading(&self) -> AuthnReading {
        authn_context::for_session(Some(&self.facts))
    }

    /// The EAP class URI the assertion names in place of the method, where
    /// it was asked for and earned; '' otherwise.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn asked_class(&self, wauth: &str) -> String {
        PhishingResistance::assertion_uri(&self.record, &uris(wauth))
    }
}

/// One row of what a screen shows about the request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Detail {
    pub label: &'static str,
    pub value: String,
    pub note: String,
}

fn detail(label: &'static str, value: &str, note: &str) -> Detail {
    Detail {
        label,
        value: value.to_string(),
        note: note.to_string(),
    }
}

/// `authn.beginAuthentication()`'s arguments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authentication {
    pub return_to: String,
    /// The account it is about, where a session named one.
    pub hint: String,
    /// `accountChoice: 'never'`: whoever signs in, no account is offered.
    pub never_offers_accounts: bool,
    pub force_mfa: bool,
    pub force_key: bool,
    pub phishing_class: String,
    pub application: String,
    pub details: Vec<Detail>,
}

/// A response to issue.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Issue {
    pub realm: String,
    pub wreply: String,
    pub token_type: String,
    /// Where a policy's return trip comes back to.
    pub path: String,
    /// Whether a risk or conditional-access step-up may be asked for: only
    /// for a sign-in this identity provider starts.
    pub step_ups: bool,
    /// What the response and a return trip carry.
    pub params: Params,
}

/// What a sign-in request comes to.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Refused(Refusal),
    /// To the sign-in screen, with a 303 and `no-store`.
    Authenticate(Box<Authentication>),
    /// To the consent screen (`SsoConsent.begin()`), the session's
    /// presentation held.
    Consent {
        return_to: String,
        application: String,
        decision: Json,
        details: Vec<Detail>,
    },
    /// Record the presentation, ask the issuance policy, and issue.
    Issue(Box<Issue>),
}

/// The settings switches: `String(value).toLowerCase() === 'true'`.
fn switch_on(parties: &dyn RelyingParties, realm: &str, key: &str) -> bool {
    js::string(&parties.setting(realm, key)).to_lowercase() == "true"
}

fn refuse(
    code: ErrorCode,
    status: u16,
    title: &'static str,
    detail: String,
) -> Outcome {
    Outcome::Refused(Refusal::new(code, status, title, detail))
}

fn consent_details(realm: &str, wreply: &str) -> Vec<Detail> {
    vec![detail("wtrealm", realm, ""), detail("wreply", wreply, "")]
}

fn or_none(value: &str) -> &str {
    if value.is_empty() {
        "(none)"
    } else {
        value
    }
}

/// `path?query`, or the path alone.
fn with_query(path: &str, query: &str) -> String {
    if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    }
}

/// A return address with one marker set.
fn marked(path: &str, back: &str, marker: &str) -> String {
    let and = if back.is_empty() { "" } else { "&" };
    format!("{path}?{back}{and}{marker}=1")
}

fn unmet_refusal(wauth: &Wauth) -> Refusal {
    let value = &wauth.value;
    let hardware = wauth.phishing_class == "phrh";
    match wauth.demand {
        Demand::Eap => Refusal::new(
            codes::STS_WSFED_0030,
            400,
            "The class was not earned",
            format!(
                "wauth asked for \"{value}\". You were asked to sign in again \
                 with {}, and the session that came back still had not \
                 earned that class. This service will not claim a class the \
                 session did not earn.",
                if hardware {
                    "a hardware-protected passkey"
                } else {
                    "a passkey"
                }
            ),
        )
        .with(After::Forward(if hardware {
            Retry::HardwarePasskey
        } else {
            Retry::Passkey
        })),
        Demand::Hardware => Refusal::new(
            codes::STS_WSFED_0009,
            400,
            "No security key was used",
            format!(
                "wauth asked for \"{value}\". You were asked to sign in again \
                 with a security key, and the session that came back still \
                 used none. This service will not claim a key that was never \
                 presented."
            ),
        )
        .with(After::Forward(Retry::Key)),
        _ => Refusal::new(
            codes::STS_WSFED_0010,
            400,
            "Still one factor",
            format!(
                "wauth asked for \"{value}\". You were asked to sign in again \
                 with a second factor, and the session that came back still \
                 has ONE factor. This service will not claim a second factor \
                 that did not happen, and a phishing-resistant single factor \
                 is still a single one."
            ),
        )
        .with(After::Forward(Retry::SecondFactor)),
    }
}

/// `signIn()`: a `wsignin1.0` request.
///
/// THE ONE STEP-UP. A `wauth` the session does not meet sends the person to
/// sign in again with the marker on the return address, and the marker is
/// what bounds it: come back still unmet and the request is refused, never
/// answered with a method that did not happen.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sign_in(
    params: &Params,
    mode: Mode,
    parties: &dyn RelyingParties,
    session: Option<&Session>,
    sign_on: &dyn SignOn,
    now_ms: i64,
) -> Outcome {
    if !params.get("wreqptr").is_empty() {
        return refuse(
            codes::STS_WSFED_0001,
            400,
            "wreqptr is not dereferenced",
            "This request carries wreqptr, which names a URL the identity \
             provider is meant to fetch the request from. This service will \
             not fetch an arbitrary URL handed to it in a query parameter — \
             that is a server-side request forgery with a specification \
             citation attached. Send the request in wreq by value instead."
                .to_string(),
        );
    }
    let realm = params.get("wtrealm");
    if realm.is_empty() {
        return refuse(
            codes::STS_WSFED_0002,
            400,
            "wtrealm is required",
            "A wsignin1.0 request must name the relying party it is for \
             (section 13.2.1). The realm becomes the assertion's audience \
             restriction, and an assertion with no audience is one any \
             relying party would be entitled to accept."
                .to_string(),
        );
    }
    if !mode.issues_to_unregistered && !parties.is_registered(realm) {
        tracing::info!(
            "wsfed: refused a wsignin1.0 in product mode — the wtrealm \
             \"{realm}\" is not a registered relying party."
        );
        return refuse(
            codes::STS_WSFED_0021,
            404,
            "That relying party is not registered",
            format!(
                "wtrealm is \"{realm}\", and no relying party is registered \
                 under that name in this realm. In product mode this \
                 identity provider issues a token only to a relying party \
                 registered ahead of time (the console, /admin-api, RFC 7591 \
                 or an LDAP add under ou=applications); one that was only \
                 seen is not registered."
            ),
        );
    }
    if !switch_on(parties, realm, "wsfed.spInitiatedSso") {
        tracing::info!(
            "wsfed: refused a wsignin1.0 for \"{realm}\" — a sign-in this \
             relying party starts is turned off for it."
        );
        return refuse(
            codes::STS_WSFED_0028,
            403,
            "This relying party may not start a sign-in",
            format!(
                "wtrealm is \"{realm}\". A sign-in this relying party starts \
                 (wa=wsignin1.0) is turned off for it — wsfed.spInitiatedSso, \
                 or wsfedSpInitiatedSso on its application entry. A sign-in \
                 to it can start only at this identity provider, if that is \
                 turned on."
            ),
        );
    }
    let addresses = parties.reply_addresses(realm);
    let resolved = resolve(&Asked {
        requested: params.get("wreply"),
        addresses: &addresses,
        attribute: REPLY_ATTRIBUTE,
        parameter: "wreply",
        application: realm,
        accepts_unregistered: mode.accepts_unregistered,
    });
    let wreply = match resolved {
        Ok(found) => found.url,
        Err(no) => {
            tracing::info!(
                "wsfed: refused a wsignin1.0 for \"{realm}\": {}",
                no.why
            );
            return refuse(
                no.code.unwrap_or(codes::STS_WSFED_0003),
                400,
                "That wreply is not registered",
                no.why,
            );
        }
    };
    if !is_http_url(&wreply) {
        return refuse(
            codes::STS_WSFED_0004,
            400,
            "wreply must be an absolute URL",
            format!(
                "wreply is \"{wreply}\". The sign-in response is a form POST \
                 to that address, and a relative or non-http(s) value posts \
                 back to this service instead — which looks exactly like a \
                 relying party that ignored the response."
            ),
        );
    }
    let asked = match token_type_for(params) {
        Ok(choice) => choice,
        Err(no) => {
            return refuse(
                codes::STS_WSFED_0005,
                400,
                "That token type is not offered",
                format!(
                    "This request asked for \"{}\" (from {}). This identity \
                     provider issues SAML 1.1 ({}) and SAML 2.0 ({}) \
                     assertions, which are the two token types its \
                     federation metadata advertises in fed:TokenTypesOffered.",
                    no.token_type,
                    no.from,
                    saml11_token_type(),
                    saml2_token_type()
                ),
            );
        }
    };
    let wauth = read_wauth(params.get("wauth"));
    if !accepts_wauth(&wauth.value) {
        return Outcome::Refused(
            Refusal::new(
                codes::STS_WSFED_0006,
                400,
                "That authentication method is not available",
                format!(
                    "wauth asked for \"{}\". This identity provider can \
                     perform a password sign-in, a sign-in with a security \
                     key, a multi-factor one and a phishing-resistant \
                     passkey, and asks the person for what a demand needs \
                     when the session does not have it.",
                    wauth.value
                ),
            )
            .with(After::Accepts),
        );
    }
    if !params.get("authn_error").is_empty() {
        let said = match params.get("authn_error_description") {
            "" => params.get("authn_error"),
            described => described,
        };
        return refuse(
            codes::STS_WSFED_0007,
            200,
            "Sign-in cancelled",
            format!(
                "The sign-in did not complete — the authentication service \
                 reported \"{said}\". This profile has no error response to \
                 send a relying party — unlike an OAuth authorization \
                 request, which would be answered with error=access_denied \
                 at its redirect_uri, and unlike SAML 2.0, which has a \
                 status for it — so {realm} is simply never posted to."
            ),
        );
    }
    let wfresh = params.given("wfresh");
    let fresh = session.map_or(Freshness::Fresh, |s| {
        fresh_enough(s.auth_time, now_ms, wfresh)
    });
    if fresh == Freshness::Invalid {
        return refuse(
            codes::STS_WSFED_0008,
            400,
            "wfresh must be a number of minutes",
            format!(
                "wfresh is \"{}\". Section 13.2.1 makes it the maximum age \
                 of the authentication in MINUTES, with 0 meaning \
                 \"authenticate now\" — it is not a number of seconds and it \
                 is not a boolean.",
                params.get("wfresh")
            ),
        );
    }
    let usable = session.filter(|_| fresh == Freshness::Fresh);
    let unmet = usable.is_some_and(|s| match wauth.demand {
        Demand::None => false,
        Demand::Hardware => !s.reading().hardware_key,
        Demand::MultiFactor => !s.reading().multi_factor,
        Demand::Eap => {
            !PhishingResistance::eap_demand_met(&s.record, &uris(&wauth.value))
        }
    });
    if unmet && params.get(STEP_UP_MARKER) == "1" {
        return Outcome::Refused(unmet_refusal(&wauth));
    }
    if let Some(s) =
        usable.filter(|_| !unmet && !sign_on.role_choice_owed(realm))
    {
        let denied = !params.get("consent_error").is_empty();
        match sign_on.consent(realm, &s.username, denied) {
            Consent::Ask(decision) => {
                return Outcome::Consent {
                    return_to: with_query(
                        PASSIVE_PATH,
                        &params.requery(&[
                            "wfresh",
                            "consent_error",
                            "consent_error_description",
                        ]),
                    ),
                    application: realm.to_string(),
                    decision,
                    details: consent_details(realm, &wreply),
                };
            }
            Consent::Refuse(why) => {
                return refuse(
                    codes::STS_WSFED_0031,
                    403,
                    "Not signed in",
                    why,
                );
            }
            Consent::Proceed => {}
        }
        return Outcome::Issue(Box::new(Issue {
            realm: realm.to_string(),
            wreply,
            token_type: asked.token_type,
            path: PASSIVE_PATH.to_string(),
            step_ups: false,
            params: params.clone(),
        }));
    }
    if unmet {
        tracing::info!(
            "wsfed: wauth \"{}\" for \"{realm}\" is not met by the session, \
             so the person is sent to sign in again with {} required.",
            wauth.value,
            match wauth.demand {
                Demand::Eap if wauth.phishing_class == "phrh" =>
                    "a hardware-protected passkey",
                Demand::Eap => "a phishing-resistant passkey",
                Demand::Hardware => "a security key",
                _ => "a second factor",
            }
        );
    }
    let back = params.requery(&["wfresh", STEP_UP_MARKER]);
    let mut details = vec![
        detail(
            "wtrealm",
            realm,
            "the relying party this token is for, and the assertion's \
             audience restriction.",
        ),
        detail(
            "wreply",
            &wreply,
            if params.get("wreply").is_empty() {
                "none was sent, so the response goes to the address \
                 registered on the realm's entry."
            } else if mode.accepts_unregistered {
                "where the sign-in response is POSTed."
            } else {
                "where the sign-in response is POSTed, registered on the \
                 realm's entry."
            },
        ),
        detail(
            "wctx",
            or_none(params.get("wctx")),
            "echoed back byte for byte and never interpreted.",
        ),
    ];
    if !wauth.value.is_empty() {
        details.push(detail(
            "wauth",
            &wauth.value,
            &wauth_screen_note(unmet, &wauth),
        ));
    }
    if !params.get("whr").is_empty() {
        details.push(detail(
            "whr",
            params.get("whr"),
            "a home realm was named. It is recorded rather than honoured — \
             what decides where this sign-in happens is the relying party's \
             own entry.",
        ));
    }
    if let Freshness::Stale(why) = &fresh {
        details.push(detail("wfresh", params.get("wfresh"), why));
    }
    Outcome::Authenticate(Box::new(Authentication {
        return_to: if wauth.demand == Demand::None {
            format!("{PASSIVE_PATH}?{back}")
        } else {
            marked(PASSIVE_PATH, &back, STEP_UP_MARKER)
        },
        hint: String::new(),
        never_offers_accounts: wfresh.is_some_and(|w| !w.is_empty()),
        force_mfa: wauth.demand == Demand::MultiFactor,
        force_key: wauth.force_key || wauth.demand == Demand::Hardware,
        phishing_class: wauth.phishing_class.clone(),
        application: realm.to_string(),
        details,
    }))
}

/// `relyingPartyOfSegment()`: the REGISTERED relying party a path segment
/// names by its identifier or its slug, or ''.
#[tracing::instrument(level = "debug", skip(parties))]
pub fn relying_party_of_segment(
    parties: &dyn RelyingParties,
    segment: &str,
) -> String {
    let text = js::trim(segment);
    if text.is_empty() {
        return String::new();
    }
    parties
        .named(text)
        .map(|id| js::trim(&id).to_string())
        .filter(|id| !id.is_empty() && parties.is_registered(id))
        .unwrap_or_default()
}

/// `initiate()`: a sign-in this identity provider starts, at
/// `/wsfed/initiate/{rp}` (`segment`) or `?wtrealm=`.
///
/// The response goes only to a registered address nobody merely observed,
/// in every mode, and a link that names one is refused rather than having it
/// ignored: whoever wrote the link learns it was not used.
#[tracing::instrument(level = "debug", skip_all)]
pub fn initiate(
    segment: &str,
    query: &Params,
    parties: &dyn RelyingParties,
    session: Option<&Session>,
    sign_on: &dyn SignOn,
) -> Outcome {
    let named = if segment.is_empty() {
        query.get("wtrealm")
    } else {
        segment
    };
    if named.is_empty() {
        return refuse(
            codes::STS_WSFED_0002,
            400,
            "wtrealm is required",
            format!(
                "An identity-provider-initiated sign-in names the relying \
                 party it is for: {INITIATE_PATH}/{{rp}}, or \
                 {INITIATE_PATH}?wtrealm=…, with the relying party's \
                 identifier or slug."
            ),
        );
    }
    let realm = relying_party_of_segment(parties, named);
    if realm.is_empty() {
        tracing::info!(
            "wsfed: refused an identity-provider-initiated sign-in — \
             \"{named}\" is not a registered relying party."
        );
        return refuse(
            codes::STS_WSFED_0024,
            404,
            "That relying party is not registered",
            format!(
                "\"{named}\" names no relying party registered in this \
                 realm. This identity provider starts a sign-in only to a \
                 registered relying party, in every mode, because the \
                 response goes only to an address an operator registered for \
                 it."
            ),
        );
    }
    if !switch_on(parties, &realm, "wsfed.idpInitiatedSso") {
        tracing::info!(
            "wsfed: refused an identity-provider-initiated sign-in to \
             \"{realm}\" — it is turned off for that relying party."
        );
        return refuse(
            codes::STS_WSFED_0025,
            403,
            "This identity provider may not start a sign-in here",
            format!(
                "A sign-in to \"{realm}\" that starts at this identity \
                 provider is turned off — wsfed.idpInitiatedSso, or \
                 wsfedIdpInitiatedSso on its application entry. It is off \
                 until an application opts in: the relying party would \
                 receive a response it did not ask for."
            ),
        );
    }
    if query.given("wreply").is_some() {
        tracing::info!(
            "wsfed: refused an identity-provider-initiated sign-in to \
             \"{realm}\" that named a wreply."
        );
        return refuse(
            codes::STS_WSFED_0026,
            400,
            "wreply is not accepted here",
            format!(
                "An identity-provider-initiated sign-in posts only to the \
                 reply address registered for \"{realm}\" (wsfedReplyUrl). \
                 It is refused rather than ignored, so that whoever built \
                 this link learns the address it named was not used. Remove \
                 wreply from the link."
            ),
        );
    }
    let wreply = registered_reply_of(&parties.reply_addresses(&realm));
    if !is_http_url(&wreply) {
        tracing::info!(
            "wsfed: refused an identity-provider-initiated sign-in to \
             \"{realm}\" — no usable reply address is registered."
        );
        let what = if wreply.is_empty() {
            format!(
                "No wsfedReplyUrl is registered for \"{realm}\" — one only \
                 observed from a request does not count here."
            )
        } else {
            format!(
                "The first wsfedReplyUrl registered for \"{realm}\" is \
                 \"{wreply}\", which is not an absolute http(s) URL."
            )
        };
        return refuse(
            codes::STS_WSFED_0027,
            400,
            "No reply address is registered",
            format!(
                "{what} An identity-provider-initiated response goes only to \
                 a registered reply address, so there is nowhere to send it."
            ),
        );
    }
    let mut params = Params::default();
    if segment.is_empty() {
        params.set("wtrealm", named);
    }
    for key in INITIATE_PARAMETERS {
        if let Some(value) = query.given(key) {
            params.set(key, value);
        }
    }
    let path = if segment.is_empty() {
        INITIATE_PATH.to_string()
    } else {
        format!("{INITIATE_PATH}/{}", encode_uri_component(segment))
    };
    let asked = match token_type_for(&params) {
        Ok(choice) => choice,
        Err(no) => {
            return refuse(
                codes::STS_WSFED_0005,
                400,
                "That token type is not offered",
                format!(
                    "This link asked for \"{}\" (from {}). This identity \
                     provider issues SAML 1.1 ({}) and SAML 2.0 ({}) \
                     assertions.",
                    no.token_type,
                    no.from,
                    saml11_token_type(),
                    saml2_token_type()
                ),
            );
        }
    };
    if !query.get("authn_error").is_empty() {
        let said = match query.get("authn_error_description") {
            "" => query.get("authn_error"),
            described => described,
        };
        return refuse(
            codes::STS_WSFED_0007,
            200,
            "Sign-in cancelled",
            format!(
                "The sign-in did not complete — the authentication service \
                 reported \"{said}\" — so {realm} is never posted to."
            ),
        );
    }
    let fresh = query.get("wfresh") == "0";
    let usable =
        session.filter(|_| !fresh && !sign_on.role_choice_owed(&realm));
    let Some(s) = usable else {
        let back = params.requery(&[MECHANISM_MARKER, RISK_MARKER]);
        return Outcome::Authenticate(Box::new(Authentication {
            return_to: with_query(&path, &back),
            never_offers_accounts: fresh,
            application: realm.clone(),
            details: vec![
                detail(
                    "wtrealm",
                    &realm,
                    "the relying party this identity provider is signing you \
                     in to; it did not ask.",
                ),
                detail(
                    "wreply",
                    &wreply,
                    "the reply address registered for it, where the sign-in \
                     response is POSTed.",
                ),
                detail(
                    "wctx",
                    or_none(params.get("wctx")),
                    "echoed back byte for byte and never interpreted.",
                ),
            ],
            ..Authentication::default()
        }));
    };
    let denied = !query.get("consent_error").is_empty();
    match sign_on.consent(&realm, &s.username, denied) {
        Consent::Ask(decision) => {
            let back =
                params.requery(&["consent_error", "consent_error_description"]);
            return Outcome::Consent {
                return_to: with_query(&path, &back),
                application: realm.clone(),
                decision,
                details: consent_details(&realm, &wreply),
            };
        }
        Consent::Refuse(why) => {
            return refuse(codes::STS_WSFED_0031, 403, "Not signed in", why);
        }
        Consent::Proceed => {}
    }
    Outcome::Issue(Box::new(Issue {
        realm,
        wreply,
        token_type: asked.token_type,
        path,
        step_ups: true,
        params,
    }))
}

/// The mechanisms a relying party allows, where the session used none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mechanism {
    pub allowed: Vec<String>,
    pub second_factor: bool,
}

/// What the policy says of the session's risk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Risk {
    pub action: String,
    pub factor: String,
    /// Recorded only, not enforced.
    pub observed: bool,
}

/// What conditional access says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConditionalAccess {
    pub enforced: bool,
    pub action: String,
    pub factor: String,
    pub code: Option<ErrorCode>,
}

/// `gate.check()`'s answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GateAnswer {
    pub allowed: bool,
    pub why: String,
    pub retiring: bool,
    pub mechanism: Option<Mechanism>,
    pub risk: Option<Risk>,
    pub conditional_access: Option<ConditionalAccess>,
}

/// What the policy's answer comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateStep {
    Issue,
    /// Sign in again, once, under this code.
    Again(ErrorCode, Box<Authentication>),
    Refused(Refusal),
}

/// `caStepUp`, as the gate is asked: whether conditional access may answer
/// with a step-up rather than a refusal.
#[tracing::instrument(level = "debug", skip_all)]
pub fn may_step_up_for_access(issue: &Issue, session: &Session) -> bool {
    issue.step_ups
        && session.facts.authenticated
        && issue.params.get(CA_MARKER) != "1"
}

/// `issueSignInResponse()`'s first half: what the issuance policy's answer
/// comes to. Each kind of step-up has a marker of its own on the return
/// address, so each is asked for once and refused when it comes back unmet.
#[tracing::instrument(level = "debug", skip_all)]
pub fn after_gate(
    answer: &GateAnswer,
    issue: &Issue,
    session: &Session,
) -> GateStep {
    if answer.allowed {
        return GateStep::Issue;
    }
    let realm = issue.realm.as_str();
    let who = session.username.as_str();
    let authenticated = session.facts.authenticated;
    let wauth = read_wauth(issue.params.get("wauth"));
    let retried = |marker: &str| issue.params.get(marker) == "1";
    let again = |code: ErrorCode, marker: &str, mfa, key, note: String| {
        let back = issue.params.requery(&["wfresh", marker]);
        GateStep::Again(
            code,
            Box::new(Authentication {
                return_to: marked(&issue.path, &back, marker),
                hint: who.to_string(),
                never_offers_accounts: false,
                force_mfa: mfa,
                force_key: key || wauth.force_key,
                phishing_class: wauth.phishing_class.clone(),
                application: realm.to_string(),
                details: vec![detail("wtrealm", realm, &note)],
            }),
        )
    };
    if let Some(m) = answer
        .mechanism
        .as_ref()
        .filter(|_| authenticated && !retried(MECHANISM_MARKER))
    {
        let allowed = m.allowed.join(", ");
        tracing::info!(
            "wsfed: \"{realm}\" allows signing in with {allowed}, and the \
             session of \"{who}\" used none of them; sent to sign in again."
        );
        return again(
            if m.second_factor {
                codes::STS_WSFED_0022
            } else {
                codes::STS_WSFED_0017
            },
            MECHANISM_MARKER,
            false,
            false,
            format!("it allows signing in with {allowed} only."),
        );
    }
    let risk = answer.risk.as_ref().filter(|r| {
        issue.step_ups && authenticated && r.action == "step-up" && !r.observed
    });
    if let Some(r) = risk.filter(|_| !retried(RISK_MARKER)) {
        let factor = &r.factor;
        tracing::info!(
            "wsfed: the issuance policy asks for a {factor} on the risk of \
             the session of \"{who}\" for \"{realm}\"; sent to \
             re-authenticate."
        );
        return again(
            codes::STS_RISK_0017,
            RISK_MARKER,
            factor == "second-factor",
            factor == "security-key",
            format!("signing in to it asks for a {factor} this time."),
        );
    }
    let ca = answer.conditional_access.as_ref().filter(|c| c.enforced);
    let ca_step_up =
        ca.filter(|c| issue.step_ups && authenticated && c.action == "step-up");
    if let Some(c) = ca_step_up.filter(|_| !retried(CA_MARKER)) {
        let factor = if c.factor.is_empty() {
            "mfa"
        } else {
            c.factor.as_str()
        };
        tracing::info!(
            "wsfed: conditional access asks for a {factor} for \"{who}\" to \
             \"{realm}\"; sent to re-authenticate."
        );
        return again(
            codes::STS_CA_0004,
            CA_MARKER,
            factor == "mfa",
            factor == "phr" || factor == "acr",
            format!("signing in to it asks for a {factor} this time."),
        );
    }
    tracing::info!(
        "wsfed: the issuance policy refused a token for \"{who}\" to \
         \"{realm}\". {}",
        answer.why
    );
    let ca_code = ca
        .and_then(|c| c.code)
        .filter(|c| c.as_str().starts_with("STS-CA-"));
    let code = if answer.retiring {
        codes::STS_CORE_0121
    } else if let Some(m) = &answer.mechanism {
        if m.second_factor {
            codes::STS_WSFED_0023
        } else {
            codes::STS_WSFED_0018
        }
    } else if ca_step_up.is_some() {
        match ca_code {
            Some(c) if c == codes::STS_CA_0005 => c,
            _ => codes::STS_CA_0004,
        }
    } else if risk.is_some() {
        codes::STS_WSFED_0029
    } else {
        ca_code.unwrap_or(codes::STS_WSFED_0011)
    };
    GateStep::Refused(
        Refusal::new(code, 403, "Refused by policy", answer.why.clone())
            .with(After::Policy),
    )
}
