// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The issuance gate: `common/issuance_gate.js`, the one door every issuing
//! site asks through before it mints anything.
//!
//! It refuses what no policy is asked about — a realm being retired, a
//! disabled account — gathers what the policy decides on, asks the
//! enforcement point, and puts conditional access over the answer.
//!
//! **A QUESTION NOBODY ANSWERED IS REFUSED IN PRODUCT MODE**: an enforcement
//! point that failed or said nothing, and conditional access that failed.
//! Development mode lets the first go on, as Node does, and leaves the
//! second as the role decision had it.
//!
//! What it asks of the rest of the service is [`IssuanceFacts`]. The sign-in
//! mechanisms and second factors an application asks for become, where they
//! cannot be read, a list nothing satisfies in product mode
//! ([`UNREADABLE`]).

use std::sync::Arc;

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;

use crate::answer::Answer;
use crate::engine::Engine;
use crate::js::{self, get, is_false, is_true, strings, text, truthy, Object};
use crate::ports::{Asked, Environment};
use crate::say::{Sentence, Why};
use crate::verdicts::{self, GnapRightVerdict, Panel, ScopeVerdict};

/// `ISSUANCE`: what may be issued.
pub mod kind {
    pub const SESSION: &str = "start-session";
    pub const ACCESS_TOKEN: &str = "issue-access-token";
    pub const ID_TOKEN: &str = "issue-id-token";
    pub const REFRESH_TOKEN: &str = "issue-refresh-token";
    pub const AUTHORIZATION_CODE: &str = "issue-authorization-code";
    pub const SAML_ASSERTION: &str = "issue-saml-assertion";
    pub const WSFED_TOKEN: &str = "issue-wsfed-token";
    pub const WSTRUST_TOKEN: &str = "issue-wstrust-token";
    pub const KERBEROS_TICKET: &str = "issue-kerberos-ticket";
    pub const CERTIFICATE: &str = "issue-certificate";
    pub const ACCOUNT: &str = "create-account";
}

/// One of [`kind`]'s names. The gate takes this and not a text: how a
/// person signed in is asked only for the kinds a browser is given, so a
/// question under a name the gate does not know would pass all of those
/// rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Session,
    AccessToken,
    IdToken,
    RefreshToken,
    AuthorizationCode,
    SamlAssertion,
    WsFedToken,
    WsTrustToken,
    KerberosTicket,
    Certificate,
    Account,
}

impl Kind {
    /// `KINDS`.
    pub const ALL: [Kind; 11] = [
        Kind::Session,
        Kind::AccessToken,
        Kind::IdToken,
        Kind::RefreshToken,
        Kind::AuthorizationCode,
        Kind::SamlAssertion,
        Kind::WsFedToken,
        Kind::WsTrustToken,
        Kind::KerberosTicket,
        Kind::Certificate,
        Kind::Account,
    ];

    /// Its name in a question and in a policy.
    // A hot path, one match: no span.
    pub const fn name(self) -> &'static str {
        match self {
            Kind::Session => kind::SESSION,
            Kind::AccessToken => kind::ACCESS_TOKEN,
            Kind::IdToken => kind::ID_TOKEN,
            Kind::RefreshToken => kind::REFRESH_TOKEN,
            Kind::AuthorizationCode => kind::AUTHORIZATION_CODE,
            Kind::SamlAssertion => kind::SAML_ASSERTION,
            Kind::WsFedToken => kind::WSFED_TOKEN,
            Kind::WsTrustToken => kind::WSTRUST_TOKEN,
            Kind::KerberosTicket => kind::KERBEROS_TICKET,
            Kind::Certificate => kind::CERTIFICATE,
            Kind::Account => kind::ACCOUNT,
        }
    }

    /// The kind a text names, for a question that crossed a crate as JSON.
    // A hot path, one search: no span.
    pub fn named(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|one| one.name() == name)
    }
}

/// `BROWSER_KINDS`: what a person at a browser is given, which is where how
/// they signed in can be asked about.
const BROWSER_KINDS: [&str; 4] = [
    kind::SESSION,
    kind::AUTHORIZATION_CODE,
    kind::SAML_ASSERTION,
    kind::WSFED_TOKEN,
];

/// The one entry of a list that could not be read: no mechanism is it, so
/// nothing satisfies the list.
pub const UNREADABLE: &str = "unreadable";

/// `PROTOCOL_OF_KIND`.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn protocol_of(kind: &str) -> &'static str {
    match kind {
        kind::ACCESS_TOKEN | kind::REFRESH_TOKEN | kind::AUTHORIZATION_CODE => {
            "OAuth 2.0"
        }
        kind::ID_TOKEN => "OpenID Connect",
        kind::SAML_ASSERTION => "SAML",
        kind::WSFED_TOKEN => "WS-Federation",
        kind::WSTRUST_TOKEN => "WS-Trust",
        kind::KERBEROS_TICKET => "Kerberos",
        kind::CERTIFICATE => "Certificate enrollment",
        _ => "",
    }
}

/// `FAMILIES_OF_KIND`: the protocols an application must be declared for
/// one of.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn families_of(kind: &str) -> &'static [&'static str] {
    match kind {
        kind::ACCESS_TOKEN | kind::REFRESH_TOKEN | kind::AUTHORIZATION_CODE => {
            &["oauth2", "oidc", "oid4vci", "mtls"]
        }
        kind::ID_TOKEN => &["oidc"],
        kind::SAML_ASSERTION => &["saml2", "saml11"],
        kind::WSFED_TOKEN => &["wsfed"],
        kind::WSTRUST_TOKEN => &["wstrust"],
        kind::KERBEROS_TICKET => &["krb5"],
        kind::CERTIFICATE => &["acme", "est", "scep"],
        _ => &[],
    }
}

/// A hardware token as the register has it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldToken {
    pub status: String,
    pub holder: String,
}

/// What of a sign-in a list is held against: the event in hand, or the
/// whole session.
#[derive(Debug, Clone, Copy)]
pub enum SignIn<'a> {
    Event(&'a Value),
    Session(&'a Value),
}

/// What the gate asks the rest of the service.
pub trait IssuanceFacts: Send + Sync {
    /// Why nothing more is issued in this realm (`realms.retiringRefusal()`).
    fn retiring(&self, realm: &str) -> Asked<Option<String>>;
    /// `account_state.isDisabled()`.
    fn is_disabled(&self, realm: &str, username: &str) -> Asked<bool>;
    /// `registration_gate.blocks()`.
    fn registration_blocks(&self, realm: &str, username: &str) -> Asked<bool>;
    /// `risk_engine.factsForIssuance()`; `None` where nothing was assessed.
    fn risk(&self, realm: &str, asked: &Value) -> Asked<Option<Value>>;
    /// `device_recognition.current()`: a recognised device as it is now.
    fn current_device(&self, realm: &str, fact: &Value)
        -> Asked<Option<Value>>;
    /// `admin_device_requirement.inForce()`: the realm asks its
    /// administrators for a compliant device, whether or not it is armed.
    fn admin_device_in_force(&self, realm: &str) -> bool;
    /// `admin_device_requirement.enforced()`: in force, and armed.
    fn admin_device_enforced(&self, realm: &str) -> bool;
    /// `admin_device_requirement.noteAllowed()`: an administrator was let
    /// in, on this device or none, which is what arms the requirement.
    fn note_admin_allowed(
        &self,
        realm: &str,
        asked: &Value,
        device: Option<&Value>,
    );
    /// `applications.get(name)`'s being there.
    fn is_application(&self, realm: &str, name: &str) -> Asked<bool>;
    /// `applications.kerberosServiceOf()`, where an entry lists the
    /// principal: that entry's identifier.
    fn kerberos_service_of(
        &self,
        realm: &str,
        principal: &str,
        kerberos_realm: &str,
    ) -> Asked<Option<String>>;
    /// `applications.declaredFamiliesFor()`.
    fn declared_families(
        &self,
        realm: &str,
        application: &str,
    ) -> Asked<Vec<String>>;
    /// `authn_mechanisms.allowedOf()`: what an application's entry allows
    /// this person to sign in with; empty is anything.
    fn allowed_mechanisms(
        &self,
        realm: &str,
        application: &str,
        person: &str,
    ) -> Asked<Vec<String>>;
    /// `authn_mechanisms.{ofEvent,satisfiedBy}()`.
    fn mechanisms_of(&self, sign_in: SignIn<'_>) -> Vec<String>;
    /// `mfa_mechanisms.allowedOf()`.
    fn allowed_second_factors(
        &self,
        realm: &str,
        application: &str,
        person: &str,
    ) -> Asked<Vec<String>>;
    /// `mfa_mechanisms.{ofEvent,satisfiedBy}()`.
    fn second_factors_of(&self, sign_in: SignIn<'_>) -> Vec<String>;
    /// `phishing_resistance.factOf()` over the event or the session.
    fn phishing_resistance(&self, sign_in: SignIn<'_>) -> Asked<Value>;
    /// `phishing_resistance.latestEventOf()`.
    fn latest_event_of(&self, session: &Value) -> Asked<Option<Value>>;
    /// `hardware_tokens.byKey()`.
    fn hardware_token(
        &self,
        realm: &str,
        key: &str,
    ) -> Asked<Option<HeldToken>>;
    /// A line for the audit log.
    fn audit(&self, realm: &str, row: Object);
}

/// The enforcement point the gate asks.
pub trait IssuanceDecider: Send + Sync {
    /// `None` is a decider that answered nothing.
    fn decide(&self, realm: &str, asked: &Value) -> Asked<Option<Answer>>;
}

impl IssuanceDecider for crate::role_pep::RolePep {
    fn decide(&self, realm: &str, asked: &Value) -> Asked<Option<Answer>> {
        crate::role_pep::RolePep::decide(self, realm, asked).map(Some)
    }
}

/// What conditional access says of an issuance.
#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    /// Whether any policy applied; where none did the answer is untouched.
    pub applied: bool,
    pub allowed: bool,
    pub enforced: bool,
    pub why: Option<Why>,
    pub code: Option<ErrorCode>,
    /// The other members, under Node's names.
    pub detail: Object,
}

impl Condition {
    fn to_json(&self, enforced: bool) -> Value {
        let mut out = self.detail.clone();
        out.insert("applied".to_string(), json!(self.applied));
        out.insert("allowed".to_string(), json!(self.allowed));
        out.insert("enforced".to_string(), json!(enforced));
        if let Some(code) = self.code {
            out.insert("code".to_string(), json!(code.to_string()));
        }
        if let Some(why) = &self.why {
            out.insert("why".to_string(), json!(why.text()));
            if let Some(sentence) = why.sentence() {
                out.insert("said".to_string(), sentence.to_json());
            }
        }
        Value::Object(out)
    }
}

/// What conditional access is given besides the question: the facts as the
/// gate read them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Known {
    pub risk: Option<Value>,
    /// `None` where the device question was put off to a later step, and
    /// `Some(None)` where there is no device.
    pub device: Option<Option<Value>>,
}

/// Conditional access, over the gate's answer.
pub trait ConditionalAccess: Send + Sync {
    fn enabled(&self, realm: &str) -> Asked<bool>;
    fn decide(
        &self,
        realm: &str,
        asked: &Value,
        answer: &Answer,
        known: &Known,
    ) -> Asked<Option<Condition>>;
}

/// The mechanisms an application allows, and those a sign-in used.
struct Held {
    allowed: Vec<String>,
    satisfied: Vec<String>,
}

/// The issuance gate.
pub struct IssuanceGate {
    engine: Arc<Engine>,
    environment: Arc<dyn Environment>,
    facts: Arc<dyn IssuanceFacts>,
    decider: Option<Arc<dyn IssuanceDecider>>,
    conditional: Option<Arc<dyn ConditionalAccess>>,
}

static NOTHING: Value = Value::Null;

fn part<'a>(of: &'a Value, name: &str) -> &'a Value {
    get(of, name).unwrap_or(&NOTHING)
}

/// `value || null`.
fn present<'a>(of: &'a Value, name: &str) -> Option<&'a Value> {
    get(of, name).filter(|value| truthy(Some(value)))
}

/// The value of an optional fact, for the caller to go on from.
fn absent<T: Default>(what: &str, read: Asked<T>) -> T {
    read.unwrap_or_else(|fault| {
        tracing::debug!("Caught in {what}(): {fault}");
        T::default()
    })
}

/// `personOf()`.
fn person_of(asked: &Value) -> String {
    let subject = part(asked, "subject");
    if get(subject, "kind").and_then(Value::as_str) == Some("user") {
        text(get(subject, "name"))
    } else {
        String::new()
    }
}

/// `dryRunRequested()`.
fn is_dry_run(asked: &Value) -> bool {
    truthy(get(asked, "preview"))
}

/// The sign-in a browser issuance rests on, where it can be asked about: a
/// session that is only being started is judged by its event.
fn browser_sign_in(asked: &Value) -> Option<SignIn<'_>> {
    let event = present(asked, "authenticationEvent");
    let session = present(asked, "session");
    let kind = js::string(get(asked, "kind"));
    if is_false(get(asked, "browser"))
        || !BROWSER_KINDS.contains(&kind.as_str())
    {
        return None;
    }
    match (event, session) {
        (Some(event), _) => Some(SignIn::Event(event)),
        (None, Some(_)) if kind == kind::SESSION => None,
        (None, Some(session)) => Some(SignIn::Session(session)),
        (None, None) => None,
    }
}

/// `authorityFactsOf()`: the partner a person signed in through.
fn authority_of(asked: &Value) -> Value {
    let events = get(part(asked, "session"), "events");
    let last = events.and_then(Value::as_array).and_then(|all| all.last());
    let event = present(asked, "authenticationEvent").or(last);
    let authority = event.and_then(|event| present(event, "authority"));
    let Some(authority) = authority else {
        return Value::Null;
    };
    if get(authority, "kind").and_then(Value::as_str) != Some("federation") {
        return Value::Null;
    }
    json!({
        "category": js::text_or(get(authority, "category"), "enterprise"),
        "provider": text(get(authority, "provider")),
        "emailVerified": js::text_or(get(authority, "emailVerified"), "true"),
    })
}

/// `AdminDeviceRequirement.isAdminSurface()`: a person's token for the
/// console, or carrying an administrative scope.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn is_admin_surface(asked: &Value) -> bool {
    let token = [kind::ACCESS_TOKEN, kind::REFRESH_TOKEN, kind::ID_TOKEN];
    if person_of(asked).is_empty()
        || !token.contains(&text(get(asked, "kind")).as_str())
    {
        return false;
    }
    let administrative = [
        "admin:read",
        "admin:write",
        "admin:security",
        "admin:console",
    ];
    let scopes = strings(get(asked, "scopes"));
    text(get(asked, "application")) == "sts-admin-console"
        || scopes
            .iter()
            .any(|one| administrative.contains(&one.as_str()))
}

impl IssuanceGate {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        engine: Arc<Engine>,
        environment: Arc<dyn Environment>,
        facts: Arc<dyn IssuanceFacts>,
        decider: Option<Arc<dyn IssuanceDecider>>,
        conditional: Option<Arc<dyn ConditionalAccess>>,
    ) -> IssuanceGate {
        IssuanceGate {
            engine,
            environment,
            facts,
            decider,
            conditional,
        }
    }

    fn on(&self, realm: &str, key: &str) -> bool {
        is_true(Some(&self.environment.value(realm, key)))
    }

    /// `check(request)`, `asked` as Node's callers write it but for its
    /// `kind`, which is given by itself.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn check(&self, realm: &str, kind: Kind, asked: &Value) -> Answer {
        let mut asked = asked.clone();
        if let Some(members) = asked.as_object_mut() {
            members.insert("kind".to_string(), json!(kind.name()));
        }
        let asked = &asked;
        let what = js::text_or(get(asked, "kind"), "issuance");
        let retiring = absent("retiring_realm", self.facts.retiring(realm));
        if let Some(why) = retiring {
            let code = codes::STS_CORE_0121;
            tracing::info!("{}issuance_gate: {what} refused. {why}", tag(code));
            return Answer::refused("Deny", why, Some(code))
                .with("retiring", json!(true));
        }
        let person = person_of(asked);
        if !person.is_empty() && self.is_disabled(realm, &person) {
            tracing::info!(
                "issuance_gate: {person} is disabled; {what} is refused."
            );
            let why = Sentence::with(
                "refusals.account.disabledNoIssue",
                vec![("account", person)],
            );
            let code = codes::STS_AUTHN_0201;
            return Answer::refused("Deny", why, Some(code))
                .with("disabled", json!(true));
        }
        let Some(decider) = &self.decider else {
            let opened = Answer::unasked(
                "The XACML role subsystem is not loaded in this process, so \
                 issuance is not gated.",
            );
            return self.apply_conditions(realm, asked, opened, None);
        };

        let deferred = is_true(get(asked, "deviceDeferred"));
        let risk = self.risk_of(realm, asked);
        let device = if deferred {
            None
        } else {
            self.device_of(realm, asked)
        };
        let known = Known {
            risk: risk.clone(),
            device: (!deferred).then(|| device.clone()),
        };
        let admin_surface = !deferred && is_admin_surface(asked);
        let requirement = if deferred {
            Vec::new()
        } else {
            self.device_requirement(realm)
        };
        let compromised = device
            .as_ref()
            .and_then(|d| get(d, "status"))
            .is_some_and(|status| status == "compromised");
        let device_matters = requirement.contains(&"compliant")
            || (admin_surface && self.facts.admin_device_in_force(realm))
            || (compromised && requirement.contains(&"not-compromised"));
        let named = self.kerberos_entry(realm, asked);
        let families = self.protocol_facts(realm, &named);
        let protocol_matters = families.is_some()
            && !self.environment.issues_through_undeclared_protocols(realm);
        let mechanisms = self.mechanism_facts(realm, asked);
        let factors = self.second_factor_facts(realm, asked);
        let bound = self.device_bound_fact(realm, asked);
        let has_application = present(asked, "application").is_some();
        let bound_matters = self.on(realm, "authn.deviceBoundSessions")
            && has_application
            && matches!(bound, "pending" | "skipped" | "timedout");

        let enforced = self.environment.value(realm, "roles.enforceIssuance");
        let enforce_roles = !is_false(Some(&enforced));
        let nothing_asked = risk.is_none() && !device_matters && !bound_matters;
        if !enforce_roles
            && nothing_asked
            && !protocol_matters
            && mechanisms.is_none()
            && factors.is_none()
        {
            let waived = Answer::unasked(
                "roles.enforceIssuance is off, so the decision was not asked \
                 for.",
            );
            return self.apply_conditions(realm, asked, waived, Some(known));
        }
        if !has_application && nothing_asked {
            let unnamed = Answer::unasked(
                "Nothing named an application, so there is no requirement to \
                 check.",
            );
            return self.apply_conditions(realm, asked, unnamed, Some(known));
        }

        let mut question = named.as_object().cloned().unwrap_or_default();
        let mut set = |name: &str, value: Value| {
            question.insert(name.to_string(), value);
        };
        let protocol = text(get(asked, "protocol"));
        let protocol = if protocol.is_empty() {
            protocol_of(&js::string(get(asked, "kind"))).to_string()
        } else {
            protocol
        };
        set("protocol", json!(protocol));
        set("risk", json!(risk));
        set("device", json!(device));
        set("deviceRequirement", json!(requirement));
        set("deviceAdminSurface", json!(admin_surface));
        let mode = if families.is_some() {
            self.environment.mode(realm)
        } else {
            String::new()
        };
        let (families, declared) = families.unwrap_or_default();
        set("protocolFamilies", json!(families));
        set("declaredProtocols", json!(declared));
        set("mode", json!(mode));
        let lists = |held: &Option<Held>| match held {
            Some(held) => (json!(held.satisfied), json!(held.allowed)),
            None => (Value::Null, Value::Null),
        };
        let (satisfied, allowed) = lists(&mechanisms);
        set("authnMechanisms", satisfied);
        set("allowedAuthnMechanisms", allowed);
        let (satisfied, allowed) = lists(&factors);
        set("mfaMechanisms", satisfied);
        set("allowedMfaMechanisms", allowed);
        set("authority", authority_of(asked));
        set("phishingResistance", self.phishing_facts(asked));
        set("hardwareToken", self.hardware_token_facts(realm, asked));
        set("deviceBoundSession", json!(bound));
        let waived = is_true(get(asked, "rolesWaived"))
            || !enforce_roles
            || !has_application;
        set("rolesWaived", json!(waived));

        let answer = match decider.decide(realm, &Value::Object(question)) {
            Ok(Some(answer)) => answer,
            Ok(None) => self.no_decision(
                realm,
                "The embedded PEP answered nothing.".to_string(),
            ),
            Err(fault) => {
                let open = self.environment.fails_open_on_policy_fault(realm);
                tracing::error!(
                    "{}issuance_gate: the decider threw, which is a defect in \
                     the embedded PEP rather than a decision, and the \
                     issuance was {}: {fault}",
                    tag(codes::STS_XACML_0052),
                    if open {
                        "ALLOWED (development)"
                    } else {
                        "REFUSED (product)"
                    }
                );
                let why = format!(
                    "The embedded PEP threw, which is a defect rather than a \
                     decision: {fault}"
                );
                let answer = self.no_decision(realm, why);
                let known = Some(known);
                return self.apply_conditions(realm, asked, answer, known);
            }
        };
        let result = self.apply_conditions(realm, asked, answer, Some(known));
        if result.allowed && admin_surface && !is_dry_run(asked) {
            self.facts.note_admin_allowed(realm, asked, device.as_ref());
        }
        result
    }

    /// `noDecision()`: refused, except in development mode.
    fn no_decision(&self, realm: &str, why: String) -> Answer {
        if self.environment.fails_open_on_policy_fault(realm) {
            return Answer::unasked(why);
        }
        let said = Sentence::say("refusals.policy.noIssuanceDecision");
        let code = codes::STS_XACML_0183;
        Answer::refused("Indeterminate", said, Some(code))
    }

    /// `applyCa()`.
    fn apply_conditions(
        &self,
        realm: &str,
        asked: &Value,
        mut answer: Answer,
        known: Option<Known>,
    ) -> Answer {
        let Some(conditional) = &self.conditional else {
            return answer;
        };
        if is_dry_run(asked) {
            return answer;
        }
        match conditional.enabled(realm) {
            Ok(true) => {}
            Ok(false) => return answer,
            // Whether it is on cannot be read: it is asked, and what it
            // answers decides.
            Err(fault) => {
                tracing::debug!("Caught in apply_conditions(): {fault}");
            }
        }
        let known = known.unwrap_or_else(|| Known {
            risk: self.risk_of(realm, asked),
            device: (!is_true(get(asked, "deviceDeferred")))
                .then(|| self.device_of(realm, asked)),
        });
        let said = match conditional.decide(realm, asked, &answer, &known) {
            Ok(said) => said,
            Err(fault) => {
                let open = self.environment.fails_open_on_policy_fault(realm);
                let code = codes::STS_CA_0002;
                tracing::error!(
                    "{}issuance_gate: conditional access threw, and the \
                     issuance was {}: {fault}",
                    tag(code),
                    if open {
                        "left as the role decision had it"
                    } else {
                        "refused"
                    }
                );
                if open {
                    return answer;
                }
                let mut detail = Map::new();
                detail.insert("action".to_string(), json!("deny"));
                detail.insert(
                    "explanation".to_string(),
                    json!("Conditional access could not be evaluated."),
                );
                let failed = Sentence::say("refusals.authn.failed");
                Some(Condition {
                    applied: true,
                    allowed: false,
                    enforced: true,
                    why: Some(failed.into()),
                    code: Some(code),
                    detail,
                })
            }
        };
        let Some(said) = said.filter(|said| said.applied) else {
            return answer;
        };
        let refused = said.enforced && !said.allowed;
        answer
            .detail
            .insert("conditionalAccess".to_string(), said.to_json(refused));
        if refused {
            answer.allowed = false;
            answer.decision = "Deny".to_string();
            answer.why = said.why.unwrap_or_else(|| {
                Sentence::say("refusals.authn.failed").into()
            });
            if said.code.is_some() {
                answer.code = said.code;
            }
        }
        answer
    }

    // ---- The facts --------------------------------------------------------

    /// `disabledSubject()`.
    fn is_disabled(&self, realm: &str, person: &str) -> bool {
        let read = self.facts.is_disabled(realm, person);
        if absent("disabled_subject", read) {
            return true;
        }
        let read = self.facts.registration_blocks(realm, person);
        let blocks = absent("disabled_subject", read);
        if blocks {
            let row = json!({
                "action": "authentication.refused", "actor": person,
                "errorCode": codes::STS_SREG_0014.to_string(),
                "protocol": "issuance", "channel": "internal",
                "target": person,
                "summary": format!("issuance for {person} was refused: the \
                                    registration status blocks \
                                    authentication"),
                "detail": { "door": "issuance" },
            });
            if let Value::Object(row) = row {
                self.facts.audit(realm, row);
            }
        }
        blocks
    }

    /// `riskFactsOf()`: what the question carries, whatever it is, or what
    /// the engine assessed. A caller whose own rules read it asks here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn risk_of(&self, realm: &str, asked: &Value) -> Option<Value> {
        if let Some(given) = get(asked, "risk") {
            return Some(given.clone()).filter(|risk| truthy(Some(risk)));
        }
        absent("risk_facts_of", self.facts.risk(realm, asked))
    }

    /// `deviceFactsOf()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn device_of(&self, realm: &str, asked: &Value) -> Option<Value> {
        let events = get(part(asked, "session"), "events");
        let last = events.and_then(Value::as_array).and_then(|all| all.last());
        let fact = match get(asked, "device") {
            Some(given) => Some(given),
            None => last.and_then(|event| get(event, "registeredDevice")),
        };
        let fact = fact.filter(|fact| truthy(Some(fact)))?;
        let current = self.facts.current_device(realm, fact);
        current.unwrap_or_else(|fault| {
            tracing::debug!("Caught in device_of(): {fault}");
            Some(fact.clone())
        })
    }

    /// `deviceRequirementOf()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn device_requirement(&self, realm: &str) -> Vec<&'static str> {
        let mut out = Vec::new();
        let key = "devices.refuseCompromised";
        if !is_false(Some(&self.environment.value(realm, key))) {
            out.push("not-compromised");
        }
        let realm_wide = self.on(realm, "devices.requireCompliantDevice");
        if realm_wide {
            out.push("compliant");
        }
        let admin = self.facts.admin_device_enforced(realm);
        if admin {
            out.push("compliant-admin");
        }
        if (realm_wide || admin)
            && self.on(realm, "devices.compliantDeviceAttested")
        {
            out.push("attested");
        }
        out
    }

    /// `kerberosEntryOf()`: a ticket's service principal, as the entry that
    /// stands for it is named.
    fn kerberos_entry(&self, realm: &str, asked: &Value) -> Value {
        let given = text(get(asked, "application"));
        let ticket = get(asked, "kind").and_then(Value::as_str)
            == Some(kind::KERBEROS_TICKET);
        if !ticket || given.is_empty() {
            return asked.clone();
        }
        let of = text(Some(&self.environment.value(realm, "krb5.realm")));
        let found = self.kerberos_name(realm, &given, &of);
        let found = absent("kerberos_entry_of", found);
        let mut out = asked.clone();
        if let (Some(found), Some(out)) = (found, out.as_object_mut()) {
            out.insert("application".to_string(), json!(found));
        }
        out
    }

    fn kerberos_name(
        &self,
        realm: &str,
        given: &str,
        kerberos_realm: &str,
    ) -> Asked<Option<String>> {
        let full = format!("{given}@{kerberos_realm}");
        let (names, principal) = match given.rfind('@') {
            Some(at) => (vec![&given[..at], given], given),
            None if kerberos_realm.is_empty() => (vec![given], given),
            None => (vec![given, full.as_str()], full.as_str()),
        };
        for name in names {
            if self.facts.is_application(realm, name)? {
                return Ok(Some(name.to_string()));
            }
        }
        self.facts
            .kerberos_service_of(realm, principal, kerberos_realm)
    }

    /// `protocolFactsOf()`: the families this belongs to and those the
    /// application is declared for; `None` where either is nothing.
    fn protocol_facts(
        &self,
        realm: &str,
        asked: &Value,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let families: Vec<String> = match get(asked, "protocolFamilies") {
            Some(Value::Array(given)) => {
                let named = given
                    .iter()
                    .map(|one| js::trim(&js::string(Some(one))).to_lowercase());
                named.filter(|one| !one.is_empty()).collect()
            }
            _ => {
                let of = families_of(&js::string(get(asked, "kind")));
                of.iter().map(|one| one.to_string()).collect()
            }
        };
        let application = text(get(asked, "application"));
        if application.is_empty() || families.is_empty() {
            return None;
        }
        let declared = self.facts.declared_families(realm, &application);
        let declared = absent("protocol_facts_of", declared);
        (!declared.is_empty()).then_some((families, declared))
    }

    /// The list an application holds a sign-in to; one that cannot be read
    /// is one nothing satisfies, except in development mode.
    fn readable(
        &self,
        realm: &str,
        read: Asked<Vec<String>>,
        code: ErrorCode,
        name: &str,
        what: &str,
    ) -> Vec<String> {
        read.unwrap_or_else(|fault| {
            let open = self.environment.fails_open_on_policy_fault(realm);
            tracing::error!(
                "{}issuance_gate: the application registry could not be read \
                 for \"{name}\"'s {what}, so {}: {fault}",
                tag(code),
                if open {
                    "none was required"
                } else {
                    "nothing satisfies them"
                }
            );
            if open {
                Vec::new()
            } else {
                vec![UNREADABLE.to_string()]
            }
        })
    }

    /// `mechanismFactsOf()`.
    fn mechanism_facts(&self, realm: &str, asked: &Value) -> Option<Held> {
        let name = js::trim(&text(get(asked, "application"))).to_string();
        let sign_in = browser_sign_in(asked)?;
        if name.is_empty() {
            return None;
        }
        let person = person_of(asked);
        let read = self.facts.allowed_mechanisms(realm, &name, &person);
        let code = codes::STS_XACML_0169;
        let what = "sign-in mechanisms";
        let allowed = self.readable(realm, read, code, &name, what);
        (!allowed.is_empty()).then(|| Held {
            allowed,
            satisfied: self.facts.mechanisms_of(sign_in),
        })
    }

    /// `mfaFactsOf()`: asked only where a second factor was given.
    fn second_factor_facts(&self, realm: &str, asked: &Value) -> Option<Held> {
        let name = js::trim(&text(get(asked, "application"))).to_string();
        let sign_in = browser_sign_in(asked)?;
        if name.is_empty() {
            return None;
        }
        let satisfied = self.facts.second_factors_of(sign_in);
        if satisfied.is_empty() {
            return None;
        }
        let person = person_of(asked);
        let read = self.facts.allowed_second_factors(realm, &name, &person);
        let code = codes::STS_XACML_0172;
        let what = "second factors";
        let allowed = self.readable(realm, read, code, &name, what);
        (!allowed.is_empty()).then_some(Held { allowed, satisfied })
    }

    /// `phishingFactsOf()`.
    fn phishing_facts(&self, asked: &Value) -> Value {
        let Some(sign_in) = browser_sign_in(asked) else {
            return Value::Null;
        };
        let read = self.facts.phishing_resistance(sign_in);
        absent("phishing_facts_of", read)
    }

    /// `hardwareTokenFactsOf()`: the token a sign-in used, as it was then
    /// and as the register has it now.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn hardware_token_facts(&self, realm: &str, asked: &Value) -> Value {
        let latest;
        let event = match browser_sign_in(asked) {
            None => return Value::Null,
            Some(SignIn::Event(event)) => Some(event),
            Some(SignIn::Session(session)) => {
                let read = self.facts.latest_event_of(session);
                latest = absent("hardware_token_facts_of", read);
                latest.as_ref()
            }
        };
        let token = event
            .and_then(|event| get(event, "context"))
            .and_then(|context| get(context, "credential"))
            .and_then(|credential| get(credential, "hardwareToken"))
            .unwrap_or(&NOTHING);
        let key = text(get(token, "key"));
        if key.is_empty() {
            return json!({ "attested": false });
        }
        let now = self.facts.hardware_token(realm, &key);
        let now = absent("hardware_token_facts_of", now);
        let person = person_of(asked);
        let attested = now.as_ref().is_some_and(|n| n.status == "active");
        let holder = now.as_ref().map(|n| n.holder.as_str());
        let status = match &now {
            None => "unknown",
            Some(now) if now.status.is_empty() => "active",
            Some(now) => now.status.as_str(),
        };
        let mut out = json!({
            "attested": attested, "key": key,
            "vendor": text(get(token, "vendor")),
            "model": text(get(token, "model")),
            "source": text(get(token, "source")),
            "smartCard": is_true(get(token, "smartCard")),
            "holderMatches": !person.is_empty()
                && holder == Some(person.as_str()),
            "status": status,
        });
        if attested {
            for name in ["pinPolicy", "touchPolicy", "firmware", "formFactor"] {
                if let Some(said) = present(token, name) {
                    out[name] = json!(js::string(Some(said)));
                }
            }
            if is_true(get(token, "fips")) {
                out["fips"] = json!(true);
            }
        }
        out
    }

    /// `deviceBoundFactOf()`: how far a session's binding to its device
    /// has come.
    fn device_bound_fact(&self, realm: &str, asked: &Value) -> &'static str {
        let Some(binding) = present(part(asked, "session"), "dbsc") else {
            return "none";
        };
        let has = |name: &str| present(binding, name).is_some();
        let skipped = get(binding, "skippedReasons").and_then(Value::as_array);
        if has("jkt") && has("id") {
            return "bound";
        }
        if skipped.is_some_and(|reasons| !reasons.is_empty()) {
            return "skipped";
        }
        if !has("offeredAt") {
            return "none";
        }
        let key = "authn.deviceBoundIssuanceWaitS";
        let wait = self.environment.value(realm, key);
        let wait = js::number(Some(&wait)).filter(|n| n.is_finite());
        let seconds = wait.unwrap_or(60.0);
        let offered = js::number(get(binding, "offeredAt"));
        let waited = offered.map(|at| sts_core::time::now_ms_f64() - at);
        if waited.is_some_and(|waited| waited > seconds * 1000.0) {
            "timedout"
        } else {
            "pending"
        }
    }

    // ---- The questions with verdicts --------------------------------------

    /// Puts a verdict question to the enforcement point; the reason it has
    /// no answer, where it has none.
    fn put(
        &self,
        realm: &str,
        code: ErrorCode,
        what: &str,
        question: Value,
    ) -> Result<Answer, String> {
        let Some(decider) = &self.decider else {
            return Err("No XACML family is loaded in this process; the \
                        built-in policy decided."
                .to_string());
        };
        match decider.decide(realm, &question) {
            Ok(Some(answer)) => Ok(answer),
            Ok(None) => Err(String::new()),
            Err(fault) => {
                tracing::error!(
                    "{}issuance_gate: the decider threw on {what} question; \
                     the built-in policy decides instead. This is a defect \
                     in the embedded PEP rather than a decision. {fault}",
                    tag(code)
                );
                Err(format!("The embedded PEP threw: {fault}"))
            }
        }
    }

    fn built_in(&self) -> Panel<'_> {
        Panel::BuiltInAlone {
            engine: &self.engine,
            name: crate::builtin::BuiltIn::Issuance.template(),
        }
    }

    /// `checkExchange()`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn check_exchange(&self, realm: &str, asked: &Value) -> Value {
        let question = json!({
            "kind": "exchange-token", "application": "",
            "subject": { "kind": "user", "name": "", "authenticated": true },
            "claims": null, "risk": null, "rolesWaived": true,
            "exchangeQuestion": asked,
        });
        let code = codes::STS_XACML_0086;
        let said = self.put(realm, code, "an exchange", question);
        let none = "The embedded PEP answered no exchange verdict.";
        verdict_of(said, "exchange", none).unwrap_or_else(|why| {
            let found = verdicts::exchange(&self.built_in(), asked);
            explained(found.to_json(), &why)
        })
    }

    /// `checkTransfer()`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn check_transfer(&self, realm: &str, asked: &Value) -> Value {
        let question = person_question(asked, "transferQuestion");
        let code = codes::STS_XACML_0052;
        let said = self.put(realm, code, "a transfer", question);
        let none = "The embedded PEP answered no transfer verdict.";
        verdict_of(said, "transfer", none).unwrap_or_else(|why| {
            let found = verdicts::transfer(&self.built_in(), asked);
            explained(found.to_json(), &why)
        })
    }

    /// `checkPasskey()`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn check_passkey(&self, realm: &str, asked: &Value) -> Value {
        let question = person_question(asked, "passkeyQuestion");
        let code = codes::STS_XACML_0052;
        let said = self.put(realm, code, "a passkey", question);
        let none = "The embedded PEP answered no passkey verdict.";
        verdict_of(said, "passkey", none).unwrap_or_else(|why| {
            let found = verdicts::passkey(&self.built_in(), asked);
            explained(found.to_json(), &why)
        })
    }

    /// `checkScopes()`: `{ verdicts, why, policy }`.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn check_scopes(&self, realm: &str, asked: &Value) -> Value {
        let facts = get(asked, "facts").and_then(Value::as_array);
        if facts.is_none_or(|facts| facts.is_empty()) {
            return json!({ "verdicts": [], "why": "" });
        }
        let of = |name: &str| text(get(asked, name));
        let subject = present(asked, "subject").cloned();
        let question = json!({
            "kind": js::text_or(get(asked, "action"), "issue-scope"),
            "application": of("application"),
            "subject": subject.unwrap_or_else(|| json!({})),
            "client": of("client"), "grantType": of("grantType"),
            "protocol": of("protocol"),
            "claims": null, "risk": null, "rolesWaived": true,
            "scopeQuestion": asked,
        });
        let code = codes::STS_XACML_0052;
        let why = match self.put(realm, code, "the scope", question) {
            Ok(answer) => match answer.detail.get("scopes") {
                Some(Value::Array(rows)) => {
                    let policy = answer.policy.unwrap_or_default();
                    return json!({ "verdicts": rows, "why": "",
                                   "policy": policy });
                }
                _ => String::new(),
            },
            Err(why) => why,
        };
        let why = if why.is_empty() {
            "The embedded PEP answered no verdicts.".to_string()
        } else {
            why
        };
        let found = verdicts::scopes(&self.built_in(), asked);
        let rows: Vec<Value> =
            found.iter().map(ScopeVerdict::to_json).collect();
        json!({ "verdicts": rows, "why": why, "policy": "built-in" })
    }
}

impl IssuanceGate {
    /// `checkGnapRights()`: `{ verdicts, why, policy }`, a verdict for each
    /// right of the question.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub fn check_gnap_rights(&self, realm: &str, asked: &Value) -> Value {
        let rights = get(asked, "rights").and_then(Value::as_array);
        if rights.is_none_or(|rights| rights.is_empty()) {
            return json!({ "verdicts": [], "why": "" });
        }
        let subject = present(asked, "subject").cloned();
        let question = json!({
            "kind": "issue-gnap-right", "application": "",
            "subject": subject.unwrap_or_else(|| json!({})),
            "protocol": js::text_or(get(asked, "protocol"), "GNAP"),
            "claims": null, "risk": null, "rolesWaived": true,
            "gnapRightQuestion": asked,
        });
        let code = codes::STS_XACML_0052;
        let why = match self.put(realm, code, "the GNAP right", question) {
            Ok(answer) => match answer.detail.get("gnapRights") {
                Some(Value::Array(rows)) => {
                    let policy = answer.policy.unwrap_or_default();
                    return json!({ "verdicts": rows, "why": "",
                                   "policy": policy });
                }
                _ => "The embedded PEP answered no verdicts.".to_string(),
            },
            Err(why) => why,
        };
        let found = verdicts::gnap_rights(&self.built_in(), asked);
        let rows: Vec<Value> =
            found.iter().map(GnapRightVerdict::to_json).collect();
        json!({ "verdicts": rows, "why": why, "policy": "built-in" })
    }
}

/// The question a transfer and a passkey are put as.
fn person_question(asked: &Value, member: &str) -> Value {
    let mut question = json!({
        "kind": part(asked, "action"), "application": "",
        "subject": { "kind": "user", "name": text(get(asked, "subject")),
                     "authenticated": true },
        "claims": null, "risk": null, "rolesWaived": true,
    });
    question[member] = asked.clone();
    question
}

/// The verdict an answer carries, with why; or why there is none.
fn verdict_of(
    said: Result<Answer, String>,
    member: &str,
    none: &str,
) -> Result<Value, String> {
    let answer = match said {
        Ok(answer) => answer,
        Err(why) if why.is_empty() => return Err(none.to_string()),
        Err(why) => return Err(why),
    };
    match answer.detail.get(member) {
        Some(found) if truthy(get(found, "verdict")) => {
            Ok(explained(found.clone(), &answer.why.text()))
        }
        _ => Err(none.to_string()),
    }
}

/// `Object.assign({ why }, verdict)`.
fn explained(mut verdict: Value, why: &str) -> Value {
    if let Some(verdict) = verdict.as_object_mut() {
        verdict
            .entry("why".to_string())
            .or_insert_with(|| json!(why));
    }
    verdict
}
