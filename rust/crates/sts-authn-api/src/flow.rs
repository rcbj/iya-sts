// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SIGN-IN SCREEN'S VIEWS AND ACTS: what `authn/authn.ts` answers
//! `/authn-api` with (`screenView()`, `screenAct()`,
//! `finishPasswordSignIn()`, `mfaView()`, `mfaTotpAct()`,
//! `mfaBackupCodeAct()`, `mfaPasswordAct()`, `mfaStartOver()`, the forced
//! password change), over the session core and the credentials.
//!
//! **THE LOGIC IS NODE'S, BRANCH FOR BRANCH**, and each function names the
//! one it ports. A credential is EVIDENCE on an authentication event and the
//! session is THE identity (`authn/CLAUDE.md`): every act that finishes a
//! sign-in ends in [`Sessions::start_session`] with the evidence the door
//! verified (`sts_credentials::evidence::Evidence`), and the answer that
//! carries the `sts_session` cookie is the one naming where to go next.
//!
//! **WHAT IS ANSWERED HERE AND WHAT IS NOT YET** (the report says why):
//! the screen, Cancel, Continue without signing in, the password, the
//! second-factor step a password leads to (its view and the code, recovery
//! code and password-factor acts), Start over, and the forced password
//! change. A sign-in that the act would send to a step whose page is not
//! yet ported here — a passkey ceremony, the set-up step, an emailed code
//! — is still sent there exactly as Node sends it (the step minted, the
//! answer naming it); the step's own operations answer
//! [`Outcome::Unported`] until their slice lands.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_authn::ports::{Request, Response};
use sts_authn::Sessions;
use sts_core::errors::{codes, ErrorCode};
use sts_core::sentence::Sentence;
use sts_credentials::credentials::{Credentials, VerifyOptions};
use sts_credentials::evidence::Evidence;
use sts_credentials::limits::{Limit, RateLimiter};
use sts_credentials::webauthn::ceremonies::Ceremonies;
use sts_credentials::webauthn::enrolment::KeyDoors;
use sts_credentials::webauthn::policy::WebauthnPolicy;
use sts_credentials::webauthn::trust::Metadata;
use sts_credentials::Verdict;
use sts_threads::crypto::{CryptoPool, PoolError};

use narrowing::Demand;

use crate::pending::PendingStores;
use crate::ports::{OnConnection, SignInFacts, SignInSources, SourceRefusal};

mod after_first;
mod after_partner;
mod certificate;
mod narrowing;
mod partners;
mod passkeys;
mod recovery_enrolment;
pub mod roles;
pub mod wallet;
pub use after_partner::AfterPartner;
pub use passkeys::POST_LOGIN_PATH;

/// The screen.
pub const LOGIN_PATH: &str = "/authn/login";
/// The one-time code's page.
pub const TOTP_PATH: &str = "/authn/totp";
/// The passkey's page.
pub const WEBAUTHN_PATH: &str = "/authn/webauthn";
/// The set-up step's page.
pub const MFA_SETUP_PATH: &str = "/authn/mfa-setup";
/// The forced password change's page.
pub const PASSWORD_CHANGE_PATH: &str = "/authn/password-change";
/// The emailed code's page.
pub const EMAIL_CODE_PATH: &str = "/authn/email-code";
/// The emailed link's page.
pub const EMAIL_LINK_PATH: &str = "/authn/email-link";
/// The page a password is asked for on as the second factor.
const PASSWORD_FACTOR_PATH: &str = "/authn/password-factor";
/// The stable name an unauthenticated session is given (`ANONYMOUS_USERNAME`).
pub const ANONYMOUS_USERNAME: &str = "anonymous";

const AUTHN_TTL_MS: f64 = 10.0 * 60.0 * 1000.0;
const MFA_TTL_MS: f64 = 5.0 * 60.0 * 1000.0;
const RESERVED_REFUSAL: &str = "invalid";
/// `refusals.authn.codeNotAfterPasskey`.
const CODE_NOT_AFTER_PASSKEY: &str = "A code cannot be used in place of a \
    passkey. Start over and sign in with your password.";

/// The request as the screen's logic reads it.
#[derive(Debug, Clone, Default)]
pub struct Call {
    /// What the session core reads: the cookie, the agent, the address.
    pub request: Request,
    /// `baseUrlOf(req)`: the realm's base.
    pub base: String,
    /// `realms.currentPrefix()`.
    pub prefix: String,
    /// The client certificate of its connection, where one verified.
    pub certificate: Option<OnConnection>,
}

/// An answer: the status, the JSON, the cookies set on it, and the code
/// recorded (never sent).
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: Json,
    pub cookies: Vec<String>,
    pub headers: Vec<(String, String)>,
    pub code: Option<ErrorCode>,
    /// The transaction registry's refusal of a marked operation, which is
    /// held to the refusal every operation declares (#2491).
    pub registry: bool,
    /// The session this answer started, whose sources are read before it is
    /// sent ([`SignIn::read_sources`]).
    pub started: Option<Box<StartedHere>>,
}

/// A session an answer started, and the step it was started for.
#[derive(Debug, Clone, PartialEq)]
pub struct StartedHere {
    pub id: String,
    pub username: String,
    pub record: Json,
}

impl StartedHere {
    /// `res.locals.stsStartedSession`; nothing for a session started with
    /// no name.
    // Hot path (each sign-in): no span.
    pub fn of(response: &Response, record: &Json) -> Option<StartedHere> {
        let started = response.locals.get("stsStartedSession")?;
        let username = text(started.get("username"));
        (!username.is_empty()).then(|| StartedHere {
            id: text(started.get("id")),
            username,
            record: record.clone(),
        })
    }
}

impl Answer {
    /// `answerJson(res, status, body)`.
    #[tracing::instrument(level = "trace", skip(body))]
    pub fn json(status: u16, body: Json) -> Answer {
        Answer {
            status,
            body,
            cookies: Vec::new(),
            headers: Vec::new(),
            code: None,
            registry: false,
            started: None,
        }
    }

    /// `errorCodes.mark(res, code)`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn marked(mut self, code: ErrorCode) -> Answer {
        self.code = Some(code);
        self
    }
}

/// What a door answered: an answer, or that its logic is not ported here.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Answered(Answer),
    Unported(&'static str),
}

/// The screen's fields, as `AuthnApi.act()` hands them to `screenAct()`.
#[derive(Debug, Clone, Default)]
pub struct Fields {
    pub action: String,
    pub username: String,
    pub password: String,
    pub use_webauthn: String,
    pub webauthn_only: String,
    pub remember_browser: String,
    /// `choose_roles`: whether to be asked which dynamic roles to use.
    pub choose_roles: String,
    pub device_fp: String,
    /// `passkey_credential`: the ceremony's JSON (#474).
    pub passkey_credential: String,
}

fn text(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s.clone(),
        Some(Json::Bool(b)) => b.to_string(),
        Some(Json::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

fn truthy(v: Option<&Json>) -> bool {
    match v {
        None | Some(Json::Null) => false,
        Some(Json::Bool(b)) => *b,
        Some(Json::String(s)) => !s.is_empty(),
        Some(Json::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(_) => true,
    }
}

// A hot path: read for every member of every answer.
pub(crate) fn number(v: Option<&Json>) -> f64 {
    match v {
        Some(Json::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Json::String(s)) => s.trim().parse().unwrap_or(f64::NAN),
        _ => f64::NAN,
    }
}

// A hot path: as the one above.
pub(crate) fn num(n: f64) -> Json {
    if n.fract() == 0.0 && n.abs() < 9.0e15 {
        json!(n as i64)
    } else {
        json!(n)
    }
}

/// `encodeURIComponent()`.
fn encode_component(s: &str) -> String {
    sts_credentials::totp::encode_uri_component(s)
}

/// `MfaMechanisms.allowsStepFactor()`: whether an application's list (#475)
/// has a step's factor; an empty one has every factor.
// A read of a list: a hot path.
fn allows_step_factor(allowed: &[String], factor: &str) -> bool {
    let has = |id: &str| allowed.iter().any(|a| a == id);
    allowed.is_empty()
        || match factor {
            "webauthn" => has("securityKey"),
            "backup" => has("recoveryCode"),
            // One step for three kinds: asked for where any is listed. The
            // kind that answered is the event's, and the issuance policy
            // holds that to the list.
            "totp" => ["totp", "hotp", "yubico-otp"].into_iter().any(has),
            other => has(other),
        }
}

/// The sign-in surface's logic.
pub struct SignIn {
    pub stores: PendingStores,
    pub sessions: Arc<Sessions>,
    pub credentials: Arc<Credentials>,
    /// Where a password or a recovery code is hashed: never on the thread
    /// that serves the request.
    pub crypto: Arc<CryptoPool>,
    pub limits: Arc<RateLimiter>,
    pub facts: Arc<dyn SignInFacts>,
    /// The passkey doors of `common/credentials.ts`.
    pub keys: Arc<KeyDoors>,
    /// `authn/webauthn_policy.ts` and the passkey profile's questions.
    pub webauthn: Arc<WebauthnPolicy>,
    /// `authn/webauthn_ceremonies.ts`.
    pub ceremonies: Arc<Ceremonies>,
    /// The FIDO metadata the attestation rules at sign-in look up.
    pub metadata: Arc<dyn Metadata>,
    /// Who is asked for what after signing in (#1096).
    pub post_login: Arc<crate::post_login::PostLoginRegister>,
    /// The partners people sign in through, filled by their family.
    pub homes: Arc<sts_authn::home_realms::HomeRealmsSlot>,
    /// The databases a sign-in reads the person from, filled by their
    /// family.
    pub sources: std::sync::OnceLock<Arc<dyn SignInSources>>,
}

/// The issuance policy's sentence, as the screen says it.
/// A credential that verified, and a sign-in the policy then refused.
fn policy_refused(which: &str, username: &str) -> Sentence {
    Sentence::say(
        &format!("refusals.authn.{which}"),
        &[("username", username.into())],
    )
}

/// What a first factor was assessed at, and what the policy made of it.
struct OnRisk {
    /// Null where nothing was assessed.
    assessment: Json,
    /// What the policy is told; `None` where nothing was assessed.
    facts: Option<Json>,
    decision: String,
    refused: bool,
    /// The factor the policy asks for on risk; '' for none.
    factor: String,
}

impl OnRisk {
    /// `amr` and `acr` are what the first factor claims.
    fn of(
        of: &SignIn,
        made: Option<Json>,
        amr: &[String],
        acr: &str,
    ) -> OnRisk {
        let assessment = made.unwrap_or(Json::Null);
        let facts = (!assessment.is_null()).then(|| {
            let risk = of.sessions.risk_of(&assessment);
            of.sessions.risk_facts(&risk, amr, acr)
        });
        OnRisk {
            assessment,
            facts,
            decision: "permit".to_string(),
            refused: false,
            factor: String::new(),
        }
    }

    /// `unproven`: nobody has authenticated yet and the answer would say
    /// that the name holds a passkey, so nothing is refused here; the
    /// session's start decides on the same assessment.
    fn decide(&mut self, gate: &Json, unproven: bool) {
        let risk = &gate["risk"];
        if !truthy(Some(risk)) {
            return;
        }
        let action = text(risk.get("action"));
        let observed = truthy(risk.get("observed"));
        let before = if observed { "observe:" } else { "" };
        self.decision = format!("{before}{action}");
        if gate["allowed"] != json!(true) && !observed && !unproven {
            self.refused = action == "refuse";
            if !self.refused {
                self.factor = text(risk.get("factor"));
            }
        }
    }

    fn settle(&self, of: &SignIn, gate: &Json, code: ErrorCode) {
        of.sessions.settle_risk(
            &self.assessment,
            &json!({ "decision": self.decision, "errorCode": code.as_str(),
                     "policy": gate.get("policy") }),
        );
    }
}

fn gate_sentence(gate: &Json) -> Sentence {
    Sentence::stored(
        text(gate.get("why")),
        gate.get("message").unwrap_or(&Json::Null),
    )
}

impl SignIn {
    // -------------------------------------------------------------------
    // The clocks.
    // -------------------------------------------------------------------

    /// `secondsSetting(key, fallbackMs)`.
    fn seconds_setting(&self, key: &str, fallback: f64) -> f64 {
        let n = number(Some(&self.facts.setting(key)));
        if n.is_finite() && n > 0.0 {
            n.floor() * 1000.0
        } else {
            fallback
        }
    }

    /// `pendingTtlMs()`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn pending_ttl_ms(&self) -> f64 {
        self.seconds_setting("authn.pendingTtlS", AUTHN_TTL_MS)
    }

    /// `mfaStepTtlMs()`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn mfa_step_ttl_ms(&self) -> f64 {
        self.seconds_setting("authn.mfaStepTtlS", MFA_TTL_MS)
    }

    fn now(&self) -> f64 {
        self.facts.now_ms()
    }

    /// `record.expires < Date.now()`: false for a missing or NaN expiry,
    /// as JavaScript's comparison is.
    fn expired(&self, record: &Json) -> bool {
        number(record.get("expires")) < self.now()
    }

    // -------------------------------------------------------------------
    // The registers.
    // -------------------------------------------------------------------

    /// `pendingFor(id)`: a sign-in anybody holding the id may continue —
    /// not expired (an expired one is dropped on the way past), not a
    /// restart-only record (#98 D9) and not a picker-only one (#561).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pending_for(&self, id: &str) -> Option<Json> {
        let record = self.stores.pending.get(id)?;
        if number(record.get("expires")) < self.now() {
            self.stores.pending.delete(&text(record.get("id")));
            return None;
        }
        if truthy(record.get("restartOnly"))
            || truthy(record.get("accountsOnly"))
        {
            return None;
        }
        Some(record)
    }

    /// `mfaStepFor(id, accepts)`: a live step; a post-login step only to
    /// its own page, the passkey page once Register made it that ceremony,
    /// and the acts that end any step (`any`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mfa_step_for(&self, id: &str, accepts: &str) -> Option<Json> {
        let step = self.stores.mfa.get(id)?;
        if number(step.get("expires")) < self.now() {
            self.stores.mfa.delete(id);
            return None;
        }
        // A role step likewise: only its own answer ends it, or a code
        // posted to its id would start the held session with no choice.
        if step["roles"].is_object() && accepts != "any" && accepts != "roles" {
            return None;
        }
        if truthy(step.get("postLogin"))
            && accepts != "any"
            && accepts != "post-login"
            && !(accepts == "webauthn"
                && text(step.get("factor")) == "webauthn")
        {
            return None;
        }
        Some(step)
    }

    /// `claimStepForBrowser(id, sessionId, kind)` (#1454): a step belongs
    /// to the first browser that asks about it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn claim_step_for_browser(
        &self,
        id: &str,
        sid: &str,
        kind: &str,
    ) -> bool {
        let store = match kind {
            "pending" => &self.stores.pending,
            "password-change" => &self.stores.password_change,
            _ => &self.stores.mfa,
        };
        let Some(mut step) = store.get(id) else {
            return true;
        };
        if sid.is_empty() {
            return !truthy(step.get("browserSession"));
        }
        if !truthy(step.get("browserSession")) {
            step["browserSession"] = json!(sid);
            store.set(id, step.clone());
        }
        text(step.get("browserSession")) == sid
    }

    /// `firstAmrOf(step)`.
    fn first_amr_of(step: &Json) -> Vec<String> {
        sts_credentials::evidence::first_amr_of(step)
    }

    // -------------------------------------------------------------------
    // The answers.
    // -------------------------------------------------------------------

    /// `locationOf(res, target)`: the address `res.location()` would have
    /// sent — the realm's prefix put on a root-relative target
    /// (`realms.href()`), then Express's `encodeurl`.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn location_of(&self, call: &Call, target: &str) -> String {
        let prefix = &call.prefix;
        let prefixed = if prefix.is_empty()
            || !target.starts_with('/')
            || target == prefix
            || target.starts_with(&format!("{}/", prefix))
        {
            target.to_string()
        } else {
            format!("{}{}", prefix, target)
        };
        sts_http::encode_url(&prefixed)
    }

    /// `stepAnswer(res, next, step, id, path, query)`, to the API.
    fn step_answer(
        &self,
        call: &Call,
        next: &str,
        step: &str,
        id: &str,
        path: &str,
        query: &str,
    ) -> Answer {
        let location = format!(
            "{}{}?{}={}",
            call.prefix,
            path,
            query,
            encode_component(id)
        );
        Answer::json(
            200,
            json!({ "ok": true, "next": next, "step": step, "id": id,
                    "location": self.location_of(call, &location) }),
        )
    }

    /// `stepRefused(res, why, status)`.
    fn step_refused(why: impl Into<Sentence>, status: u16) -> Answer {
        let mut body = json!({ "ok": false, "next": "refused" });
        Sentence::put(&[why.into()], &mut body);
        Answer::json(status, body)
    }

    /// `Authentication failed for {username}.`
    fn failed_for(username: &str) -> Sentence {
        Sentence::say(
            "refusals.authn.failedFor",
            &[("username", username.into())],
        )
    }

    /// The crypto threads did not do the work: a 503 the person may try
    /// again after, or a 500 where the work itself failed.
    fn not_checked(why: PoolError) -> Answer {
        let status = if why.is_refusal() { 503 } else { 500 };
        SignIn::step_refused(why.to_string(), status).marked(why.code())
    }

    /// `screenRefused(res, record, message, extra)`, to the API: the
    /// record put back while it has time left (the sentence on it only
    /// where the refusal came from a step, whose page goes to the screen),
    /// and the sentence answered.
    fn screen_refused(
        &self,
        call: &Call,
        record: &mut Json,
        message: impl Into<Sentence>,
        status: u16,
        from_step: bool,
        post_quantum_required: bool,
    ) -> Answer {
        let message = message.into();
        let id = text(record.get("id"));
        let live = !id.is_empty() && !self.expired(record);
        if live {
            let shown = if from_step { message.text() } else { "" };
            record["screenError"] = json!(shown);
            // Its key beside it: the record keeps a sentence's English.
            record["screenErrorMessage"] = if shown.is_empty() {
                Json::Null
            } else {
                message.message()
            };
            record["postQuantumRequired"] = json!(post_quantum_required);
            self.stores.pending.set(&id, record.clone());
        }
        let mut body = json!({ "ok": false, "next": "refused" });
        let said = if message.is_empty() {
            "Refused.".into()
        } else {
            message
        };
        Sentence::put(&[said], &mut body);
        if from_step && live {
            body["location"] = json!(self.location_of(
                call,
                &format!(
                    "{}{}?authn={}",
                    call.prefix,
                    LOGIN_PATH,
                    encode_component(&id)
                ),
            ));
        }
        Answer::json(status, body)
    }

    /// `noteRefusedAuthentication(pendingRecord, username, method, code,
    /// note)` (#954).
    fn note_refused(
        &self,
        pending: &Json,
        username: &str,
        method: &str,
        code: ErrorCode,
        note: &str,
    ) {
        let authn = pending
            .get("authn")
            .filter(|a| a.is_object())
            .unwrap_or(pending);
        self.facts.note_refused(&json!({
            "presented": username,
            "protocol": text(authn.get("protocol")),
            "method": method,
            "application": text(authn.get("application")),
            "errorCode": code.as_str(),
            "note": note,
            "channel": "http" }));
    }

    /// `noteSecondFactorRefused(step, method)`: told to the person the
    /// first factor named. A passwordless step is a first factor, a decoy
    /// names nobody, and where no first factor was checked a refusal says
    /// nothing of who holds the person's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn note_second_factor_refused(&self, step: &Json, method: &str) {
        let username = text(step.get("username"));
        let is = |member: &str| truthy(step.get(member));
        if username.is_empty()
            || is("passwordless")
            || is("primary")
            || is("decoy")
            || !self.facts.predicate("verifiesCredentials")
        {
            return;
        }
        let first = SignIn::first_amr_of(step);
        let after_password = first.iter().any(|one| one == "pwd");
        self.facts
            .second_factor_refused(&username, method, after_password);
    }

    /// `returnToCaller(res, record, error, description)`: the 303 a form
    /// got, as the answer naming where to go. The attribute sources a
    /// sign-in reads (#94) are the caller's to wait for, once this has said
    /// what it would answer ([`SignIn::read_sources`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn return_to_caller(
        &self,
        call: &Call,
        record: &Json,
        error: Option<(&str, &str)>,
        started: Option<&Response>,
    ) -> Answer {
        let mut target = text(record.get("returnTo"));
        // THE FLOW RESUMES AS THE SESSION THIS SIGN-IN STARTED (#561): a
        // selection ticket, where the session joined an account set.
        if let (None, Some(response)) = (error, started) {
            target = self.sessions.ticketed_return(
                response,
                &text(record.get("id")),
                &target,
            );
        }
        if let Some((error, description)) = error {
            target = SignIn::refused_target(&target, error, description);
        }
        Answer::json(
            200,
            json!({ "ok": true, "next": "redirect",
                    "location": self.location_of(call, &target) }),
        )
    }

    /// Where a caller is sent back to with why nobody signed in.
    #[tracing::instrument(level = "debug", skip(target))]
    pub fn refused_target(
        target: &str,
        error: &str,
        description: &str,
    ) -> String {
        format!(
            "{target}{}authn_error={}&authn_error_description={}",
            if target.contains('?') { '&' } else { '?' },
            encode_component(error),
            encode_component(description)
        )
    }

    /// `afterSignIn()`: reads the person of a session just started from the
    /// databases that say so. An `Err` where the sign-in is refused over
    /// one, and then the session has been ended.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn read_sources(
        &self,
        started: &StartedHere,
        request: &Request,
    ) -> Result<(), SourceRefusal> {
        let Some(sources) = self.sources.get() else {
            return self.refused_unread(&started.id, request);
        };
        let read = sources.at_sign_in(&started.username, &request.address);
        let read = read.await;
        if read.is_err() {
            self.end_unread(&started.id, request);
        }
        read
    }

    /// The same for a caller on a thread of the blocking pool.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read_sources_here(
        &self,
        rt: &tokio::runtime::Handle,
        started: &StartedHere,
        request: &Request,
    ) -> Result<(), SourceRefusal> {
        let Some(sources) = self.sources.get() else {
            return self.refused_unread(&started.id, request);
        };
        let read = sources.at_sign_in_here(rt, &started.username);
        if read.is_err() {
            self.end_unread(&started.id, request);
        }
        read
    }

    /// The sign-in where nothing here reads the sources: whether one of them
    /// says `refuse` is not known, so it is refused.
    fn refused_unread(
        &self,
        id: &str,
        request: &Request,
    ) -> Result<(), SourceRefusal> {
        self.end_unread(id, request);
        Err(SourceRefusal {
            code: codes::STS_ATTR_0012,
            why: "The attribute sources could not be read.".to_string(),
        })
    }

    fn end_unread(&self, id: &str, request: &Request) {
        let via = "an attribute source at sign-in";
        let ended =
            self.sessions
                .drop_session(id, via, true, Some(request), "policy");
        if ended.is_none() {
            tracing::debug!("the session had ended already");
        }
    }

    // -------------------------------------------------------------------
    // The screen's view.
    // -------------------------------------------------------------------

    /// `screenProblem(record)`: the configuration's problems the screen
    /// shows, each once.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn screen_problem(record: &Json) -> String {
        let mut seen: Vec<String> = Vec::new();
        let mut all = vec![record.get("mechanismProblem").cloned()];
        if let Some(problems) = record
            .get("federation")
            .and_then(|f| f.get("problems"))
            .and_then(Json::as_array)
        {
            all.extend(problems.iter().cloned().map(Some));
        }
        for one in all.into_iter().flatten() {
            let t = text(Some(&one));
            if truthy(Some(&one)) && !seen.contains(&t) {
                seen.push(t);
            }
        }
        seen.join(" ")
    }

    fn offers(restricted: &[String], id: &str) -> bool {
        restricted.is_empty() || restricted.iter().any(|r| r == id)
    }

    /// `screenView(req, record, problem)`: every decision the screen's
    /// markup was drawn under, as facts. The
    /// Kerberos door, the wallet, a passkey with no username, the
    /// certificate on the connection and the post-quantum panel are the
    /// slices' that port those doors; until then each is answered as Node
    /// answers it with that door not configured (null, or `false`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn screen_view(
        &self,
        call: &Call,
        record: &Json,
        problem: &str,
    ) -> Json {
        // The profile the application names, where no act has chosen one for a
        // person: the screen offers what its rules say.
        if !self.webauthn.has_selection() {
            self.webauthn.select("", &text(record.get("application")));
        }
        let key_policy = self.facts.key_policy();
        let locked = text(record.get("lockedUsername"));
        let restricted: Vec<String> = record
            .get("allowedMechanisms")
            .and_then(Json::as_array)
            .map(|l| l.iter().map(|v| text(Some(v))).collect())
            .unwrap_or_default();
        let screen_offered = SignIn::offers(&restricted, "password")
            || SignIn::offers(&restricted, "password-mfa")
            || SignIn::offers(&restricted, "webauthn");
        let password_first = self.facts.authn_allows("password", "primary")
            && (SignIn::offers(&restricted, "password")
                || SignIn::offers(&restricted, "password-mfa"));
        let email = if !locked.is_empty()
            || truthy(record.get("forceKey"))
            || truthy(record.get("forcePasswordless"))
            || !restricted.is_empty()
        {
            json!({ "code": false, "link": false })
        } else {
            json!({ "code": self.facts.authn_active("emailCode", "primary"),
                    "link": self.facts.authn_active("emailLink", "primary") })
        };
        let error = [problem.to_string(), text(record.get("screenError"))]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        // The same as an answer carries them, where the record kept the
        // message.
        let left = Sentence::stored(
            text(record.get("screenError")),
            record.get("screenErrorMessage").unwrap_or(&Json::Null),
        );
        let refusal = if left.is_empty() || left.message().is_null() {
            Json::Null
        } else {
            let mut said = json!({});
            let problem =
                (!problem.is_empty()).then(|| Sentence::plain(problem));
            let all: Vec<Sentence> =
                problem.into_iter().chain([left]).collect();
            Sentence::put(&all, &mut said);
            said
        };
        let remember = self.facts.remembers_browsers() && locked.is_empty();
        let anonymous =
            truthy(Some(&self.facts.setting("authn.unauthenticatedSessions")))
                && locked.is_empty()
                && restricted.is_empty();
        // `passkeyOffered(record)` and `usernamelessRequired(record)`.
        let passkey = screen_offered && self.passkey_offered(record).ok();
        let usernameless = passkey && self.usernameless_required(record);
        let force_key = truthy(record.get("forceKey"));
        let force_mfa = truthy(record.get("forceMfa"));
        let id = text(record.get("id"));
        let on = |key: &str| truthy(Some(&self.facts.setting(key)));
        // `kerberosOption(record)`.
        let kerberos = if !on("krb5.spnegoAuthentication")
            || !on("krb5.spnegoLoginButton")
        {
            Json::Null
        } else if force_key && !force_mfa {
            json!({ "state": "withheld-key", "href": "" })
        } else if force_mfa {
            json!({ "state": "withheld-mfa", "href": "" })
        } else {
            let at = if self.facts.predicate("hidesStepIds") {
                String::new()
            } else {
                format!("?authn={}", encode_component(&id))
            };
            json!({ "state": "offered", "href": format!("/authn/spnego{}", at) })
        };
        // `walletOption(record)`.
        let wallet = if !on("oid4vp.signIn") {
            Json::Null
        } else if force_key {
            json!({ "state": "withheld", "mfaNote": false, "href": "",
                    "siop": "" })
        } else {
            let href = format!("/authn/wallet?authn={}", encode_component(&id));
            let siop = if on("oid4vp.signInSelfIssued") {
                format!("{}&siop=1", href)
            } else {
                String::new()
            };
            json!({ "state": "offered", "mfaNote": force_mfa, "href": href,
                    "siop": siop })
        };
        let partners_offered =
            locked.is_empty() && SignIn::offers(&restricted, "federation");
        let kerberos_offered =
            locked.is_empty() && SignIn::offers(&restricted, "spnego");
        let wallet_offered =
            locked.is_empty() && SignIn::offers(&restricted, "wallet");
        json!({
            "id": text(record.get("id")),
            "base": call.base,
            "protocol": text(record.get("protocol")),
            "application": text(record.get("application")),
            "error": error,
            "refusal": refusal,
            "locked": locked,
            "hint": text(record.get("hint")),
            "screen": screen_offered,
            "password": password_first,
            "keys": { "enabled": truthy(key_policy.get("enabled")),
                      "mfaAllowed": truthy(key_policy.get("mfaAllowed")),
                      "primaryAllowed": truthy(key_policy.get("primaryAllowed")) },
            "demands": { "mfa": truthy(record.get("forceMfa")),
                         "key": truthy(record.get("forceKey")),
                         "passwordless": truthy(record.get("forcePasswordless")),
                         "via": text(record.get("mechanismVia")) },
            "remember": remember,
            "chooseRoles": locked.is_empty() && self.facts.roles()
                .role_box_offered(&text(record.get("application"))),
            "anonymous": anonymous,
            "passkey": passkey,
            "usernameless": usernameless,
            "email": email,
            "clientDisplay": self.facts.client_display(&text(record.get("application"))),
            "reauthentication": text(record.get("reauthentication")),
            "certificate": if screen_offered && !usernameless {
                self.certificate_option(call, record)
            } else { Json::Null },
            "postQuantumRequired": if truthy(record.get("postQuantumRequired")) {
                self.post_quantum_help() } else { Json::Null },
            "forgot": if locked.is_empty() && self.facts.offers_password_reset() {
                "/portal/forgot-password" } else { "" },
            "partners": if partners_offered {
                self.partners_offered(record)
            } else { Json::Null },
            "kerberos": if kerberos_offered { kerberos } else { Json::Null },
            "wallet": if wallet_offered { wallet } else { Json::Null },
            "verifiesCredentials": self.facts.predicate("verifiesCredentials"),
            "fingerprint": self.facts.fingerprinting(),
            "details": partners::details_of(record),
        })
    }

    // -------------------------------------------------------------------
    // The credential facts a step is decided from.
    // -------------------------------------------------------------------

    /// `mechanismsFor(username)`'s members the screen reads: the keys and
    /// their uses (`keyUses()`), the one-time codes of each kind, the
    /// recovery codes, `mfaRequired` and `secondFactor`. The emailed
    /// factor (#64) is held by nobody until its slice lands — it is off
    /// unless the authentication policy allows it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn mechanisms_for(&self, username: &str) -> Json {
        let name = username.trim();
        let keys = self.credentials.keys_of(name);
        let held = keys.len();
        let primary =
            if held > 0 && self.facts.key_use_allowed("primary").is_ok() {
                held
            } else {
                0
            };
        let mfa = if held > 0 && self.facts.key_use_allowed("mfa").is_ok() {
            held
        } else {
            0
        };
        let backup = self.credentials.backup_code_status(name);
        let codes = self.credentials.one_time_code_mechanisms(name);
        let one_time_code = truthy(codes.get("oneTimeCode"));
        let mut out = json!({
            "username": name,
            "primaryKeys": held_count(primary),
            "mfaKeys": held_count(mfa),
            "backupCodes": backup,
            "mfaRequired": mfa > 0 || one_time_code,
            // `totp` is the one-time code STEP, whichever kind answers it.
            "secondFactor": if mfa > 0 { "webauthn" }
                            else if one_time_code { "totp" } else { "" },
            "mailFactor": { "held": "" },
        });
        if let (Some(o), Json::Object(codes)) = (out.as_object_mut(), codes) {
            o.extend(codes);
        }
        out
    }

    // -------------------------------------------------------------------
    // The screen's acts.
    // -------------------------------------------------------------------

    /// `screenAct(req, res, record, body)`.
    #[tracing::instrument(level = "debug", skip_all, fields(action = %fields.action))]
    pub async fn screen_act(
        &self,
        call: &Call,
        mut record: Json,
        fields: &Fields,
    ) -> Outcome {
        let id = text(record.get("id"));
        if let Some(r) = record.as_object_mut() {
            r.remove("screenError");
            r.remove("screenErrorMessage");
            r.remove("postQuantumRequired");
        }
        let action = fields.action.as_str();
        if action == "cancel" {
            self.stores.pending.delete(&id);
            return Outcome::Answered(
                self.return_to_caller(
                    call,
                    &record,
                    Some((
                        "access_denied",
                        "The user cancelled at the sign-in screen.",
                    )),
                    None,
                )
                .marked(codes::STS_AUTHN_0004),
            );
        }
        let locked = text(record.get("lockedUsername"));
        if action == "anonymous"
            && locked.is_empty()
            && truthy(Some(
                &self.facts.setting("authn.unauthenticatedSessions"),
            ))
        {
            let application = text(record.get("application"));
            let gate = self.facts.gate_session(
                &application,
                ANONYMOUS_USERNAME,
                false,
                None,
            );
            if gate.get("allowed") != Some(&Json::Bool(true)) {
                tracing::info!(
                    "authn: the issuance policy refused an unauthenticated \
                     session at \"{}\". {}",
                    application,
                    text(gate.get("why"))
                );
                return Outcome::Answered(
                    self.screen_refused(
                        call,
                        &mut record,
                        gate_sentence(&gate),
                        400,
                        false,
                        false,
                    )
                    .marked(codes::STS_AUTHN_0005),
                );
            }
            self.stores.pending.delete(&id);
            let mut said = Map::new();
            said.insert("authenticated".into(), json!(false));
            said.insert("gated".into(), json!(true));
            said.insert("application".into(), json!(application));
            let mut response = Response::default();
            let started = self.sessions.start_session(
                &mut response,
                ANONYMOUS_USERNAME,
                &[],
                "0",
                &text(record.get("protocol")),
                &mut said,
                Some(&call.request),
            );
            return Outcome::Answered(self.after_session(
                call,
                &mut record,
                ANONYMOUS_USERNAME,
                started,
                &said,
                response,
                false,
            ));
        }
        record["rememberBrowser"] = json!(fields.remember_browser == "1");
        // Carried the same way, so that whichever step finishes the sign-in
        // knows whether to ask.
        record["chooseRoles"] = json!(fields.choose_roles == "1");
        match action {
            "certificate" => {
                return Outcome::Answered(
                    self.certificate_sign_in(call, record).await,
                )
            }
            "passkey" => {
                return Outcome::Answered(
                    Box::pin(self.passkey_sign_in(
                        call,
                        record,
                        &fields.passkey_credential,
                    ))
                    .await,
                )
            }
            "email-code" | "email-link" => {
                return Outcome::Unported("signInByEmail")
            }
            _ => {}
        }
        if self.usernameless_required(&record) {
            tracing::info!(
                "authn: a sign-in naming a person was refused: the passkey \
                 policy requires a passkey sign-in with no username for \
                 \"{}\".",
                text(record.get("application"))
            );
            return Outcome::Answered(
                self.screen_refused(
                    call,
                    &mut record,
                    "This application signs in with a passkey and no \
                     username. Use Sign in with a passkey.",
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0333),
            );
        }
        let username = if locked.is_empty() {
            fields.username.trim().to_string()
        } else {
            locked.clone()
        };
        if username.is_empty() {
            return Outcome::Answered(
                self.screen_refused(
                    call,
                    &mut record,
                    "Enter a username. It does not have to exist — it is the \
                     identity the issued tokens will describe.",
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0006),
            );
        }
        if locked.is_empty() && is_lane_name(&username) {
            tracing::info!(
                "authn: a sign-in naming \"{}\" was refused: that is a \
                 passkey's name in a credential manager, not a username.",
                username
            );
            return Outcome::Answered(
                self.screen_refused(
                    call,
                    &mut record,
                    "That is the name your password manager shows for a \
                     post-quantum passkey, not a username. Type your \
                     username without the part after the \"+\".",
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0354),
            );
        }
        let passwordless = truthy(record.get("forcePasswordless"))
            || fields.webauthn_only == "1";
        let second_factor = !passwordless
            && (truthy(record.get("forceMfa"))
                || truthy(record.get("forceKey"))
                || fields.use_webauthn == "1");
        if passwordless && !locked.is_empty() {
            return Outcome::Answered(
                self.screen_refused(
                    call,
                    &mut record,
                    "Linking an account signs in with its password — and its \
                     second factor, where it has one — so a security key on \
                     its own is not offered here.",
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0212),
            );
        }
        if passwordless || second_factor {
            if let Err((why, code)) = self
                .facts
                .key_use_allowed(if passwordless { "primary" } else { "mfa" })
            {
                tracing::info!(
                    "authn: a security-key sign-in was asked for as a {} \
                     credential and this realm does not allow it. {}",
                    if passwordless {
                        "primary"
                    } else {
                        "second-factor"
                    },
                    why
                );
                return Outcome::Answered(
                    self.screen_refused(
                        call,
                        &mut record,
                        &why,
                        400,
                        false,
                        false,
                    )
                    .marked(code),
                );
            }
        }
        if passwordless && truthy(record.get("forceMfa")) {
            return Outcome::Answered(
                self.screen_refused(
                    call,
                    &mut record,
                    "This request asked for a second factor, so a passkey on \
                     its own cannot answer it — one factor is one factor. \
                     Sign in with a password and the passkey together.",
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0007),
            );
        }
        // A SECOND FACTOR REQUIRED OF THE WHOLE REALM IS SAID TO EVERY NAME,
        // BEFORE WHO HOLDS WHAT IS READ (#2136). It is product's default,
        // and asked only in `finish_password_sign_in()`, after the decoy, it
        // refused a holder and gave everybody else a ceremony, so the answer
        // still named the holders. What is required of one ACCOUNT is asked
        // there still, as Node asks it.
        if passwordless
            && self.facts.predicate("hidesPasskeyHolders")
            && truthy(
                self.credentials
                    .mfa_requirement_for(&username)
                    .get("byRealm"),
            )
        {
            return Outcome::Answered(self.passkey_alone_refused(
                call,
                &mut record,
                false,
            ));
        }
        if passwordless
            && !self.facts.predicate("enrolsKeysOnFirstUse")
            && number(self.mechanisms_for(&username).get("primaryKeys")) < 1.0
        {
            // AND WITHOUT SAYING SO (#2136, ASVS 5.0.0 6.3.8): a refusal
            // here told a stranger which names sign in with a passkey.
            tracing::info!(
                "{}authn: product mode, so a passwordless sign-in for \
                 \"{}\", who holds no passkey, is answered with a decoy \
                 assertion ceremony rather than an enrolment or a refusal \
                 that would say so.",
                sts_core::log::tag(codes::STS_AUTHN_0206),
                username
            );
            return Outcome::Answered(
                self.begin_decoy_passkey_step(call, &record, &username),
            );
        }
        if !passwordless && !self.facts.authn_allows("password", "primary") {
            tracing::info!(
                "authn: a password sign-in for \"{}\" was refused: this \
                 realm's authentication policy does not accept a password as \
                 a first factor.",
                username
            );
            self.note_refused(
                &record,
                &username,
                "password",
                codes::STS_AUTHN_0255,
                "password-not-a-first-factor",
            );
            return Outcome::Answered(
                self.screen_refused(
                    call,
                    &mut record,
                    "This realm does not accept a password as a first factor. \
                     Use one of the other ways of signing in below.",
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0255),
            );
        }
        let mut breached_at_sign_in = false;
        if !passwordless {
            let allowed = self
                .limits
                .attempt_shared(
                    "sign-in",
                    &call.request.address,
                    &username,
                    &Limit::from_json(&Json::Null),
                )
                .await;
            if !allowed.ok() {
                let kind = text(allowed.value.get("kind"));
                tracing::warn!(
                    "authn: too many sign-in attempts for \"{}\" ({} \
                     bucket). Refusing for {}s.",
                    username,
                    kind,
                    text(allowed.value.get("retryAfterS"))
                );
                self.note_refused(
                    &record,
                    &username,
                    "password",
                    codes::STS_AUTHN_0008,
                    if kind.is_empty() { "rate-limit" } else { &kind },
                );
                return Outcome::Answered(
                    self.screen_refused(
                        call,
                        &mut record,
                        text(allowed.value.get("detail")),
                        429,
                        false,
                        false,
                    )
                    .marked(codes::STS_AUTHN_0008),
                );
            }
            let delay = self.limits.wait_after_failures_ms(&username).await;
            if delay > 0.0 {
                tokio::time::sleep(std::time::Duration::from_millis(
                    delay as u64,
                ))
                .await;
            }
            let opts = VerifyOptions::from_json(&json!({
                "via": "the sign-in screen", "allowPasswordReset": true,
                "secondFactor": "asked-next" }));
            let credentials = self.credentials.clone();
            let (name, password) = (username.clone(), fields.password.clone());
            let verified = self
                .crypto
                .run(move || credentials.verify(&name, &password, &opts))
                .await;
            // Not checked is not wrong: nothing is counted against the
            // person, and the sign-in waits where it was.
            let credential = match verified {
                Ok(v) => v,
                Err(e) => return Outcome::Answered(SignIn::not_checked(e)),
            };
            if !credential.ok() {
                self.limits.note_failure(&username).await;
                tracing::info!(
                    "authn: the sign-in for \"{}\" was refused ({}): {}",
                    username,
                    credential.reason(),
                    text(credential.value.get("detail"))
                );
                let code = credential.code.unwrap_or(codes::STS_AUTHN_0054);
                let reason = credential.reason();
                self.note_refused(
                    &record,
                    &username,
                    "password",
                    code,
                    if reason.is_empty() { "refused" } else { reason },
                );
                return Outcome::Answered(
                    self.screen_refused(
                        call,
                        &mut record,
                        SignIn::failed_for(&username),
                        400,
                        false,
                        false,
                    )
                    .marked(code),
                );
            }
            self.limits
                .succeeded_shared("sign-in", &call.request.address, &username)
                .await;
            self.limits.forget_failures(&username).await;
            if self.facts.setting("risk.breachCheckAtSignIn")
                != Json::Bool(false)
                && self.facts.breached(&fields.password).await
            {
                breached_at_sign_in = true;
                self.breached_at_sign_in(&username);
                tracing::info!(
                    "authn: the password \"{}\" signed in with has appeared \
                     in a data breach; it must be changed before the sign-in \
                     finishes.",
                    username
                );
            }
        }
        if !passwordless
            && (breached_at_sign_in
                || self.credentials.password_reset_required(&username))
        {
            self.stores.pending.delete(&id);
            let change_id = self.facts.random_id(24);
            let notice = breached_at_sign_in.then(|| {
                Sentence::say("refusals.password.breachedAtSignIn", &[])
            });
            self.stores.password_change.set(
                &change_id,
                json!({ "authn": record, "username": username,
                        "secondFactor": second_factor,
                        "notice": notice.as_ref().map_or("", Sentence::text),
                        "noticeMessage": notice.as_ref()
                            .map_or(Json::Null, Sentence::message),
                        "expires": num(self.now() + self.mfa_step_ttl_ms()) }),
            );
            let now = self.now();
            self.stores
                .password_change
                .in_realm(&sts_core::realm::current_id())
                .retain(|_, v| {
                    let past = number(v.get("expires")) < now;
                    !past
                });
            tracing::info!(
                "authn: \"{}\" must change their password before this sign-in \
                 continues (pwdReset).",
                username
            );
            return Outcome::Answered(self.step_answer(
                call,
                "password-change",
                "password-change",
                &change_id,
                PASSWORD_CHANGE_PATH,
                "change",
            ));
        }
        Outcome::Answered(self.finish_password_sign_in(
            call,
            record,
            &username,
            passwordless,
            second_factor,
        ))
    }

    /// A second factor is required, and a security key on its own is one
    /// factor (STS-AUTHN-0171).
    fn passkey_alone_refused(
        &self,
        call: &Call,
        record: &mut Json,
        by_user: bool,
    ) -> Answer {
        self.screen_refused(
            call,
            record,
            format!(
                "A second factor is required {}, and a security key on its \
                 own is one factor. Sign in with your password; you will be \
                 asked for your second factor, or to set one up.",
                if by_user {
                    "for this account"
                } else {
                    "in this realm"
                }
            ),
            400,
            false,
            false,
        )
        .marked(codes::STS_AUTHN_0171)
    }

    /// `finishPasswordSignIn(req, res, base, record, username,
    /// passwordless, secondFactor)`: a first factor verified, so a session
    /// — or the second factor the person holds, or the set-up step a
    /// requirement asks for. The sign-in is assessed first (#62), and the
    /// policy told of it with the roles. The remembered browser (#265) is
    /// not in this runtime yet; with none Node takes the branches taken
    /// here.
    #[tracing::instrument(level = "debug", skip_all, fields(username))]
    pub fn finish_password_sign_in(
        &self,
        call: &Call,
        mut record: Json,
        username: &str,
        passwordless: bool,
        second_factor: bool,
    ) -> Answer {
        let id = text(record.get("id"));
        let application = text(record.get("application"));
        if self.credentials.account_disabled(username) {
            tracing::info!(
                "authn: a sign-in for \"{}\" was refused: the account is \
                 disabled.",
                username
            );
            return self
                .screen_refused(
                    call,
                    &mut record,
                    SignIn::failed_for(username),
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0201);
        }
        let mut detail = Map::new();
        detail.insert("application".into(), json!(application));
        let kind = if passwordless { "webauthn" } else { "password" };
        detail.insert("credential".into(), json!({ "kind": kind }));
        // A key may answer next, in either role, and prove the device.
        detail.insert("deviceAwaited".into(), json!(true));
        let assessment = self.sessions.assess_sign_in(
            &call.request,
            username,
            &text(record.get("protocol")),
            &detail,
        );
        let presented = if passwordless { "hwk" } else { "pwd" };
        let mut on_risk =
            OnRisk::of(self, assessment, &[presented.to_string()], "1");
        let gate = self.facts.gate_session(
            &application,
            username,
            true,
            on_risk.facts.as_ref(),
        );
        // BEFORE A KEY HAS ANSWERED NOBODY HAS AUTHENTICATED, and who holds
        // no passkey was given a ceremony: a refusal here would tell a
        // stranger that this name holds one, and which roles it has. The
        // session's start asks the policy again, once the key has answered.
        let unproven =
            passwordless && self.facts.predicate("hidesPasskeyHolders");
        on_risk.decide(&gate, unproven);
        if on_risk.refused {
            tracing::info!(
                "authn: the sign-in for \"{}\" was refused on risk.",
                username
            );
            on_risk.settle(self, &gate, codes::STS_RISK_0016);
            return self
                .screen_refused(
                    call,
                    &mut record,
                    policy_refused("policyRefusedPassword", username),
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_RISK_0016);
        }
        if on_risk.factor.is_empty()
            && gate.get("allowed") != Some(&Json::Bool(true))
            && (!unproven || truthy(gate.get("retiring")))
        {
            tracing::info!(
                "authn: the issuance policy refused a session for \"{}\" at \
                 \"{}\". {}",
                username,
                application,
                text(gate.get("why"))
            );
            let code = if truthy(gate.get("retiring")) {
                codes::STS_CORE_0121
            } else {
                codes::STS_AUTHN_0009
            };
            return self
                .screen_refused(
                    call,
                    &mut record,
                    gate_sentence(&gate),
                    400,
                    false,
                    false,
                )
                .marked(code);
        }
        let enrolled = self.mechanisms_for(username);
        let configured = if truthy(enrolled.get("mfaRequired")) {
            text(enrolled.get("secondFactor"))
        } else {
            String::new()
        };
        let mfa_keys = number(enrolled.get("mfaKeys"));
        // A STEP-UP ON RISK ASKS FOR A FACTOR THE PERSON HOLDS ALREADY, AND
        // NEVER ENROLS ONE: whoever knows the password, which is what the
        // risk suspects, would enrol their own.
        let key_on_risk = on_risk.factor == "security-key";
        let holds_code = truthy(enrolled.get("oneTimeCode"));
        if !on_risk.factor.is_empty()
            && !(mfa_keys > 0.0 || (holds_code && !key_on_risk))
        {
            tracing::info!(
                "authn: the issuance policy asks \"{}\" for a {} on risk, \
                 and they hold none; refused.",
                username,
                on_risk.factor
            );
            on_risk.settle(self, &gate, codes::STS_RISK_0018);
            return self
                .screen_refused(
                    call,
                    &mut record,
                    policy_refused("policyRefusedPassword", username),
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_RISK_0018);
        }
        let risk_choice = if on_risk.factor.is_empty() {
            String::new()
        } else {
            match text(enrolled.get("secondFactor")) {
                // An e-mail answers no risk.
                held if !held.is_empty() && !held.starts_with("email-") => held,
                _ if mfa_keys > 0.0 => "webauthn".to_string(),
                _ => "totp".to_string(),
            }
        };
        let force_key = truthy(record.get("forceKey"));
        if force_key
            && !passwordless
            && mfa_keys == 0.0
            && truthy(enrolled.get("mfaRequired"))
        {
            return self
                .screen_refused(
                    call,
                    &mut record,
                    "This request needs a passkey, and this account holds \
                     none. Add one at /portal/keys and sign in again.",
                    400,
                    false,
                    false,
                )
                .marked(codes::STS_AUTHN_0204);
        }
        let mut factor = if passwordless || force_key || key_on_risk {
            "webauthn".to_string()
        } else if !risk_choice.is_empty() {
            risk_choice
        } else if !configured.is_empty() {
            configured.clone()
        } else if second_factor {
            "webauthn".to_string()
        } else {
            String::new()
        };
        let mfa_allowed = self.facts.mfa_allowed_for(&application, username);
        // Never a passwordless sign-in's key, which is a first factor.
        let mut then_enrol = false;
        if !mfa_allowed.is_empty() && !factor.is_empty() && !passwordless {
            let demand = if force_key || key_on_risk {
                Demand::Key
            } else if !on_risk.factor.is_empty() {
                Demand::Any
            } else {
                Demand::Nothing
            };
            match self.narrow_second_factor(
                username,
                &mfa_allowed,
                &enrolled,
                &factor,
                demand,
            ) {
                Ok(narrowed) => {
                    factor = narrowed.factor;
                    then_enrol = narrowed.then_enrol;
                }
                Err((code, why)) => {
                    on_risk.settle(self, &gate, code);
                    return self
                        .screen_refused(
                            call,
                            &mut record,
                            why,
                            400,
                            false,
                            false,
                        )
                        .marked(code);
                }
            }
        }
        let requirement = self.credentials.mfa_requirement_for(username);
        if truthy(requirement.get("required")) && passwordless {
            let by_user = truthy(requirement.get("byUser"));
            return self.passkey_alone_refused(call, &mut record, by_user);
        }
        if truthy(requirement.get("required")) && factor.is_empty() {
            let offered = self.enrolment_offered_for(&mfa_allowed);
            if !offered.0 && !offered.1 && !mfa_allowed.is_empty() {
                tracing::info!(
                    "{}authn: a second factor is required of \"{}\", who \
                     holds none, and none of the ones \"{}\" allows ({}) can \
                     be set up at sign-in; refused.",
                    sts_core::log::tag(codes::STS_AUTHN_0306),
                    username,
                    application,
                    mfa_allowed.join(", ")
                );
                return self
                    .screen_refused(
                        call,
                        &mut record,
                        "A second factor is required, and none that this \
                         application accepts can be set up here. Ask an \
                         administrator.",
                        400,
                        false,
                        false,
                    )
                    .marked(codes::STS_AUTHN_0306);
            }
            if !offered.0 && !offered.1 {
                tracing::warn!(
                    "{}authn: a second factor is required of \"{}\", who \
                     holds none, and neither mechanism can be enrolled in \
                     this realm (the authentication policy on Directory > \
                     Policies, webauthn.enabled, webauthn.mfaAllowed). The \
                     sign-in is REFUSED rather than let through on one \
                     factor.",
                    sts_core::log::tag(codes::STS_AUTHN_0172),
                    username
                );
                return self
                    .screen_refused(
                        call,
                        &mut record,
                        "A second factor is required for this account and \
                         none can be set up here: authenticator apps and \
                         security keys are both switched off in this realm. \
                         Ask an administrator.",
                        400,
                        false,
                        false,
                    )
                    .marked(codes::STS_AUTHN_0172);
            }
            self.stores.pending.delete(&id);
            let setup_id = self.facts.random_id(24);
            let required_by = if truthy(requirement.get("byUser")) {
                "account"
            } else if truthy(requirement.get("byRealm")) {
                "realm"
            } else {
                "administrator"
            };
            self.stores.mfa.set(
                &setup_id,
                json!({ "authn": record, "username": username,
                        "challenge": self.facts.random_id(32),
                        "factor": "enrol", "alternate": "", "backup": false,
                        "passwordless": false, "requiredBy": required_by,
                        "mfaAllowed": mfa_allowed,
                        "risk": on_risk.assessment,
                        "expires": num(self.now() + self.mfa_step_ttl_ms()) }),
            );
            self.note_enrolment_at_risk(
                username,
                &on_risk.assessment,
                "required",
            );
            self.facts.audit(&json!({
                "action": "authn.mfa.enrolment.required", "outcome": "success",
                "actor": username, "target": username, "channel": "http",
                "protocol": record.get("protocol").cloned().unwrap_or(Json::Null),
                "summary": format!("{} holds no second factor and one is \
                    required; asked to set one up before signing in", username),
                "detail": { "requiredBy": required_by } }));
            tracing::info!(
                "authn: \"{}\" holds no second factor and one is required; \
                 asking them to set one up.",
                username
            );
            return self.step_answer(
                call,
                "mfa",
                "enrol",
                &setup_id,
                MFA_SETUP_PATH,
                "mfa",
            );
        }
        if truthy(requirement.get("offered"))
            && factor.is_empty()
            && !passwordless
        {
            let offered = self.enrolment_offered_for(&mfa_allowed);
            if offered.0 || offered.1 {
                self.stores.pending.delete(&id);
                let offer_id = self.facts.random_id(24);
                self.stores.mfa.set(
                    &offer_id,
                    json!({ "authn": record, "username": username,
                            "challenge": self.facts.random_id(32),
                            "factor": "enrol", "alternate": "", "backup": false,
                            "passwordless": false,
                            "requiredBy": "administrator", "optional": true,
                            "mfaAllowed": mfa_allowed,
                            "risk": on_risk.assessment,
                            "riskDecision": on_risk.decision,
                            "expires": num(self.now() + self.mfa_step_ttl_ms()) }),
                );
                self.note_enrolment_at_risk(
                    username,
                    &on_risk.assessment,
                    "offered",
                );
                self.facts.audit(&json!({
                    "action": "authn.mfa.enrolment.offered", "outcome": "success",
                    "actor": username, "target": username, "channel": "http",
                    "protocol": record.get("protocol").cloned().unwrap_or(Json::Null),
                    "summary": format!("{} holds an administrator role and \
                        no second factor; offered one before signing in", username),
                    "detail": { "requiredBy": "administrator" } }));
                return self.step_answer(
                    call,
                    "mfa",
                    "enrol",
                    &offer_id,
                    MFA_SETUP_PATH,
                    "mfa",
                );
            }
        }
        if !factor.is_empty() {
            self.stores.pending.delete(&id);
            let mfa_id = self.facts.random_id(24);
            // NO OTHER WAY ROUND ON A PASSWORDLESS STEP: a one-time code is
            // never a first factor, and a link drawn only for a person who
            // holds one says what they hold.
            let alternate = if force_key || passwordless || key_on_risk {
                ""
            } else if factor == "webauthn" && holds_code {
                "totp"
            } else if factor == "totp" && mfa_keys > 0.0 {
                "webauthn"
            } else {
                ""
            };
            let remaining = number(
                enrolled.get("backupCodes").and_then(|b| b.get("remaining")),
            );
            let backup = !force_key && !key_on_risk && remaining > 0.0;
            let mut step = json!({ "authn": record, "username": username,
                "challenge": self.facts.random_id(32),
                "factor": factor, "alternate": alternate,
                // The emailed factor is held by nobody here yet
                // (`mechanisms_for()`), so the step offers none.
                "email": "",
                "backup": backup, "passwordless": passwordless,
                "risk": on_risk.assessment,
                // A key demanded on risk: the answer to the step is held to
                // it (`keyDemandProblem()`).
                "riskKey": key_on_risk, "mfaAllowed": mfa_allowed,
                "thenEnrol": then_enrol,
                "expires": num(self.now() + self.mfa_step_ttl_ms()) });
            self.narrow_step(&mut step);
            if factor == "webauthn" {
                step["atSignIn"] = json!(true);
            }
            // THE RECOVERY CODE ON A PASSWORDLESS STEP (#2331): offered on
            // every such step alike, after the narrowing, which reads this
            // person's policies and codes and so would draw it for some
            // holders and not others.
            if passwordless {
                step["backup"] =
                    json!(self.credentials.backup_codes().offered());
            }
            self.stores.mfa.set(&mfa_id, step);
            let now = self.now();
            self.stores
                .mfa
                .in_realm(&sts_core::realm::current_id())
                .retain(|_, v| {
                    let past = number(v.get("expires")) < now;
                    !past
                });
            if factor == "totp" {
                return self.step_answer(
                    call, "mfa", "totp", &mfa_id, TOTP_PATH, "mfa",
                );
            }
            if factor == "email-code" || factor == "email-link" {
                return self.step_answer(
                    call,
                    "mfa",
                    &factor,
                    &mfa_id,
                    if factor == "email-code" {
                        EMAIL_CODE_PATH
                    } else {
                        EMAIL_LINK_PATH
                    },
                    "mfa",
                );
            }
            return self.step_answer(
                call,
                "mfa",
                "webauthn",
                &mfa_id,
                WEBAUTHN_PATH,
                "mfa",
            );
        }
        self.stores.pending.delete(&id);
        let mut said = Map::new();
        said.insert("postLoginHold".into(), json!(true));
        said.insert("gated".into(), json!(true));
        said.insert("application".into(), json!(application));
        said.insert("risk".into(), on_risk.assessment.clone());
        said.insert("riskDecision".into(), json!(on_risk.decision));
        let mut response = Response::default();
        let started = Evidence::password().start_session(
            &self.sessions,
            &mut response,
            username,
            &text(record.get("protocol")),
            &mut said,
            Some(&call.request),
        );
        self.after_session(
            call,
            &mut record,
            username,
            started,
            &said,
            response,
            false,
        )
    }

    /// `noteEnrolmentAtRisk()`: somebody with no second factor sets one up at
    /// a sign-in that is unusual. It goes on, or the console could be locked
    /// to everybody, and an operator is told.
    fn note_enrolment_at_risk(
        &self,
        username: &str,
        assessment: &Json,
        how: &str,
    ) {
        let level = text(assessment.get("level"));
        if level != "HIGH" && level != "MEDIUM" {
            return;
        }
        let summary = format!(
            "{username} was {how} a second factor to set up at a sign-in \
             whose risk is {level}"
        );
        self.facts.audit(&json!({
            "action": "authn.mfa.enrolment.at-risk", "outcome": "success",
            "errorCode": codes::STS_RISK_0039.as_str(), "actor": username,
            "target": username, "channel": "http", "summary": summary,
            "detail": { "level": level,
                        "assessment": text(assessment.get("id")) } }));
        tracing::warn!(
            "{}authn: {summary}. Whoever holds the password could enrol \
             their own.",
            sts_core::log::tag(codes::STS_RISK_0039)
        );
    }

    /// `enrolmentOfferedFor(allowed)`: `(totp, webauthn)`.
    fn enrolment_offered_for(&self, allowed: &[String]) -> (bool, bool) {
        let totp = self.credentials.totp().offered();
        let policy = self.facts.key_policy();
        let webauthn = truthy(policy.get("enabled"))
            && truthy(policy.get("enrolmentAllowed").or(Some(&json!(true))))
            && self.facts.key_use_allowed("mfa").is_ok();
        if allowed.is_empty() {
            return (totp, webauthn);
        }
        (
            totp && allowed.iter().any(|a| a == "totp"),
            webauthn && allowed.iter().any(|a| a == "securityKey"),
        )
    }

    /// `narrowStep(step)`: the alternates an application's second-factor
    /// list (#475) leaves out, taken off the step.
    fn narrow_step(&self, step: &mut Json) {
        self.close_self_service_recovery(step);
        let allowed: Vec<String> = step
            .get("mfaAllowed")
            .and_then(Json::as_array)
            .map(|l| l.iter().map(|v| text(Some(v))).collect())
            .unwrap_or_default();
        if allowed.is_empty() || truthy(step.get("thenEnrol")) {
            return;
        }
        let allows = |factor: &str| allows_step_factor(&allowed, factor);
        let alternate = text(step.get("alternate"));
        if !alternate.is_empty() && !allows(&alternate) {
            step["alternate"] = json!("");
        }
        if truthy(step.get("backup")) && !allows("backup") {
            step["backup"] = json!(false);
        }
        if truthy(step.get("passwordAlternate")) && !allows("password") {
            step["passwordAlternate"] = json!(false);
        }
    }

    /// `refusedSession()` and `afterBrowserSignIn()` together: a session
    /// started is answered by `returnToCaller()` with its cookie; a refused
    /// one draws the screen again with the refusal's sentence where it has
    /// one to give.
    #[allow(clippy::too_many_arguments)]
    fn after_session(
        &self,
        call: &Call,
        record: &mut Json,
        username: &str,
        started: Option<Json>,
        said: &Map<String, Json>,
        response: Response,
        from_step: bool,
    ) -> Answer {
        if started.is_some() {
            let mut answer =
                self.return_to_caller(call, record, None, Some(&response));
            answer.started = StartedHere::of(&response, record).map(Box::new);
            answer.cookies = response.cookies;
            return answer;
        }
        // AFTER AN ACCOUNT RECOVERY (#724): the registration of a passkey, in
        // place of the refusal, where one can be registered here.
        if let Some(mut answer) =
            self.recovery_enrolment(call, record, username, said)
        {
            answer.cookies.extend(response.cookies);
            return answer;
        }
        // A SESSION HELD FOR THE ROLE STEP (#1072): its step, or at once the
        // session with no dynamic role, in place of the refusal.
        if let Some(mut answer) = self.role_step(call, record, username, said) {
            answer.cookies.extend(response.cookies);
            return answer;
        }
        // A SESSION HELD FOR A POST-LOGIN ACTIVITY (#1096): its step, in
        // place of the refusal.
        if let Some(mut answer) =
            self.post_login_step(call, record, username, said)
        {
            answer.cookies = response.cookies;
            return answer;
        }
        let refused =
            said.get("refusedWith").and_then(Json::as_str).unwrap_or("");
        let code = if !refused.is_empty() {
            sts_core::errors::known(refused).unwrap_or(codes::STS_AUTHN_0010)
        } else if self.credentials.account_disabled(username) {
            codes::STS_AUTHN_0201
        } else {
            codes::STS_AUTHN_0010
        };
        let why = text(said.get("refusedWhy"));
        let says = [
            codes::STS_AUTHN_0010,
            codes::STS_AUTHN_0298,
            codes::STS_AUTHN_0305,
            codes::STS_AUTHN_0313,
            codes::STS_AUTHN_0315,
            codes::STS_AUTHN_0356,
            codes::STS_AUTHN_0380,
            codes::STS_AUTHN_0381,
            codes::STS_AUTHN_0473,
        ]
        .contains(&code)
            && !why.is_empty();
        let on_risk = [
            codes::STS_RISK_0016,
            codes::STS_RISK_0017,
            codes::STS_RISK_0018,
        ]
        .contains(&code);
        let message = if on_risk {
            // What was verified, and never the level or a signal.
            let kind = said.get("credential").and_then(|c| c.get("kind"));
            let named = text(kind);
            let password = named.is_empty() || named == "password";
            let which = if password {
                "policyRefusedPassword"
            } else {
                "policyRefused"
            };
            policy_refused(which, username)
        } else if says {
            match said.get("refusedMessage") {
                Some(message) => Sentence::stored(why, message),
                None => why.into(),
            }
        } else {
            SignIn::failed_for(username)
        };
        tracing::info!(
            "authn: the session for \"{}\" was refused at the end of the \
             sign-in screen ({}); drawing the screen again.",
            username,
            code.as_str()
        );
        let id = text(record.get("id"));
        if !id.is_empty()
            && !self.stores.pending.has(&id)
            && !self.expired(record)
        {
            self.stores.pending.set(&id, record.clone());
        }
        let mut answer = self
            .screen_refused(
                call,
                record,
                &message,
                400,
                from_step,
                code == codes::STS_AUTHN_0356,
            )
            .marked(code);
        answer.cookies = response.cookies;
        answer
    }

    // -------------------------------------------------------------------
    // A second-factor step's view.
    // -------------------------------------------------------------------

    /// `keyDemandProblem(step, what)`.
    fn key_demand_problem(
        step: &Json,
        what: &str,
    ) -> Option<(ErrorCode, Sentence)> {
        let force =
            step.get("authn").is_some_and(|a| truthy(a.get("forceKey")));
        if !force && !truthy(step.get("riskKey")) {
            return None;
        }
        tracing::info!(
            "authn: {} was offered for \"{}\" where the sign-in demands a \
             security key; refused.",
            what,
            text(step.get("username"))
        );
        Some((
            codes::STS_AUTHN_0204,
            Sentence::say(
                "refusals.authn.keyDemanded",
                &[(
                    "what",
                    if what == "a recovery code" {
                        "recovery"
                    } else {
                        "code"
                    }
                    .into(),
                )],
            ),
        ))
    }

    /// `stepProblem(page, mfaId)`: the step a page is drawn for, or the
    /// refusal's code and sentence.
    #[tracing::instrument(level = "debug", skip(self, id))]
    pub fn step_problem(
        &self,
        page: &str,
        id: &str,
    ) -> Result<Json, (ErrorCode, Sentence)> {
        let restart =
            " Start the request again from the application that sent you here.";
        if page == "setup" {
            let setup = self.stores.mfa.get(id);
            let live = setup.as_ref().filter(|s| {
                !self.expired(s)
                    && ["enrol", "enrol-totp"]
                        .contains(&text(s.get("factor")).as_str())
            });
            if let Some(s) = live {
                return Ok(s.clone());
            }
            if setup.is_some_and(|s| number(s.get("expires")) < self.now()) {
                self.stores.mfa.delete(id);
            }
            return Err((
                codes::STS_AUTHN_0173,
                format!("This second-factor set-up has expired or does not exist.{}", restart).into(),
            ));
        }
        let step = self.mfa_step_for(id, page);
        if page == "roles" {
            return step
                .filter(|s| text(s.get("factor")) == "roles")
                .filter(|s| s["roles"].is_object())
                .ok_or_else(|| {
                    let why =
                        Sentence::say("refusals.authn.afterStepGone", &[]);
                    (codes::STS_AUTHN_0019, why)
                });
        }
        if page == "post-login" {
            return match step {
                Some(s) if text(s.get("factor")) == "post-login" && truthy(s.get("postLogin")) => Ok(s),
                _ => Err((
                    codes::STS_AUTHN_0019,
                    format!("This step after signing in has expired or does not exist.{}", restart).into(),
                )),
            };
        }
        if page == "password" {
            return match step {
                // Nor does one answer a step-up after a partner.
                Some(s)
                    if !SignIn::first_amr_of(&s).iter().any(|a| a == "pwd")
                        && !after_partner::is_after_partner(&s) =>
                {
                    Ok(s)
                }
                _ => Err((
                    codes::STS_AUTHN_0019,
                    format!(
                        "There is no sign-in waiting for a password as its \
                         second factor.{}",
                        restart
                    )
                    .into(),
                )),
            };
        }
        let Some(step) = step else {
            return Err((
                codes::STS_AUTHN_0019,
                format!("This second-factor step has expired.{}", restart)
                    .into(),
            ));
        };
        let username = text(step.get("username"));
        let passwordless = truthy(step.get("passwordless"));
        match page {
            // Drawn for every passwordless step alike, whoever holds what;
            // `mfa_backup_code_act()` decides.
            "backup-code" if passwordless => {
                if let Some(p) =
                    SignIn::key_demand_problem(&step, "a recovery code")
                {
                    return Err(p);
                }
            }
            // A ONE-TIME CODE NEVER FOLLOWS A PASSWORDLESS STEP: a link not
            // drawn is still a URL, and a code posted there signed the
            // person in on the code alone, claiming a password.
            "totp" if passwordless => {
                return Err((
                    codes::STS_AUTHN_0638,
                    CODE_NOT_AFTER_PASSKEY.into(),
                ));
            }
            "totp" => {
                if let Some(p) =
                    SignIn::key_demand_problem(&step, "a one-time code")
                {
                    return Err(p);
                }
                let held = self.mechanisms_for(&username);
                if !truthy(held.get("oneTimeCode")) {
                    tracing::info!(
                        "authn: a one-time code screen was asked for \"{}\", \
                         who has no authenticator enrolled. Refused.",
                        username
                    );
                    return Err((
                        codes::STS_AUTHN_0076,
                        "No authenticator app is enrolled for that account, \
                         so there is no code to ask for."
                            .into(),
                    ));
                }
            }
            "backup-code" => {
                let held = self.credentials.backup_code_status(&username);
                if number(held.get("remaining")) > 0.0 {
                    return Ok(step);
                }
                tracing::info!(
                    "authn: a recovery code screen was asked for \"{}\". \
                     Refused.",
                    username
                );
                return Err(if number(held.get("total")) > 0.0 {
                    (
                        codes::STS_AUTHN_0088,
                        "Every recovery code on that account has been used. \
                         A set is issued once and is never topped up, so an \
                         administrator has to clear it before a new one can \
                         be issued."
                            .into(),
                    )
                } else {
                    (
                        codes::STS_AUTHN_0087,
                        "No recovery codes have been issued for that account, \
                         so there is nothing to ask for."
                            .into(),
                    )
                });
            }
            "webauthn" => {
                let enrolled = self.mechanisms_for(&username);
                let held =
                    number(enrolled.get(if truthy(step.get("passwordless")) {
                        "primaryKeys"
                    } else {
                        "mfaKeys"
                    }));
                // An upgrade (#1100) that expired, or that another tab
                // replaced, has no ceremony to draw.
                let is_gone = || {
                    let held = self.keys.pending_key_upgrade_for(&username);
                    held.is_none_or(|held| held["id"] != step["upgradeId"])
                };
                if truthy(step.get("upgradeId")) && is_gone() {
                    return Err((
                        codes::STS_AUTHN_0454,
                        Sentence::say("refusals.authn.upgradeExpired", &[]),
                    ));
                }
                if held < 1.0
                    && !(truthy(step.get("atSignIn"))
                        && text(step.get("factor")) == "webauthn")
                {
                    tracing::info!(
                        "authn: a security-key screen was asked for \"{}\", \
                         who holds no key marked as a second factor. Refused.",
                        username
                    );
                    return Err((
                        codes::STS_AUTHN_0025,
                        "No passkey is registered as a second factor for that \
                         account."
                            .into(),
                    ));
                }
            }
            _ => {}
        }
        Ok(step)
    }

    /// `stepLinks(page, step)`.
    fn step_links(&self, page: &str, step: &Json) -> Json {
        let mut links = json!({ "totp": false, "webauthn": false, "wallet": false,
                                "password": false, "email": "", "backup": false });
        let alternate = text(step.get("alternate"));
        if page == "password" {
            links["totp"] = json!(alternate == "totp");
            return links;
        }
        if page != "totp" && page != "webauthn" {
            return links;
        }
        links["totp"] = json!(page == "webauthn" && alternate == "totp");
        links["webauthn"] = json!(page == "totp" && alternate == "webauthn");
        // The wallet as the second factor (#38): its doors are phase 9's
        // (OID4VP), the link Node's (`stepAllowsWallet()`).
        let allowed: Vec<String> = step
            .get("mfaAllowed")
            .and_then(Json::as_array)
            .map(|l| l.iter().map(|v| text(Some(v))).collect())
            .unwrap_or_default();
        let allows_wallet = truthy(step.get("thenEnrol"))
            || allowed.is_empty()
            || allowed.iter().any(|a| a == "wallet");
        links["wallet"] = json!(
            !SignIn::first_amr_of(step).iter().any(|a| a == "pop")
                && !truthy(step.get("passwordless"))
                && truthy(Some(&self.facts.setting("oid4vp.signIn")))
                && allows_wallet
        );
        links["password"] = json!(truthy(step.get("passwordAlternate")));
        let email = text(step.get("email"));
        links["email"] = json!(if email == "code" || email == "link" {
            email
        } else {
            String::new()
        });
        links["backup"] = json!(truthy(step.get("backup")));
        links
    }

    /// `mfaView(req, page, mfaId, key)`: `{ view, uiLocales,
    /// preferredLanguage }`, or the refusal. The passkey page, the set-up
    /// page and the post-login page are their slices' (`Unported`).
    #[tracing::instrument(level = "debug", skip(self, call, id))]
    pub fn mfa_view(
        &self,
        call: &Call,
        page: &str,
        id: &str,
        key: &str,
    ) -> Result<Result<Json, (ErrorCode, Sentence)>, &'static str> {
        let mut step = match self.step_problem(page, id) {
            Ok(s) => s,
            Err(p) => return Ok(Err(p)),
        };
        let username = text(step.get("username"));
        let application = step
            .get("authn")
            .map(|a| text(a.get("application")))
            .unwrap_or_default();
        let mut view = json!({ "page": page, "id": id, "username": username,
                               "passwordless": truthy(step.get("passwordless")),
                               "links": self.step_links(page, &step),
                               "clientDisplay": self.facts.client_display(&application) });
        match page {
            "totp" => {
                let held = self.mechanisms_for(&username);
                let (app, token) = (&held["totpDetail"], &held["hotpDetail"]);
                let digits = |detail: &Json| {
                    let n = number(detail.get("digits"));
                    if n.is_finite() {
                        n
                    } else {
                        0.0
                    }
                };
                // Where both an app and a token are held, the field takes
                // the longer code of the two.
                let longest = digits(app).max(digits(token));
                let period = number(app.get("period"));
                view["totp"] = json!({
                    "digits": if longest > 0.0 { num(longest) } else { json!(6) },
                    "period": if period.is_finite() && period != 0.0 {
                        num(period)
                    } else {
                        json!(30)
                    },
                    // A token is held, so the page offers its two-code
                    // resynchronisation.
                    "hotp": !token.is_null() });
            }
            "password" => {
                let mut amr = SignIn::first_amr_of(&step);
                amr.push("pwd".into());
                view["amr"] = json!(amr);
            }
            "backup-code" => {
                // No counts on a passwordless step: they would tell whoever
                // typed a name whether its person holds codes.
                let status = if truthy(step.get("passwordless")) {
                    Json::Null
                } else {
                    self.credentials.backup_code_status(&username)
                };
                let factor = text(step.get("factor"));
                let remaining = number(status.get("remaining"));
                let remaining = if remaining.is_finite() {
                    remaining
                } else {
                    0.0
                };
                let total = number(status.get("total"));
                let total = if total.is_finite() { total } else { 0.0 };
                view["backup"] = json!({
                    "factor": if factor == "webauthn" { "passkey" }
                              else if factor.starts_with("email-") {
                                  if factor == "email-code" { "code" } else { "link" } }
                              else { "app" },
                    "back": if ["webauthn", "email-code", "email-link"].contains(&factor.as_str()) {
                                factor.clone() } else { "totp".into() },
                    "remaining": num(remaining), "total": num(total),
                    "low": remaining > 0.0 && remaining <= 3.0 });
            }
            "webauthn" => {
                let (mut facts, _, _) =
                    self.webauthn_facts(call, id, &mut step, key, "");
                if let Some(f) = facts.as_object_mut() {
                    f.remove("ceremony");
                }
                view["webauthn"] = facts;
            }
            "setup" => {
                view["setup"] = self.mfa_setup_facts(call, &step);
            }
            "roles" => {
                view["roles"] = SignIn::roles_view(&step);
            }
            "post-login" => {
                view["postLogin"] = self.post_login_view(&step);
            }
            _ => {}
        }
        let ui = step
            .get("authn")
            .map(|a| text(a.get("uiLocales")))
            .unwrap_or_default();
        // A language read off the entry says that the entry exists, so a
        // passwordless step in product, which anybody can mint by typing a
        // name, is drawn in the browser's (#2136).
        let own = if self.passkey_failure_is_generic(&step) {
            None
        } else {
            self.facts.preferred_language_of(&username)
        };
        Ok(Ok(json!({ "view": view, "uiLocales": ui,
                      "preferredLanguage": own.unwrap_or(Json::Null) })))
    }

    /// The page a step is drawn on where none was asked for
    /// (`AuthnApi.pageOf()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn page_of(&self, id: &str) -> String {
        let factor = self
            .mfa_step_for(id, "any")
            .map(|s| text(s.get("factor")))
            .unwrap_or_default();
        match factor.as_str() {
            "enrol" | "enrol-totp" => "setup".into(),
            "post-login" => "post-login".into(),
            "totp" | "webauthn" | "password" | "email-code" | "email-link" => {
                factor
            }
            _ => "totp".into(),
        }
    }

    // -------------------------------------------------------------------
    // A second-factor step's acts.
    // -------------------------------------------------------------------

    /// `codeStepOf(res, mfaId, what)`.
    fn code_step_of(&self, id: &str, what: &str) -> Result<Json, Answer> {
        let Some(step) = self.mfa_step_for(id, "") else {
            return Err(SignIn::step_refused(
                "This second-factor step has expired. Start the request \
                 again from the application that sent you here.",
                400,
            )
            .marked(codes::STS_AUTHN_0019));
        };
        if let Some((code, why)) = SignIn::key_demand_problem(&step, what) {
            return Err(SignIn::step_refused(&why, 400).marked(code));
        }
        if truthy(step.get("passwordless")) && what != "a recovery code" {
            tracing::info!(
                "authn: {} was posted against a passwordless step of \
                 \"{}\". Refused.",
                what,
                text(step.get("username"))
            );
            return Err(SignIn::step_refused(CODE_NOT_AFTER_PASSKEY, 400)
                .marked(codes::STS_AUTHN_0638));
        }
        Ok(step)
    }

    /// A step's session, started with the evidence its act verified
    /// (`finishTotp()`, `finishBackupCode()`, `mfaPasswordAct()`'s ends).
    fn finish_step(
        &self,
        call: &Call,
        mut step: Json,
        evidence: Evidence,
    ) -> Answer {
        if truthy(step.get("thenEnrol")) {
            // A proof before an enrolment (#475): no session yet.
            return self.enrol_after_proof(call, &step, &evidence.amr);
        }
        let username = text(step.get("username"));
        let application = step
            .get("authn")
            .map(|a| text(a.get("application")))
            .unwrap_or_default();
        let mut said = Map::new();
        said.insert("postLoginHold".into(), json!(true));
        said.insert("application".into(), json!(application));
        if let Some(risk) = step.get("risk").filter(|r| !r.is_null()) {
            said.insert("risk".into(), risk.clone());
        }
        let mut response = Response::default();
        let protocol = step
            .get("authn")
            .map(|a| text(a.get("protocol")))
            .unwrap_or_default();
        let mut evidence = evidence;
        // Two factors, unless a recovery code stood in for a passkey used
        // alone (`Evidence::recovery_code_alone()`).
        if !truthy(step.get("passwordless")) {
            evidence.acr = "mfa".into();
        }
        let started = evidence.start_session(
            &self.sessions,
            &mut response,
            &username,
            &protocol,
            &mut said,
            Some(&call.request),
        );
        let mut record = step["authn"].take();
        self.after_session(
            call,
            &mut record,
            &username,
            started,
            &said,
            response,
            true,
        )
    }

    /// `mfaTotpAct(req, res, mfaId, body)` and `finishTotp()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn mfa_totp_act(
        &self,
        call: &Call,
        id: &str,
        code: &str,
        next: &str,
    ) -> Outcome {
        let step = match self.code_step_of(id, "a one-time code") {
            Ok(s) => s,
            Err(a) => return Outcome::Answered(a),
        };
        let username = text(step.get("username"));
        if let Some(refused) = self
            .rate_limited(
                "mfa-code",
                call,
                &username,
                codes::STS_AUTHN_0040,
                "one-time code",
            )
            .await
        {
            return Outcome::Answered(refused);
        }
        // Two codes are a RESYNCHRONISATION: a token pressed past the
        // look-ahead is found again from two in a row, behind the same
        // budget. Offered here because somebody whose only second factor is
        // that token cannot reach the portal to do it.
        let checked = if next.is_empty() {
            self.credentials
                .verify_one_time_code(&username, &json!(code))
                .await
        } else {
            self.credentials
                .resync_hotp(&username, &json!(code), &json!(next))
                .await
        };
        let verdict = match checked {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(
                    "{}authn: checking a one-time code for \"{}\" threw: {}",
                    sts_core::log::tag(codes::STS_AUTHN_0182),
                    username,
                    e
                );
                return Outcome::Answered(
                    SignIn::step_refused(
                        "That code could not be checked. Try the next one.",
                        400,
                    )
                    .marked(codes::STS_AUTHN_0182),
                );
            }
        };
        if !verdict.ok() {
            return Outcome::Answered(self.step_verdict_refused(
                &step,
                &username,
                "totp",
                &verdict,
                codes::STS_AUTHN_0105,
                "one-time code",
            ));
        }
        self.limits
            .succeeded_shared("mfa-code", &call.request.address, &username)
            .await;
        self.stores.mfa.delete(id);
        let evidence = Evidence::one_time_code_after(
            &step,
            &text(verdict.value.get("kind")),
            truthy(verdict.value.get("hardware")),
        );
        Outcome::Answered(self.finish_step(call, step, evidence))
    }

    /// `mfaBackupCodeAct(req, res, mfaId, body)` and `finishBackupCode()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn mfa_backup_code_act(
        &self,
        call: &Call,
        id: &str,
        code: &str,
    ) -> Outcome {
        let step = match self.code_step_of(id, "a recovery code") {
            Ok(s) => s,
            Err(a) => return Outcome::Answered(a),
        };
        let username = text(step.get("username"));
        let passwordless = truthy(step.get("passwordless"));
        // A PASSWORDLESS STEP'S OWN BUDGET (`recoveryBucketOf()`): anybody
        // can mint one for any name, so spending it must not lock the
        // person's codes after their password.
        let bucket = if passwordless {
            format!("passwordless-recovery\n{username}")
        } else {
            username.clone()
        };
        if let Some(refused) = self
            .rate_limited(
                "mfa-code",
                call,
                &bucket,
                codes::STS_AUTHN_0042,
                "recovery code",
            )
            .await
        {
            return Outcome::Answered(refused);
        }
        if passwordless {
            if let Some(refused) =
                self.passwordless_recovery_refusal(&step, &username, code)
            {
                return Outcome::Answered(refused);
            }
        }
        let credentials = self.credentials.clone();
        let (name, given) = (username.clone(), code.to_string());
        let found = self
            .crypto
            .run(move || credentials.find_backup_code(&name, &given))
            .await;
        // The comparisons cost, so they are made off this thread; the code
        // is then spent, once whichever node it is typed at.
        let verdict = match found {
            Ok(Ok(found)) => {
                Box::pin(self.credentials.spend_backup_code(found)).await
            }
            Ok(Err(refused)) => refused,
            Err(e) => return Outcome::Answered(SignIn::not_checked(e)),
        };
        if !verdict.ok() && passwordless {
            // The reason describes somebody else's account to whoever
            // typed the name; the row and the log carry it.
            let recorded = self.step_verdict_refused(
                &step,
                &username,
                "backup-code",
                &verdict,
                codes::STS_AUTHN_0092,
                "recovery code",
            );
            let code = recorded.code.unwrap_or(codes::STS_AUTHN_0092);
            return Outcome::Answered(SignIn::generic_passkey_refusal(code));
        }
        if !verdict.ok() {
            return Outcome::Answered(self.step_verdict_refused(
                &step,
                &username,
                "backup-code",
                &verdict,
                codes::STS_AUTHN_0092,
                "recovery code",
            ));
        }
        self.limits
            .succeeded_shared("mfa-code", &call.request.address, &bucket)
            .await;
        self.stores.mfa.delete(id);
        // ONE SPENT IS TWO EVENTS (#235): the set shrank, and the recovery
        // was used. Neither is mailed: the person is signing in.
        self.facts.recovery_information_changed(&json!({
            "username": username, "initiatingEntity": "user",
            "via": "sign-in",
            "reasonAdmin": format!(
                "{username} spent a recovery code at sign-in; {} of {} \
                 remain.",
                verdict.value["remaining"], verdict.value["total"]),
            "reasonUser": "You used one of your recovery codes." }));
        self.facts.recovery_activated(&json!({
            "username": username, "initiatingEntity": "user",
            "via": "sign-in", "mailNotice": false,
            "reasonAdmin": format!(
                "{username} signed in with a recovery code in place of \
                 their second factor."),
            "reasonUser": "You signed in with a recovery code." }));
        // A RECOVERY CODE IS A RECOVERY DOOR, AND IT IS RECORDED ON THE
        // ENTRY (Node's fix of 2026-11-14, #444 D12) — before either way on.
        self.note_recovery_door(&username, "recovery-code");
        Outcome::Answered(self.finish_step(
            call,
            step.clone(),
            if passwordless {
                Evidence::recovery_code_alone()
            } else {
                Evidence::recovery_code_after(&step)
            },
        ))
    }

    /// A RECOVERY CODE IN PLACE OF A PASSKEY USED ALONE (#2331): only for a
    /// person who holds no password. A decoy step, a person with a password
    /// and a person whose passkey policy closes the recovery-code door are
    /// refused exactly as a passkey that did not verify is, with what it was
    /// on the row. No code is compared, so none is spent, and the
    /// comparisons a set costs are made anyway.
    fn passwordless_recovery_refusal(
        &self,
        step: &Json,
        username: &str,
        code: &str,
    ) -> Option<Answer> {
        let decoy = truthy(step.get("decoy"));
        let refused = if decoy {
            Some((codes::STS_AUTHN_0206, "no-passkey-held"))
        } else if self.credentials.has_password(username) {
            Some((codes::STS_AUTHN_0639, "holds-a-password"))
        } else {
            self.webauthn
                .recovery_refusal(&json!({ "username": username,
                    "door": "recovery-code", "at": "door",
                    "covered": true }))
                .map(|r| {
                    (
                        sts_core::errors::known(&text(r.get("code")))
                            .unwrap_or(codes::STS_AUTHN_0380),
                        "recovery-door-refused",
                    )
                })
        };
        if let Some((why, note)) = refused {
            self.credentials.spend_recovery_code_cost();
            tracing::info!(
                "{}authn: a recovery code was posted against the \
                 passwordless step of \"{}\" ({}); refused.",
                sts_core::log::tag(why),
                username,
                note
            );
            self.note_refused(step, username, "backup-code", why, note);
            return Some(SignIn::generic_passkey_refusal(why));
        }
        // THE SAME WORK WHATEVER IS TYPED: a code of the wrong shape, or a
        // person with no set, is refused before any comparison, so the
        // set's cost is paid here for those.
        let total =
            number(self.credentials.backup_code_status(username).get("total"));
        let holds_a_set = total.is_finite() && total > 0.0;
        if !holds_a_set
            || !sts_credentials::backup_codes::BackupCodes::well_formed(code)
        {
            self.credentials.spend_recovery_code_cost();
        }
        None
    }

    /// `noteRecoveryDoor(username, door)` (Node's fixes of 2026-11-14 and
    /// 2026-11-15, #444 D12, #31).
    ///
    /// A SELF-SERVICE RECOVERY DOOR WAS PASSED, AND THE ENTRY SAYS SO. Under
    /// a recoveryAssurance that holds a recovery to a passkey (3cq), the
    /// administrator's password, a reset link and an activation link each
    /// write `stsRecoveryPending`; a recovery code (and an emailed code or
    /// link, whose acts are not ported here yet) wrote nothing: the sign-in
    /// was held (STS-AUTHN-0381), but nothing said a recovery was under way
    /// once the person left the set-up. The finisher calls this before
    /// either way on. Nothing is written where no hold is required (no
    /// passkey, or `any`), and nothing for a door the policy refuses
    /// outright (`operator-only`, STS-AUTHN-0380), which is no recovery.
    fn note_recovery_door(&self, username: &str, door: &str) {
        let refused = self.webauthn.recovery_refusal(&json!({
            "username": username, "door": door, "at": "door",
            "covered": self.credentials.holds_passkey(username) }));
        let outright = refused.is_some_and(|r| {
            text(r.get("code")) == codes::STS_AUTHN_0380.as_str()
        });
        if !outright {
            self.credentials
                .note_recovery(&self.webauthn, username, door);
        }
    }

    fn step_verdict_refused(
        &self,
        step: &Json,
        username: &str,
        method: &str,
        verdict: &Verdict,
        fallback: ErrorCode,
        what: &str,
    ) -> Answer {
        let code = verdict.code.unwrap_or(fallback);
        let reason = verdict.reason();
        tracing::info!(
            "authn: the {} for \"{}\" was refused ({}).",
            what,
            username,
            reason
        );
        self.note_refused(
            step,
            username,
            method,
            code,
            if reason.is_empty() { "refused" } else { reason },
        );
        self.note_second_factor_refused(step, method);
        SignIn::step_refused(text(verdict.value.get("detail")), 400)
            .marked(code)
    }

    async fn rate_limited(
        &self,
        door: &str,
        call: &Call,
        username: &str,
        code: ErrorCode,
        what: &str,
    ) -> Option<Answer> {
        let allowed = self
            .limits
            .attempt_shared(
                door,
                &call.request.address,
                username,
                &Limit::from_json(&Json::Null),
            )
            .await;
        if allowed.ok() {
            return None;
        }
        tracing::warn!(
            "authn: too many {} attempts for \"{}\" ({} bucket). Refusing \
             for {}s.",
            what,
            username,
            text(allowed.value.get("kind")),
            text(allowed.value.get("retryAfterS"))
        );
        Some(
            SignIn::step_refused(text(allowed.value.get("detail")), 429)
                .marked(code),
        )
    }

    /// `mfaPasswordAct(req, res, mfaId, body)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn mfa_password_act(
        &self,
        call: &Call,
        id: &str,
        password: &str,
    ) -> Outcome {
        let step = match self.step_problem("password", id) {
            Ok(s) => s,
            Err((code, why)) => {
                return Outcome::Answered(
                    SignIn::step_refused(&why, 400).marked(code),
                )
            }
        };
        let username = text(step.get("username"));
        let allowed = self
            .limits
            .attempt_shared(
                "sign-in",
                &call.request.address,
                &username,
                &Limit::from_json(&Json::Null),
            )
            .await;
        if !allowed.ok() {
            return Outcome::Answered(
                SignIn::step_refused(text(allowed.value.get("detail")), 429)
                    .marked(codes::STS_AUTHN_0008),
            );
        }
        let delay = self.limits.wait_after_failures_ms(&username).await;
        if delay > 0.0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay as u64))
                .await;
        }
        let opts = VerifyOptions::from_json(&json!({
            "via": "the password-factor screen", "secondFactor": "asked-next" }));
        let credentials = self.credentials.clone();
        let (name, given) = (username.clone(), password.to_string());
        let verified = self
            .crypto
            .run(move || credentials.verify(&name, &given, &opts))
            .await;
        let credential = match verified {
            Ok(v) => v,
            Err(e) => return Outcome::Answered(SignIn::not_checked(e)),
        };
        if !credential.ok() {
            self.limits.note_failure(&username).await;
            tracing::info!(
                "authn: the password second factor for \"{}\" was refused ({}).",
                username,
                credential.reason()
            );
            self.note_second_factor_refused(&step, "password");
            return Outcome::Answered(
                SignIn::step_refused("That password is not right.", 400)
                    .marked(credential.code.unwrap_or(codes::STS_AUTHN_0196)),
            );
        }
        self.limits
            .succeeded_shared("sign-in", &call.request.address, &username)
            .await;
        self.limits.forget_failures(&username).await;
        self.stores.mfa.delete(id);
        let mut amr = SignIn::first_amr_of(&step);
        amr.push("pwd".into());
        let evidence = Evidence {
            amr,
            acr: "mfa".into(),
            credential: json!({ "kind": "password" }),
        };
        Outcome::Answered(self.finish_step(call, step, evidence))
    }

    /// `restartFrom(res, step, kind)`: the step left, its pending sign-in
    /// put back with a fresh clock, and the screen (or the front door,
    /// where it had no request to return to) the answer.
    fn restart_from(&self, call: &Call, step: &Json, kind: &str) -> Answer {
        let username = text(step.get("username"));
        let mut record = step.get("authn").cloned().unwrap_or(Json::Null);
        let id = text(record.get("id"));
        let back = record.is_object() && !id.is_empty();
        if back {
            if let Some(r) = record.as_object_mut() {
                r.insert("screenError".into(), json!(""));
                r.remove("postQuantumRequired");
                r.remove("passkeyChallenge");
                r.insert("rememberBrowser".into(), json!(false));
                r.insert(
                    "expires".into(),
                    num(self.now() + self.pending_ttl_ms()),
                );
            }
            self.stores.pending.set(&id, record.clone());
        }
        let protocol = record
            .get("protocol")
            .map(|p| text(Some(p)))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "Authentication".into());
        self.facts.audit(&json!({
            "action": "authn.sign-in.started-over", "outcome": "success",
            "actor": if username.is_empty() { "anonymous".to_string() } else { username.clone() },
            "target": username, "channel": "http", "protocol": protocol,
            "summary": format!("{} left the {} step and started the sign-in over{}",
                if username.is_empty() { "somebody" } else { &username }, kind,
                if back { "" } else { "; it had no request to return to" }),
            "detail": { "step": kind, "returned": back } }));
        let target = if back {
            format!(
                "{}{}?authn={}",
                call.prefix,
                LOGIN_PATH,
                encode_component(&id)
            )
        } else {
            format!("{}/", call.prefix)
        };
        Answer::json(
            200,
            json!({ "ok": true, "next": "redirect",
                                  "location": self.location_of(call, &target) }),
        )
    }

    fn already_ended() -> Answer {
        SignIn::step_refused(
            "This sign-in step has already ended. Start the request again \
             from the application that sent you here.",
            400,
        )
        .marked(codes::STS_AUTHN_0331)
    }

    /// `mfaStartOver(req, res, mfaId)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mfa_start_over(&self, call: &Call, id: &str) -> Answer {
        let Some(step) = self.mfa_step_for(id, "any") else {
            return SignIn::already_ended();
        };
        self.stores.mfa.delete(id);
        let factor = text(step.get("factor"));
        self.restart_from(
            call,
            &step,
            if factor.is_empty() {
                "second-factor"
            } else {
                &factor
            },
        )
    }

    // -------------------------------------------------------------------
    // The forced password change.
    // -------------------------------------------------------------------

    /// A password that verified and is a breached one (#231): its change is
    /// required, and that is said once for as long as it stands.
    fn breached_at_sign_in(&self, username: &str) {
        let already = self.credentials.password_reset_required(username);
        self.credentials.set_password_reset_required(username, true);
        if already {
            return;
        }
        self.facts.credential_compromised(&json!({
            "username": username, "credentialType": "password",
            "initiatingEntity": "system", "via": "sign-in",
            "reasonAdmin": format!("The password {username} signed in with \
                has appeared in a data breach; it must be changed before the \
                sign-in finishes."),
            "reasonUser": "The password you signed in with has appeared in a \
                data breach. Choose a new one." }));
        self.facts.credential_change_required(&json!({
            "username": username,
            "reasonAdmin": format!("The password of {username} has appeared \
                in a data breach and must be changed.") }));
    }

    /// `passwordChangeStep(res, changeId)`: the step, or Node's refusal
    /// (`oauthError()`'s shape).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn password_change_step(&self, id: &str) -> Result<Json, Answer> {
        match self.stores.password_change.get(id) {
            Some(step) if !self.expired(&step) => Ok(step),
            _ => {
                self.stores.password_change.delete(id);
                Err(Answer::json(
                    400,
                    json!({ "error": "invalid_request",
                            "error_description": "This password change has \
                             expired. Start the request again from the \
                             application that sent you here." }),
                )
                .marked(codes::STS_AUTHN_0144))
            }
        }
    }

    /// `passwordChangeView(changeId, step)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn password_change_view(id: &str, step: &Json) -> Json {
        let notice = text(step.get("notice"));
        let mut view = json!({ "id": id,
            "username": text(step.get("username")), "notice": notice });
        let message = step.get("noticeMessage").filter(|m| !m.is_null());
        // The notice in the page's language.
        if let Some(message) = message.filter(|_| !notice.is_empty()) {
            view["noticeRefusal"] =
                json!({ "errors": [notice], "messages": [message] });
        }
        view
    }

    /// `passwordChangeAct(req, res, changeId, step, body)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn password_change_act(
        &self,
        call: &Call,
        id: &str,
        step: Json,
        new_password: &str,
        confirm: &str,
    ) -> Answer {
        let username = text(step.get("username"));
        let problem = if new_password.is_empty() {
            "Enter a new password."
        } else if new_password != confirm {
            "The two passwords are not the same."
        } else if new_password == RESERVED_REFUSAL {
            "That password is reserved and is refused at every sign-in, so \
             it cannot be yours."
        } else {
            ""
        };
        if !problem.is_empty() {
            return SignIn::step_refused(problem, 400)
                .marked(codes::STS_AUTHN_0146);
        }
        let application = step
            .get("authn")
            .map(|a| text(a.get("application")))
            .unwrap_or_default();
        // Before the threads that compute, which may not wait for a service.
        self.facts.breached(new_password).await;
        let credentials = self.credentials.clone();
        let (name, password) = (username.clone(), new_password.to_string());
        let set = self
            .crypto
            .run(move || {
                credentials.set_password(
                    &name,
                    &password,
                    &json!({ "via": "the forced password change",
                             "initiatingEntity": "user",
                             "application": application }),
                )
            })
            .await;
        let set = match set {
            Ok(v) => v,
            Err(e) => return SignIn::not_checked(e),
        };
        let written = match set {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(
                    "{}authn: the forced password change for \"{}\" threw: {}",
                    sts_core::log::tag(codes::STS_AUTHN_0146),
                    username,
                    e
                );
                Verdict::coded(
                    codes::STS_AUTHN_0146,
                    json!({ "ok": false, "errors": [] }),
                )
            }
        };
        if !written.ok() {
            let errors: Vec<String> = written
                .value
                .get("errors")
                .and_then(Json::as_array)
                .map(|l| l.iter().map(|e| text(Some(e))).collect())
                .unwrap_or_default();
            let said = errors.join(" ");
            return SignIn::step_refused(
                if said.is_empty() {
                    "The new password was not accepted."
                } else {
                    &said
                },
                400,
            )
            .marked(written.code.unwrap_or(codes::STS_AUTHN_0146));
        }
        if !self.facts.clear_password_reset(&username) {
            tracing::warn!(
                "{}authn: the password for \"{}\" was changed and pwdReset \
                 could not be cleared, so it will be asked for again.",
                sts_core::log::tag(codes::STS_AUTHN_0143),
                username
            );
        }
        self.stores.password_change.delete(id);
        self.facts.audit(&json!({
            "action": "authn.password.changed", "outcome": "success",
            "actor": username, "target": username, "channel": "http",
            "protocol": step.get("authn").and_then(|a| a.get("protocol")).cloned()
                .unwrap_or(Json::Null),
            "summary": format!("{} changed a password they were required to \
                change at sign-in", username),
            "detail": { "forced": true } }));
        tracing::info!(
            "authn: \"{}\" chose a new password; the sign-in continues.",
            username
        );
        self.facts.credential_changed(&json!({
            "username": username, "credentialType": "password",
            "changeType": "update", "initiatingEntity": "user",
            "via": "sign-in",
            "reasonAdmin": format!("{username} changed a password they were \
                required to change at sign-in."),
            "reasonUser": "You changed your password." }));
        let record = step.get("authn").cloned().unwrap_or(Json::Null);
        self.finish_password_sign_in(
            call,
            record,
            &username,
            false,
            truthy(step.get("secondFactor")),
        )
    }

    /// `passwordChangeStartOver(req, res, changeId)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn password_change_start_over(&self, call: &Call, id: &str) -> Answer {
        let step = self.stores.password_change.get(id);
        let Some(step) = step.filter(|s| !self.expired(s)) else {
            self.stores.password_change.delete(id);
            return SignIn::already_ended();
        };
        self.stores.password_change.delete(id);
        self.restart_from(call, &step, "password-change")
    }
}

fn held_count(n: usize) -> Json {
    json!(n)
}

/// `Credentials.isLaneName(username)` (#643): `name+ml-dsa` or
/// `name+ml-dsa-<n>`, the name a credential manager shows for a
/// post-quantum passkey.
#[tracing::instrument(level = "trace")]
pub fn is_lane_name(username: &str) -> bool {
    static LANE: std::sync::LazyLock<Option<regex::Regex>> =
        std::sync::LazyLock::new(|| {
            regex::Regex::new(r"(?i)\+(ml-dsa(-[0-9]+)?|pqc)$").ok()
        });
    LANE.as_ref().is_some_and(|r| r.is_match(username.trim()))
}
