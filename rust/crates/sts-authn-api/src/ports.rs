// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the sign-in surface reaches beyond the session core
//! (`sts-authn`) and the credentials (`sts-credentials`), each a trait
//! method — Node's `AuthnDeps` narrowed to what the screen's views and
//! acts read.
//!
//! WHAT REPLACED WHAT. `authn/authn.ts` reaches `config`, `mode`, the
//! authentication and WebAuthn policies, the issuance gate, the
//! application register's client display, the locale policy, the audit
//! log, the identity register's refusal row, `common/browser_devices.ts`
//! and `common/websecurity.ts` through its deps and by `require()`. Here
//! the ones that are not the session or the credentials are this one
//! trait, built by the composition root ([`crate::wiring`]) over what the
//! runtime holds; a test answers it from a table.
//!
//! THE ACCOUNT SETS (#561) are the session core's (`sts-authn`'s
//! `sessions::accounts`), reached on `Sessions` directly.

use serde_json::Value as Json;
use sts_core::errors::ErrorCode;
use sts_core::sentence::Sentence;
use sts_credentials::ports::AccountSignals;

pub type BoxFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Why a sign-in whose session was started is not to go on.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceRefusal {
    pub code: ErrorCode,
    pub why: String,
}

/// THE DATABASES A SIGN-IN READS THE PERSON FROM (#94), as
/// `authn.afterSignIn()` asks them: once the session exists, because
/// somebody new has no entry until then, and before the browser is sent
/// back, which is before anything is issued. An `Err` where one that says
/// `refuse` could not be read; the caller ends the session. `address` is the
/// request's, for what is audited.
pub trait SignInSources: Send + Sync {
    fn at_sign_in<'a>(
        &'a self,
        username: &'a str,
        address: &'a str,
    ) -> BoxFuture<'a, Result<(), SourceRefusal>>;

    /// The same for a caller on a thread of the blocking pool, which waits
    /// on it: were it to wait for another thread of the pool, a pool full of
    /// such callers would wait for ever.
    fn at_sign_in_here(
        &self,
        rt: &tokio::runtime::Handle,
        username: &str,
    ) -> Result<(), SourceRefusal>;
}

/// A password's screen, to be waited for: whether it is a breached one.
pub type Screened<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>>;

/// THE ISSUANCE POLICY AS THE SIGN-IN ASKS IT, at the screen and at the
/// session core, which is every door's. It has no answer of its own: the
/// composition root says who answers, and one that cannot answer refuses.
pub trait SignInGate: sts_authn::ports::Gate {
    /// `checkPasskey(question)`: `{ verdict, code, reason }`, of a passkey
    /// that is registered or used, or an account recovered.
    fn check_passkey(&self, question: &Json) -> Json;
    /// `roleBoxOffered(application)`: whether the screen draws "Choose
    /// roles for this sign-in". It says nothing about any person.
    fn role_box_offered(&self, application: &str) -> bool;
    /// `role_eligibility.decide()` with the stage `issue`: whether the
    /// person may take up this role now.
    fn role_eligible(
        &self,
        role: &str,
        asked: &sts_authn::ports::RoleQuestion<'_>,
    ) -> bool;
    /// `consoleRolesOf(name)`: (read, write), by the groups of the ambient
    /// realm's roster. A second factor may be asked of administrators
    /// alone, so whoever cannot tell says that the person is one.
    fn console_roles_of(&self, username: &str) -> (bool, bool);
    /// `bootstrap_name.current()`: whom that requirement leaves out; ''
    /// where nobody can say, which leaves out nobody.
    fn bootstrap_name(&self) -> String;
}

/// The questions the screen asks that are neither the session's nor a
/// credential's.
pub trait SignInFacts: AccountSignals {
    /// `config.value(key)`, in the ambient realm.
    fn setting(&self, key: &str) -> Json;
    /// A `common/mode.js` predicate, by its name there
    /// (`verifiesCredentials`, `hidesStepIds`, `bindsSignInSteps`,
    /// `enrolsKeysOnFirstUse`).
    fn predicate(&self, name: &str) -> bool;
    /// `Date.now()`.
    fn now_ms(&self) -> f64;
    /// `helpers.randomId(bytes)`: base64url of that many random bytes.
    fn random_id(&self, bytes: usize) -> String;
    /// `authnPolicy.allows(mechanism, role)`.
    fn authn_allows(&self, mechanism: &str, role: &str) -> bool;
    /// `authnPolicy.active(mechanism, role)`: allowed, and able to work
    /// (an emailed factor needs mail).
    fn authn_active(&self, mechanism: &str, role: &str) -> bool;
    /// `webauthnPolicy.settings()`: `{ enabled, mfaAllowed,
    /// primaryAllowed }`.
    fn key_policy(&self) -> Json;
    /// `webauthnPolicy.useAllowed(use)`: `Ok` or the sentence and its code.
    fn key_use_allowed(&self, key_use: &str)
        -> Result<(), (String, ErrorCode)>;
    /// `gate.check({ application, kind: SESSION, subject, … })`:
    /// `{ allowed, why, message, retiring }`, `message` the catalog's key
    /// and values where `why` is one of its sentences. `risk` is what the
    /// sign-in was assessed at, told to the policy; `None` where it was not
    /// assessed, and the person's standing is read instead.
    fn gate_session(
        &self,
        application: &str,
        username: &str,
        authenticated: bool,
        risk: Option<&Json>,
    ) -> Json;
    /// `mfaAllowedFor(application, username)`: the second factors an
    /// application narrows a sign-in to (#475); empty for every one.
    fn mfa_allowed_for(&self, application: &str, username: &str)
        -> Vec<String>;
    /// Who answers for the dynamic roles of a sign-in.
    fn roles(&self) -> &dyn SignInGate;
    /// `clientDisplay(application)`: `{ name, logo, logoOrigin, policy,
    /// tos }`, or null.
    fn client_display(&self, application: &str) -> Json;
    /// `preferredLanguageOf(username)`: `{ value, populated }`, or none.
    fn preferred_language_of(&self, username: &str) -> Option<Json>;
    /// `browserDevices().enabled()`: whether "remember this browser" is
    /// offered (#265).
    fn remembers_browsers(&self) -> bool;
    /// `offersPasswordReset()` (#63).
    fn offers_password_reset(&self) -> bool;
    /// `fingerprinting()` (#62 P6): the screen's fingerprint fact.
    fn fingerprinting(&self) -> Json;
    /// `breached_passwords.screen(password).breached`. It may wait for the
    /// service, and what it found is kept for the password's setting.
    fn breached<'a>(&'a self, password: &'a str) -> Screened<'a>;
    /// `keystore.keyedDigest(label, text)`: base64url, or none where no
    /// digest key is held.
    fn keyed_digest(&self, _label: &str, _text: &str) -> Option<String> {
        None
    }
    /// `credentials.setPasswordResetRequired(username, false)`: `pwdReset`
    /// cleared on the entry; false where it could not be written.
    fn clear_password_reset(&self, username: &str) -> bool;
    /// `audit.audit(row)`.
    fn audit(&self, row: &Json);
    /// `stats.recordRefusedAuthentication(row)` (#954).
    fn note_refused(&self, row: &Json);
    /// `mail_uses.secondFactorRefused()`: tells a person that somebody who
    /// passed their first factor was refused at the second.
    fn second_factor_refused(
        &self,
        username: &str,
        method: &str,
        after_password: bool,
    );
    /// `realms.active() || cells.isMulti()`: whether a credential id this
    /// realm cannot place may be another realm's or cell's, so the browser
    /// is never told to forget it (`signalsUnknown()`).
    fn realms_active(&self) -> bool {
        false
    }
}

/// `common/post_login_piv.ts` beyond the question who is due it: the step's
/// act, and the end of a certificate that a newer one replaces.
pub trait PivReissue: Send + Sync {
    /// `canIssue(profile)`.
    fn can_issue(&self, profile: &str) -> bool;
    /// `enrol(username, due, body)`: the certificate for one slot.
    ///
    /// # Errors
    ///
    /// The code and the sentence of a refusal.
    fn enrol<'a>(
        &'a self,
        username: &'a str,
        due: &'a Json,
        body: &'a serde_json::Map<String, Json>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        Json,
                        (sts_core::errors::ErrorCode, String),
                    >,
                > + Send
                + 'a,
        >,
    >;
    /// `certificateUsed(username, serial)`: what the certificate replaces is
    /// revoked at its first use, and not when it was issued: until it is on
    /// the card, the old one is what the person signs in with.
    fn certificate_used(&self, username: &str, serial: &str);
}

/// THE SIGN-OUT'S PAGE OPERATIONS (`logout/logout.ts`'s `signOutView()`,
/// `signOutAct()`, `signOutAccountsView()`, `signOutAccountsAct()`), which
/// Node's door reaches by a lazy `require()` of the logout module
/// (`AuthnApi.logout()`): the door here is the binding, the query and the
/// body, and the logic is the logout crate's (`sts-logout`), built long
/// after this one (the root `CLAUDE.md`'s 23a against 8-api) — so it is a
/// late binding, [`crate::door::AuthnApi::set_sign_out`]. Each answers the
/// status, the JSON, the cookies and headers the act wrote, and the code.
pub trait SignOutPages: Send + Sync {
    /// `GET /authn-api/logout`, the query already held to the model.
    fn view(
        &self,
        call: &crate::flow::Call,
        query: &serde_json::Map<String, Json>,
    ) -> crate::flow::Answer;
    /// `POST /authn-api/logout`, bound and its body held to the model.
    fn act(
        &self,
        call: &crate::flow::Call,
        query: &serde_json::Map<String, Json>,
        body: &serde_json::Map<String, Json>,
    ) -> crate::flow::Answer;
    /// `GET /authn-api/logout/accounts`.
    fn accounts_view(
        &self,
        call: &crate::flow::Call,
        query: &serde_json::Map<String, Json>,
    ) -> crate::flow::Answer;
    /// `POST /authn-api/logout/accounts`.
    fn accounts_act(
        &self,
        call: &crate::flow::Call,
        query: &serde_json::Map<String, Json>,
        body: &serde_json::Map<String, Json>,
    ) -> crate::flow::Answer;
}

/// What a consent answer does (`consentAct()`), for the door to send.
#[derive(Debug, Clone, PartialEq)]
pub enum ConsentAnswer {
    /// Refused with the record left alone: the sentence and its code.
    Refused { code: ErrorCode, why: Sentence },
    /// Back to the authorization request, as `username`; `code` is the
    /// refusal the request carries back (`consent_error`), if any.
    Back {
        target: String,
        username: String,
        code: Option<ErrorCode>,
    },
}

/// THE OAUTH CONSENT SCREEN'S OPERATIONS (#576, `consent_screen.ts`'s
/// `claimForBrowser()`, `askedOf()`, `consentView()` and `consentAct()`),
/// which Node's door reaches by a lazy `require()`: the screen is the
/// OAuth crate's (`sts-oauth`), built after this one, so it is a late
/// binding, [`crate::door::AuthnApi::set_consent`].
pub trait ConsentPages: Send + Sync {
    /// `claimForBrowser(id, sessionId, req)` (#1454).
    fn claim(
        &self,
        id: &str,
        session_id: &str,
        call: &crate::flow::Call,
    ) -> bool;
    /// `askedOf(req, id, false)` and `consentView()`: the view, the
    /// record's `uiLocales` and the person asked — or the code and why.
    fn view(
        &self,
        call: &crate::flow::Call,
        id: &str,
    ) -> Result<(Json, String, String), (ErrorCode, Sentence)>;
    /// `consentAct(req, res, id, { action })`.
    fn act(
        &self,
        call: &crate::flow::Call,
        id: &str,
        action: &str,
    ) -> ConsentAnswer;
    /// What the answer wrote, committed before it is sent (Node's barrier
    /// holds a response until its writes are in the store, so the next
    /// request — on any node — reads them).
    fn settle(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>
    {
        Box::pin(async {})
    }
}

/// What a wallet operation is asked with: the query and the body already
/// held to the model, and an act already bound to its browser.
#[derive(Debug, Clone, Default)]
pub struct WalletAsked {
    /// The transaction a path names, or empty.
    pub state: String,
    pub query: serde_json::Map<String, Json>,
    pub body: serde_json::Map<String, Json>,
    pub csrf: String,
    /// The `Origin` the request was sent with.
    pub origin: String,
}

/// THE WALLET SIGN-IN'S OPERATIONS (#574, `oid4vc/vc_signin.ts`'s
/// `startView()`, `start()`, `waitView()`, `status()` and `dcApi()`), which
/// Node's door reaches by a lazy `require()`: the Verifier is built after
/// this one, so it is a late binding,
/// [`crate::door::AuthnApi::set_wallet`]. What follows an answer is this
/// crate's (`flow/wallet.rs`).
pub trait WalletPages: Send + Sync {
    fn answer<'a>(
        &'a self,
        act: WalletOperation,
        call: &'a crate::flow::Call,
        asked: &'a WalletAsked,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::flow::Answer> + Send + 'a>,
    >;
}

/// One of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletOperation {
    StartView,
    Start,
    WaitView,
    Status,
    DcApi,
}

/// THE CLIENT CERTIFICATE OF A REQUEST'S CONNECTION, for the sign-in screen
/// (`tls_server.js`'s `screenCertificateOffer()` and
/// `screenCertificateHolder()`): one is made for each request by whoever has
/// the connection, and asked in the request's realm.
pub trait ConnectionCertificate: Send + Sync + std::fmt::Debug {
    /// Whom the screen offers to go on as. It dials nothing.
    fn offered(&self) -> Option<String>;
    /// Whom it signs in, or why it signs in nobody.
    fn holder(
        &self,
    ) -> BoxFuture<'_, Result<CertificateHolder, (ErrorCode, Sentence)>>;
}

/// A request's own.
pub type OnConnection = std::sync::Arc<dyn ConnectionCertificate>;

/// Who makes one for a request.
pub trait CertificateDoor: Send + Sync {
    fn on(
        &self,
        found: &axum::http::Extensions,
        address: &str,
    ) -> Option<OnConnection>;
}

/// Whom a certificate signs in, and what it earns.
pub struct CertificateHolder {
    pub username: String,
    pub amr: Vec<String>,
    pub smart_card: bool,
    /// The credential its session is recorded under.
    pub credential: Json,
    /// Keeps what the certificate verified of its holder
    /// (`recordVerification()`). The sign-in stands whatever comes of it.
    pub keep: BoxFuture<'static, ()>,
}
