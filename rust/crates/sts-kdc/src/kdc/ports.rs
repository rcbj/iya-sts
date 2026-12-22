// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What the exchanges ask of the rest of the service, each port already
//! bound to the one realm a request is answered for.
//!
//! A question is asked at most once per decision and its answer is used as
//! it was given. Nothing here is written and then read back within one
//! request (D17): what a request changes is told to [`KdcRecords`], and
//! whoever implements that writes it with the rest of the operation.

use std::future::Future;
use std::pin::Pin;

use sts_core::errors::ErrorCode;
use sts_kerberos::messages::{
    AuthorizationEntry, EncryptionKey, KdcReq, KdcReqBody, PaData,
    PrincipalName, Ticket,
};
use sts_kerberos::Krb5Result;

use super::events::KdcEvent;
use super::ticket::TicketShape;
use crate::claims::ClaimSpec;
use crate::ports::KdcMode;
use crate::principals::{long_term_key, Principal};

/// A future of a port.
pub type KdcFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why an exchange is refused, by whoever judged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The KRB-ERROR code.
    pub code: i64,
    pub error_code: ErrorCode,
    pub e_text: String,
    pub e_data: Option<Vec<u8>>,
}

/// Why a person is no principal: the directory's own words for it
/// ([`crate::principals::PersonKeysState`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unusable {
    pub error_code: ErrorCode,
    pub e_text: String,
}

/// `personSecondFactor()`. A source that could not be asked answers
/// `needed` (`STS-KRB-0154`), so product refuses the password alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SecondFactor {
    pub needed: bool,
    pub holds: bool,
    pub by_user: bool,
    /// An authenticator app is among what they hold.
    pub totp: bool,
}

/// The principal database: people and services, never the inter-realm
/// krbtgts, which are the trust records'.
pub trait Database: Send + Sync {
    /// `find()`.
    fn find(&self, name: &[String], realm: &str) -> Option<Principal>;
    /// `lookupUser()`: the person or fixture of that name, created on sight
    /// in development; `Err` says why a person there is unusable.
    fn lookup_user(
        &self,
        name: &[String],
        realm: &str,
    ) -> Result<Option<Principal>, Unusable>;
    /// `findOrCreateService()`.
    fn find_or_create_service(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal>;
    /// `certificatePerson()`: a person with no Kerberos keys, whom PKINIT
    /// can still authenticate.
    fn certificate_person(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal>;
    /// `personDisabled()`. FAILS CLOSED: a directory that cannot be asked
    /// answers true (`STS-KRB-0272`).
    fn person_disabled(&self, name: &[String], realm: &str) -> bool;
    fn second_factor(&self, name: &[String], realm: &str) -> SecondFactor;
    /// `outdatedKeyRefusal()`: the key was derived below the iteration
    /// count in force and its grace is over. Fails OPEN (`STS-KRB-0269`).
    fn outdated_key(&self, client: &Principal, etype: i64) -> Option<Unusable>;
    /// `credentials.passwordResetRequired()`.
    fn password_reset_required(&self, username: &str) -> bool;

    /// The key of one enctype. The default derives it every time, which is
    /// **CPU WORK** (D22); an implementation keeps what it derived beside
    /// the principal.
    fn long_term_key(
        &self,
        principal: &Principal,
        etype: i64,
        mode: &dyn KdcMode,
    ) -> Krb5Result<Vec<u8>> {
        long_term_key(principal, etype, mode)
    }
}

/// Whom a ticket would be issued to, as the issuance policy is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSubject {
    pub name: String,
    /// Of another realm: only the name and `sids` can hold a role.
    pub cross_realm: bool,
    pub sids: Vec<String>,
}

/// The role question: may `subject` have a Kerberos ticket to
/// `application`? The subject is always an authenticated user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleQuestion {
    pub application: String,
    pub subject: RoleSubject,
    /// The service asking in the subject's name.
    pub actor: Option<String>,
}

/// How the client proved itself, for the sign-in's risk decision.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignInDetail {
    pub indicators: Vec<String>,
    pub pkinit: bool,
    pub hardware: bool,
    pub method: String,
}

/// The policy decisions of a ticket.
pub trait KdcPolicy: Send + Sync {
    /// `issuance_gate.check()`; `Err` is why not.
    fn may_issue(&self, question: &RoleQuestion) -> Result<(), String>;
    /// `role_selection.noBrowserRefusal()`: the person has to choose a role
    /// for this application, and Kerberos has no page to ask on.
    fn role_choice_refusal(
        &self,
        username: &str,
        application: Option<&str>,
    ) -> Option<String>;
    /// `decideSignIn()`: the risk decision about a person of this realm.
    fn sign_in<'a>(
        &'a self,
        name: &'a [String],
        realm: &'a str,
        detail: &'a SignInDetail,
    ) -> KdcFuture<'a, Option<Unusable>>;
}

/// The run of refused pre-authentications against a principal
/// (`websecurity.doorBlocked('krb5-preauth')` and its two sisters): product
/// counts them per principal and per address, in development nobody does.
///
/// **THE COUNT IS EVERY NODE'S.** An implementation counts through
/// `sts_core::windows::SharedWindows`, whose `count` is one atomic
/// statement, beside its own process's; a store that cannot be asked is
/// answered as blocked, never as this process's count alone.
pub trait PreauthFailures: Send + Sync {
    fn blocked<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, bool>;
    fn failed<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, ()>;
    fn succeeded<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, ()>;
}

/// The realm's PAC claim rows, already evaluated for a person. An `Err` is
/// a table that could not be read, and the ticket goes without them.
pub trait PacClaims: Send + Sync {
    /// `kerberosPacClaims()`: the realm's own.
    fn person(&self, username: &str) -> Result<Vec<ClaimSpec>, String>;
    /// `kerberosApplicationPacClaims()`: the application's behind an SPN.
    fn application(
        &self,
        spn: &str,
        username: &str,
    ) -> Result<Vec<ClaimSpec>, String>;
}

/// Where what happened goes: the statistics, the audit log, the delegation
/// register and the applications seen.
pub trait KdcRecords: Send + Sync {
    fn record(&self, event: KdcEvent);
}

/// Fresh key material.
pub trait KdcRandom: Send + Sync {
    /// `n` random bytes. An `Err` refuses the exchange.
    fn bytes(&self, n: usize) -> Krb5Result<Vec<u8>>;
}

/// The wait for the second of a sign-out to pass, under a second long.
pub trait Pause: Send + Sync {
    fn pause(&self, ms: u64) -> KdcFuture<'_, ()>;
}

// ---- FAST (RFC 6113), OTP and authentication indicators ------------------

/// An armored exchange, as whoever opened the armor needs it back.
#[derive(Clone)]
pub struct FastState {
    pub armor_key: EncryptionKey,
    pub nonce: i64,
    pub realm: String,
    pub fast_options: Vec<u32>,
    pub cookie: Option<PaData>,
    pub armor_client: String,
}

/// The inner request, which is answered instead of the outer one.
pub struct Opened {
    pub fast: FastState,
    pub padata: Vec<PaData>,
    pub req_body: KdcReqBody,
}

/// What a TGS-REQ's armor is derived from.
pub struct TgsArmor<'a> {
    pub ap_req: &'a [u8],
    pub ticket_key: &'a EncryptionKey,
    pub subkey: Option<&'a EncryptionKey>,
    /// The realm of the ticket presented.
    pub realm: &'a str,
    pub client: &'a str,
}

/// A password and an authenticator code, proven together.
pub struct OtpProof {
    pub reply_key: EncryptionKey,
    pub indicators: Vec<String>,
}

/// An encrypted challenge answered.
pub struct ChallengeProof {
    /// The enctype the client answered in.
    pub etype: i64,
    pub kdc_padata: Vec<PaData>,
}

/// The indicators a TGT carries, and why some are not believed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CarriedIndicators {
    pub indicators: Vec<String>,
    pub problem: Option<String>,
}

/// `krb5_fast.ts`. A KDC without one neither advertises nor accepts FAST.
///
/// **An OTP is a ONE-TIME value**: `check_otp` consumes the code in one
/// atomic check-and-record before it answers, and the KDC never asks twice.
pub trait Preauth: Send + Sync {
    fn open_as<'a>(
        &'a self,
        request: &'a KdcReq,
        bytes: &'a [u8],
        armored: &'a PaData,
    ) -> KdcFuture<'a, Result<Opened, Refusal>>;
    fn open_tgs<'a>(
        &'a self,
        armored: &'a PaData,
        armor: TgsArmor<'a>,
    ) -> KdcFuture<'a, Result<Opened, Refusal>>;
    /// The pre-authentication offered inside the armor.
    fn offers<'a>(
        &'a self,
        client: &'a Principal,
        fast: &'a FastState,
        otp: bool,
    ) -> KdcFuture<'a, Krb5Result<Vec<PaData>>>;
    /// What an unarmored client is told: FAST is spoken here.
    fn advertisement(&self) -> PaData;
    fn check_otp<'a>(
        &'a self,
        client: &'a Principal,
        etype: i64,
        sent: &'a PaData,
        fast: &'a FastState,
    ) -> KdcFuture<'a, Result<OtpProof, Refusal>>;
    fn check_challenge<'a>(
        &'a self,
        client: &'a Principal,
        etype: i64,
        sent: &'a PaData,
        fast: &'a FastState,
    ) -> KdcFuture<'a, Result<ChallengeProof, Refusal>>;
    /// The KRB-ERROR inside the armor.
    fn wrap_error<'a>(
        &'a self,
        reply: &'a [u8],
        fast: &'a FastState,
    ) -> KdcFuture<'a, Krb5Result<Vec<u8>>>;
    /// The armored padata of a reply, and the strengthened reply key.
    fn finish<'a>(
        &'a self,
        reply: FinishReply<'a>,
    ) -> KdcFuture<'a, Krb5Result<(Vec<PaData>, EncryptionKey)>>;
    /// The client an armored reply names in the clear.
    fn outer_client(
        &self,
        fast: &FastState,
        crealm: &str,
        cname: &PrincipalName,
    ) -> (String, PrincipalName);
    /// The indicators in a TGT, under the key it was opened with.
    fn ticket_indicators<'a>(
        &'a self,
        carried: &'a [AuthorizationEntry],
        key: &'a EncryptionKey,
    ) -> KdcFuture<'a, Krb5Result<CarriedIndicators>>;
    /// The indicators as a ticket carries them, bound to that ticket.
    fn indicator_data<'a>(
        &'a self,
        indicators: &'a [String],
        ticket: &'a TicketShape,
        kdc_key: &'a EncryptionKey,
        service_key: &'a EncryptionKey,
    ) -> KdcFuture<'a, Krb5Result<Vec<AuthorizationEntry>>>;
}

/// A reply about to be armored.
pub struct FinishReply<'a> {
    pub fast: &'a FastState,
    pub ticket: &'a Ticket,
    pub crealm: &'a str,
    pub cname: &'a PrincipalName,
    pub reply_key: EncryptionKey,
    pub padata: Vec<PaData>,
}

// ---- PKINIT (RFC 4556, RFC 8062) -----------------------------------------

pub struct PkinitAsk<'a> {
    pub sent: &'a PaData,
    pub request: &'a KdcReq,
    pub bytes: &'a [u8],
    pub realm: &'a str,
    pub etype: i64,
    pub anonymous: bool,
}

/// A certificate proven, or an anonymous exchange agreed.
pub struct PkinitProof {
    pub method: String,
    pub indicators: Vec<String>,
    pub reply_key: EncryptionKey,
    pub kdc_padata: Vec<PaData>,
    pub hardware: bool,
    /// The certificate's end, in milliseconds: no ticket outlives it.
    pub not_after: Option<i64>,
    /// AD-INITIAL-VERIFIED-CAS.
    pub verified_cas: Option<AuthorizationEntry>,
}

/// `krb5_pkinit.ts`.
pub trait Pkinit: Send + Sync {
    fn enabled(&self) -> bool;
    fn anonymous_enabled(&self) -> bool;
    fn offers<'a>(
        &'a self,
        request: &'a KdcReq,
        realm: &'a str,
    ) -> KdcFuture<'a, Krb5Result<Vec<PaData>>>;
    fn check<'a>(
        &'a self,
        ask: PkinitAsk<'a>,
    ) -> KdcFuture<'a, Result<PkinitProof, Refusal>>;
    /// The session key of an anonymous ticket, which both sides contribute
    /// to, and its PA-PKINIT-KX.
    fn anonymous_session<'a>(
        &'a self,
        proof: &'a PkinitProof,
        etype: i64,
    ) -> KdcFuture<'a, Krb5Result<(Vec<u8>, PaData)>>;
}
