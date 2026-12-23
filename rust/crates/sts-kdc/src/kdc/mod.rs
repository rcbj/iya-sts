// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `kerberos/krb5_kdc.js`'s request processing: a KDC message in, the
//! KDC's answer out. No socket, no route, no timer.
//!
//! **One [`Kdc`] is one trust realm's, for one request.** Node enters the
//! ambient realm and asks; here whoever holds the bytes asks
//! [`asked_realm`] which Kerberos realm they name, [`realm_for`] whose that
//! is, and builds the `Kdc` over that realm's ports.
//!
//! **The store is the caller's.** Node waits for the other nodes before a
//! request and for its commit after one. Here the unit of work is opened
//! before [`Kdc::handle_message`] and committed after it (D17), and where
//! the commit fails the reply is thrown away for [`Kdc::not_completed`]'s.
//!
//! **CPU WORK** (D22): every exchange derives keys, decrypts, signs PACs
//! and encrypts. [`Kdc::handle_message`] belongs on the CPU pool.

mod as_exchange;
mod cross_realm;
pub mod events;
mod mint;
pub mod ports;
mod s4u;
mod tgs_exchange;
pub mod ticket;

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_kerberos::asn1;
use sts_kerberos::crypto::{etype_name, key_usage, Enctype};
use sts_kerberos::messages::{
    application, describe_error, enc_etype_info2, enc_padata_list, identify,
    msg_type, name_type, ApReq, Checksum, EncKdcRepPart, EncryptedData,
    EncryptionKey, EtypeInfo2Entry, KdcRep, KdcReq, KrbError, LastReq, PaData,
    PrincipalName, Ticket,
};
use sts_kerberos::{Krb5Error, Krb5Result};

pub use mint::{MintClient, MintError, MintSpec, Minted};

use self::events::{IssuedTicket, KdcEvent};
use self::ports::{
    Database, FastState, FinishReply, KdcPolicy, KdcRandom, KdcRecords,
    PacClaims, Pause, Pkinit, Preauth, PreauthFailures, Refusal,
};
use self::ticket::{flag, krb_time, TicketClaims};
use crate::delegation::Delegation;
use crate::enctypes;
use crate::ports::{kdc_now_ms, KdcClock, KdcMode, KdcSettings};
use crate::principals::{retained_key, KerberosRealm, People, Principal};
use crate::sid_filter::Filtered;
use crate::trusts::Trusts;

/// The PA-DATA types read and written here.
pub(crate) mod pa {
    pub const TGS_REQ: i64 = 1;
    pub const ENC_TIMESTAMP: i64 = 2;
    pub const PW_SALT: i64 = 3;
    pub const ETYPE_INFO: i64 = 11;
    pub const PK_AS_REQ: i64 = 16;
    pub const ETYPE_INFO2: i64 = 19;
    pub const PAC_REQUEST: i64 = 128;
    pub const FOR_USER: i64 = 129;
    pub const S4U_X509_USER: i64 = 130;
    pub const FX_FAST: i64 = 136;
    pub const ENCRYPTED_CHALLENGE: i64 = 138;
    pub const OTP_REQUEST: i64 = 142;
    pub const REQ_ENC_PA_REP: i64 = 149;
    pub const PAC_OPTIONS: i64 = 167;
}

/// KDC_ERR_SVC_UNAVAILABLE.
const SVC_UNAVAILABLE: i64 = 29;
/// KRB_ERR_RESPONSE_TOO_BIG.
const RESPONSE_TOO_BIG: i64 = 52;
/// KRB_ERR_GENERIC.
const GENERIC: i64 = 60;
/// The key usage of the checksum over an AS-REQ (RFC 6806 section 11).
const KEY_USAGE_AS_REQ: u32 = 56;
/// The enctypes whose presence in a request withholds ETYPE-INFO and
/// PW-SALT (RFC 4120 section 5.2.7.4's "newer" enctypes).
const NEWER_ETYPES: [i64; 6] = [17, 18, 19, 20, 25, 26];

/// `name.join('/')`.
// A hot path: called for every name in every log line; no span.
pub(crate) fn joined(name: &PrincipalName) -> String {
    name.name.join("/")
}

/// `isTgtRequest()`.
// A hot path: one comparison, asked many times a request; no span.
pub(crate) fn is_tgt(sname: &PrincipalName) -> bool {
    sname.name.first().is_some_and(|first| first == "krbtgt")
}

/// A field Node reads off an absent service name: its TypeError, which a
/// client sees in the generic refusal.
// A hot path: one comparison, asked several times a request; no span.
pub(crate) fn named(
    sname: &Option<PrincipalName>,
) -> Krb5Result<&PrincipalName> {
    sname.as_ref().ok_or_else(|| {
        Krb5Error::new("Cannot read properties of null (reading 'name')")
    })
}

// A hot path: one comparison, asked several times a request; no span.
pub(crate) fn components(sname: &Option<PrincipalName>) -> &[String] {
    sname.as_ref().map_or(&[], |s| s.name.as_slice())
}

/// What a refusal is recorded as, by whoever sent it: `refusalOf()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalRecord {
    pub code: ErrorCode,
    /// `KDC_ERR_… (n)`.
    pub krb_error: String,
    pub actor: String,
    pub target: String,
}

/// The KDC's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub bytes: Vec<u8>,
    /// Present on a coded refusal. The code is for the audit log and is
    /// never in the bytes.
    pub refusal: Option<RefusalRecord>,
    /// KRB_ERR_GENERIC: nothing the request changed is to be kept.
    pub generic: bool,
}

/// A refusal being written: `errorReply()`'s options.
#[derive(Default)]
pub(crate) struct Refuse<'a> {
    pub code: i64,
    pub error_code: Option<ErrorCode>,
    pub crealm: Option<&'a str>,
    pub cname: Option<&'a PrincipalName>,
    pub realm: Option<&'a str>,
    pub sname: Option<&'a PrincipalName>,
    pub e_text: String,
    pub e_data: Option<Vec<u8>>,
}

/// Why an exchange stops before it issues: an answer to send, or a failure
/// the catch-all answers.
pub(crate) enum Stop {
    Reply(Box<Reply>),
    Fault(Krb5Error),
}

impl From<Krb5Error> for Stop {
    fn from(e: Krb5Error) -> Self {
        Stop::Fault(e)
    }
}

impl From<Reply> for Stop {
    fn from(reply: Reply) -> Self {
        Stop::Reply(Box::new(reply))
    }
}

pub(crate) type Step<T> = Result<T, Stop>;

/// One ticket's PAC after its trust's SID filtering, kept for the request:
/// it is asked for by the role question, by S4U and by the ticket, and is
/// filtered and audited once.
pub(crate) struct Arrival {
    pub from_evidence: bool,
    pub pac: Vec<u8>,
    pub filtered: Filtered,
}

/// The KDC of one trust realm, for one request.
pub struct Kdc<'a> {
    pub realm: &'a KerberosRealm,
    /// The default trust realm's Kerberos realm, which a trust realm with
    /// none refuses in the name of.
    pub default_realm: &'a str,
    /// The trust realm's DNS domain, which its people's implicit UPNs end
    /// in.
    pub own_domain: &'a str,
    pub settings: &'a dyn KdcSettings,
    pub mode: &'a dyn KdcMode,
    /// `mode.verifiesCredentials()`.
    pub verifies_credentials: bool,
    /// `mode.issuesTicketsOnPasswordAlone()`.
    pub password_alone: bool,
    /// `mode.allowsLegacyHashes()`.
    pub legacy_hashes: bool,
    pub clock: &'a dyn KdcClock,
    pub random: &'a dyn KdcRandom,
    pub pause: &'a dyn Pause,
    pub trusts: &'a Trusts<'a>,
    pub delegation: Delegation<'a>,
    pub database: &'a dyn Database,
    pub people: &'a dyn People,
    pub policy: &'a dyn KdcPolicy,
    pub failures: &'a dyn PreauthFailures,
    pub claims: &'a dyn PacClaims,
    pub records: &'a dyn KdcRecords,
    pub preauth: Option<&'a dyn Preauth>,
    pub pkinit: Option<&'a dyn Pkinit>,
}

/// The Kerberos realm a message is for, before it is answered: the realm of
/// the TGT where a TGS-REQ is armored (its outer body may say anything),
/// else the body's. `None` for what is no request.
#[tracing::instrument(level = "debug", skip_all)]
pub fn asked_realm(bytes: &[u8]) -> Option<String> {
    let number = identify(bytes)?.application_number;
    if number != application::AS_REQ && number != application::TGS_REQ {
        return None;
    }
    match KdcReq::read(bytes) {
        Ok(request) => Some(realm_of(&request)),
        Err(e) => {
            // Answered as malformed by whichever realm is asked.
            tracing::debug!("Caught in asked_realm(): {e}");
            None
        }
    }
}

fn realm_of(request: &KdcReq) -> String {
    let find = |t| PaData::find(&request.padata, t);
    if find(pa::FX_FAST).is_some() {
        if let Some(sent) = find(pa::TGS_REQ) {
            match ApReq::read(&sent.value) {
                Ok(ap) if !ap.ticket.realm.is_empty() => {
                    return ap.ticket.realm;
                }
                Ok(_) => {}
                Err(e) => tracing::debug!("Caught in realm_of(): {e}"),
            }
        }
    }
    request.req_body.realm.clone()
}

/// `trustRealmFor()`: whose KDC answers for a Kerberos realm. The default
/// realm first; a name two others claim is the first's.
#[tracing::instrument(level = "debug", skip_all)]
pub fn realm_for<'r>(
    asked: &str,
    realms: &'r [KerberosRealm],
) -> Option<&'r KerberosRealm> {
    if asked.is_empty() {
        return None;
    }
    if let Some(own) = realms
        .iter()
        .find(|r| r.is_default && r.served().iter().any(|s| s == asked))
    {
        return Some(own);
    }
    let matching: Vec<_> = realms
        .iter()
        .filter(|r| !r.is_default && r.active && r.realm == asked)
        .collect();
    if matching.len() > 1 {
        tracing::warn!(
            "{}krb5: the Kerberos realm {asked} is claimed by trust realms \
             {}; requests naming it reach \"{}\" only. Give the others a \
             name of their own.",
            tag(codes::STS_KRB_0127),
            matching
                .iter()
                .map(|r| format!("\"{}\"", r.id))
                .collect::<Vec<_>>()
                .join(", "),
            matching[0].id
        );
    }
    matching.first().copied()
}

impl Kdc<'_> {
    /// `ourRealm()`.
    fn our_realm(&self) -> &str {
        if self.realm.realm.is_empty() {
            self.default_realm
        } else {
            &self.realm.realm
        }
    }

    /// The KDC's own time, in milliseconds.
    fn now(&self) -> i64 {
        kdc_now_ms(self.clock, self.mode)
    }

    fn seconds(&self, key: &str) -> i64 {
        (self.settings.number(key) * 1000.0) as i64
    }

    fn skew_ms(&self) -> i64 {
        self.seconds("krb5.clockSkew")
    }

    fn lifetime_ms(&self) -> i64 {
        self.seconds("krb5.ticketLifetimeSeconds")
    }

    fn renew_lifetime_ms(&self) -> i64 {
        self.seconds("krb5.renewLifetimeSeconds")
    }

    /// Is this the realm the trusts are of? A development KDC answers for
    /// its partner realm too, which has none.
    fn own(&self, answering: &str) -> bool {
        answering == self.realm.realm
    }

    fn serves(&self, realm: &str) -> bool {
        self.realm.served().iter().any(|one| one == realm)
    }

    /// `principals.find()`: an inter-realm krbtgt is the trust record's,
    /// everybody else the database's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn find(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        if name.is_empty() || !self.realm.active {
            return None;
        }
        let own = &self.realm.realm;
        let lookup = if realm.is_empty() { own } else { realm };
        if let [first, other] = name {
            if first == "krbtgt"
                && other != lookup
                && (lookup == own || other == own)
            {
                return self.trusts.principal(name, lookup, own);
            }
        }
        self.database.find(name, lookup)
    }

    fn krbtgt(&self, realm: &str) -> Option<Principal> {
        self.find(&["krbtgt".to_string(), realm.to_string()], realm)
    }

    /// `trustUnavailableReason()`.
    fn trust_problem(&self, name: &[String], realm: &str) -> String {
        if !self.realm.active {
            return String::new();
        }
        self.trusts
            .unavailable_reason(name, realm, &self.realm.realm)
    }

    fn supported(&self, principal: &Principal) -> Vec<i64> {
        enctypes::supported(principal, &self.realm.etypes, self.mode)
    }

    fn choose(&self, principal: &Principal, offered: &[i64]) -> Option<i64> {
        enctypes::choose(principal, offered, &self.realm.etypes, self.mode)
    }

    /// The principal's key of an enctype.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn key(
        &self,
        principal: &Principal,
        etype: i64,
    ) -> Krb5Result<EncryptionKey> {
        self.database
            .long_term_key(principal, etype, self.mode)
            .map(|key| EncryptionKey::new(etype, key))
    }

    /// The key this KDC signs with: the krbtgt's first enctype, `None` when
    /// it has none in use.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn signing_key(
        &self,
        krbtgt: &Principal,
    ) -> Krb5Result<Option<EncryptionKey>> {
        self.supported(krbtgt)
            .first()
            .map(|etype| self.key(krbtgt, *etype))
            .transpose()
    }

    /// `ticketKeyFor()`: the key a ticket says it was sealed with. A trust's
    /// or a stored service's earlier version opens for its grace; the inner
    /// `Err` is the KRB_AP_ERR_BADKEYVER text for any other.
    ///
    /// The grace is measured on this process's clock, which wrote it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn ticket_key(
        &self,
        principal: &Principal,
        sealed: &EncryptedData,
    ) -> Krb5Result<Result<EncryptionKey, String>> {
        let etype = sealed.etype;
        let current = || self.key(principal, etype).map(Ok);
        let Some(kvno) = sealed.kvno.filter(|k| *k != principal.kvno) else {
            return current();
        };
        let name = principal.key();
        let now = self.clock.now_ms();
        if principal.trust.is_some() {
            let kept = self.trusts.previous_key(principal, etype, kvno, now)?;
            return Ok(match kept {
                Some(key) => {
                    tracing::info!(
                        "krb5: opening a ticket for {name} under the \
                         PREVIOUS trust key version {kvno} (current {}).",
                        principal.kvno
                    );
                    Ok(EncryptionKey::new(etype, key))
                }
                None => Err(format!(
                    "the ticket was encrypted with key version {kvno} of \
                     {name}, which holds version {} and keeps no earlier \
                     one still in its grace (krb5.trustKeyGraceSeconds)",
                    principal.kvno
                )),
            });
        }
        if !principal.directory_keys {
            return current();
        }
        if let Some((key, _)) =
            retained_key(principal, etype, Some(kvno), now, self.mode)
        {
            tracing::info!(
                "krb5: opening a ticket for {name} under its PREVIOUS key \
                 version {kvno} (current {}).",
                principal.kvno
            );
            return Ok(Ok(EncryptionKey::new(etype, key.to_vec())));
        }
        let kept: Vec<String> = principal
            .retained
            .iter()
            .filter(|one| one.expires_at > now)
            .map(|one| one.kvno.to_string())
            .collect();
        Ok(Err(format!(
            "the ticket was encrypted with key version {kvno} of {name}, \
             which holds version {}{} (krb5.retainedKeyVersions, \
             krb5.retainedKeyTtlS)",
            principal.kvno,
            if kept.is_empty() {
                " and keeps no previous version".to_string()
            } else {
                format!(" and keeps previous version {}", kept.join(", "))
            }
        )))
    }

    /// `errorReply()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn refuse(&self, r: Refuse<'_>) -> Reply {
        let now = self.now();
        let error = describe_error(r.code).name;
        tracing::info!(
            "krb5: refusing with {error} ({}){}{}",
            r.code,
            if r.e_text.is_empty() { "" } else { " — " },
            r.e_text
        );
        let realm = r.realm.filter(|s| !s.is_empty());
        let realm = realm.unwrap_or_else(|| self.our_realm());
        let krbtgt = PrincipalName::new(
            name_type::SRV_INST,
            &["krbtgt", self.our_realm()],
        );
        let sname = r.sname.unwrap_or(&krbtgt);
        let crealm = r.crealm.filter(|s| !s.is_empty());
        let mut out =
            KrbError::new(r.code, krb_time(now), realm, sname.clone());
        out.susec = now.rem_euclid(1000) * 1000;
        out.crealm = crealm.map(str::to_string);
        out.cname = r.cname.cloned();
        out.e_text = Some(r.e_text);
        out.e_data = r.e_data;
        let client = r.cname.map(|cname| match crealm {
            Some(crealm) => format!("{}@{crealm}", joined(cname)),
            None => joined(cname),
        });
        if let (Some(code), Some(presented)) = (r.error_code, &client) {
            let nameless = r.cname.is_none_or(|c| c.name.is_empty());
            if r.code != 25 && !nameless {
                self.records.record(KdcEvent::RefusedAuthentication {
                    presented: presented.clone(),
                    error: error.clone(),
                    error_code: code,
                });
            }
        }
        Reply {
            bytes: out.encode(),
            generic: r.code == GENERIC,
            refusal: r.error_code.map(|code| RefusalRecord {
                code,
                krb_error: format!("{error} ({})", r.code),
                actor: client.unwrap_or_default(),
                target: format!("{}@{realm}", joined(sname)),
            }),
        }
    }

    /// The answer when what a request changed could not be kept, instead of
    /// its reply. `lost` is a value the store can never hold
    /// (`STS-STORE-0183`); anything else is worth trying again
    /// (`STS-KRB-0259`, or the store's own code).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn not_completed(&self, bytes: &[u8], code: ErrorCode) -> Reply {
        let sname = KdcReq::read(bytes).map_or_else(
            |e| {
                tracing::debug!("Caught in Kdc::not_completed(): {e}");
                None
            },
            |request| request.req_body.sname,
        );
        let lost = code == codes::STS_STORE_0183;
        self.refuse(Refuse {
            code: if lost { GENERIC } else { SVC_UNAVAILABLE },
            error_code: Some(code),
            sname: sname.as_ref(),
            e_text: if lost {
                "the KDC could not store what this request changed"
            } else {
                "the KDC could not complete this request; try again"
            }
            .to_string(),
            ..Refuse::default()
        })
    }

    /// The answer over UDP in place of a reply of `length` bytes, which is
    /// more than a datagram may carry here: the client asks again over TCP.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn too_big_for_udp(&self, length: usize) -> Reply {
        self.refuse(Refuse {
            code: RESPONSE_TOO_BIG,
            error_code: Some(codes::STS_KRB_0054),
            e_text: format!("the reply is {length} bytes; retry over TCP"),
            ..Refuse::default()
        })
    }

    /// `handleMessage()`: any bytes in, always an answer. `pinned` when they
    /// arrived at this realm's own address (`/realm/{id}/KdcProxy`), which
    /// then answers for no other's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn handle_message(&self, bytes: &[u8], pinned: bool) -> Reply {
        match self.answer(bytes, pinned).await {
            Ok(reply) => reply,
            Err(Stop::Reply(reply)) => *reply,
            Err(Stop::Fault(e)) => {
                tracing::warn!("krb5: could not handle the message: {e}");
                self.refuse(Refuse {
                    code: GENERIC,
                    error_code: Some(codes::STS_KRB_0048),
                    e_text: format!("could not decode the request: {e}"),
                    ..Refuse::default()
                })
            }
        }
    }

    async fn answer(&self, bytes: &[u8], pinned: bool) -> Step<Reply> {
        let identified = identify(bytes)
            .ok_or_else(|| Krb5Error::new("no [APPLICATION n] tag"))?;
        let is_as = identified.application_number == application::AS_REQ;
        if !is_as && identified.application_number != application::TGS_REQ {
            tracing::info!(
                "krb5: received {}, which is not a request a KDC answers",
                identified.name
            );
            return Ok(self.refuse(Refuse {
                code: 40,
                error_code: Some(codes::STS_KRB_0047),
                e_text: format!(
                    "{} is not a request this KDC answers",
                    identified.name
                ),
                ..Refuse::default()
            }));
        }
        let request = KdcReq::read(bytes)?;
        let asked = realm_of(&request);
        if pinned && !self.serves(&asked) {
            let served = self.realm.served().join(" and ");
            return Ok(self.refuse(Refuse {
                code: 68,
                error_code: Some(codes::STS_KRB_0122),
                sname: request.req_body.sname.as_ref(),
                e_text: format!(
                    "this address serves {}, not {asked}",
                    if served.is_empty() {
                        "no Kerberos realm"
                    } else {
                        &served
                    }
                ),
                ..Refuse::default()
            }));
        }
        if is_as {
            self.handle_as(request, bytes).await
        } else {
            self.handle_tgs(request, bytes).await
        }
    }

    /// A refusal inside the armor of the exchange it ends. One that cannot
    /// be armored is sent as it is.
    async fn armored(
        &self,
        answer: Step<Reply>,
        fast: Option<&FastState>,
    ) -> Step<Reply> {
        let (Some(provider), Some(fast)) = (self.preauth, fast) else {
            return answer;
        };
        let reply = match answer {
            Err(Stop::Reply(reply)) => *reply,
            other => return other,
        };
        match provider.wrap_error(&reply.bytes, fast).await {
            Ok(bytes) => Ok(Reply { bytes, ..reply }),
            Err(e) => {
                tracing::warn!(
                    "krb5: a KRB-ERROR could not be armored, so it is sent \
                     as it is: {e}"
                );
                Ok(reply)
            }
        }
    }

    // ---- What both replies have in common --------------------------------

    /// `encPaRepData()`: the checksum over the request a client asked for
    /// (RFC 6806 section 11), and the sign that FAST is spoken.
    fn request_checksum(
        &self,
        padata: &[PaData],
        bytes: &[u8],
        key: &EncryptionKey,
    ) -> Krb5Result<Option<Vec<PaData>>> {
        if PaData::find(padata, pa::REQ_ENC_PA_REP).is_none() {
            return Ok(None);
        }
        let profile = Enctype::by_id(key.etype)?;
        let checksum = Checksum {
            r#type: profile.checksum_type,
            checksum: profile.checksum(&key.key, KEY_USAGE_AS_REQ, bytes)?,
        };
        let mut out = vec![PaData::new(pa::REQ_ENC_PA_REP, checksum.encode())];
        if self.preauth.is_some() {
            out.push(PaData::new(pa::FX_FAST, Vec::new()));
        }
        Ok(Some(out))
    }

    /// The end of every exchange: the enc-part under the reply key, the
    /// armor where there is one, and the message.
    async fn finish(&self, r: Finish<'_>) -> Krb5Result<Reply> {
        let mut key = r.reply_key;
        let mut padata = r.padata;
        let mut outer = (r.crealm.to_string(), r.cname.clone());
        if let (Some(provider), Some(fast)) = (self.preauth, r.fast) {
            (padata, key) = provider
                .finish(FinishReply {
                    fast,
                    ticket: &r.ticket,
                    crealm: r.crealm,
                    cname: r.cname,
                    reply_key: key,
                    padata: r.fast_padata,
                })
                .await?;
            // Nobody's name hides nobody.
            if r.crealm != as_exchange::ANONYMOUS_REALM {
                outer = provider.outer_client(fast, r.crealm, r.cname);
            }
        }
        let shape = r.shape;
        let part = EncKdcRepPart {
            tagged_as: String::new(),
            key: shape.key.clone(),
            last_req: vec![LastReq {
                r#type: 0,
                value: shape.authtime,
            }],
            nonce: r.nonce,
            key_expiration: None,
            flags: shape.flags.clone(),
            authtime: shape.authtime,
            starttime: shape.starttime,
            endtime: shape.endtime,
            renew_till: shape.renew_till,
            srealm: r.ticket.realm.clone(),
            sname: r.ticket.sname.clone(),
            caddr: None,
            encrypted_pa_data: self
                .request_checksum(r.request, r.bytes, &key)?,
        };
        let is_as = r.msg_type == msg_type::AS_REP;
        let plain = part.encode(Some(if is_as {
            application::ENC_AS_REP_PART
        } else {
            application::ENC_TGS_REP_PART
        }))?;
        let cipher = Enctype::by_id(key.etype)?
            .encrypt(&key.key, r.usage, &plain, None)?;
        Ok(Reply {
            bytes: KdcRep {
                pvno: 5,
                msg_type: r.msg_type,
                padata,
                crealm: outer.0,
                cname: outer.1,
                ticket: r.ticket,
                enc_part: EncryptedData::new(key.etype, r.kvno, cipher),
            }
            .encode(),
            refusal: None,
            generic: false,
        })
    }

    /// `saltHints()`: what a client needs to derive its key. The older
    /// forms only for a client that offers no newer enctype.
    fn salt_hints(
        &self,
        client: &Principal,
        etypes: &[i64],
    ) -> Krb5Result<Vec<PaData>> {
        let entries = self.etype_info2(client, etypes)?;
        let mut hints =
            vec![PaData::new(pa::ETYPE_INFO2, enc_etype_info2(&entries))];
        if !etypes.iter().any(|id| NEWER_ETYPES.contains(id)) {
            let older: Vec<Vec<u8>> = entries
                .iter()
                .map(|e| {
                    asn1::enc_tagged_sequence(&[
                        (0, Some(asn1::enc_integer(e.etype))),
                        (
                            1,
                            e.salt.as_ref().map(|salt| {
                                asn1::enc_octet_string(salt.as_bytes())
                            }),
                        ),
                    ])
                })
                .collect();
            hints.push(PaData::new(pa::ETYPE_INFO, asn1::enc_sequence(&older)));
            hints.push(PaData::new(
                pa::PW_SALT,
                client.salt.as_bytes().to_vec(),
            ));
        }
        Ok(hints)
    }

    fn etype_info2(
        &self,
        client: &Principal,
        etypes: &[i64],
    ) -> Krb5Result<Vec<EtypeInfo2Entry>> {
        enctypes::etype_info2(
            client,
            Some(etypes),
            &self.realm.etypes,
            self.mode,
            self.settings,
        )
    }

    /// The text of a request offering only what product withholds, or
    /// `None`.
    fn withheld(&self, offered: &[i64]) -> Option<String> {
        let names = names_of(&enctypes::only_withheld(offered, self.mode));
        (!names.is_empty()).then(|| {
            format!(
                "the request offers only {names}, which this KDC does not \
                 use in product mode (RFC 8429 deprecates it); "
            )
        })
    }

    fn record_ticket(
        &self,
        kind: &'static str,
        (cname, crealm): (&PrincipalName, &str),
        ticket: (&str, &PrincipalName),
        etype: i64,
        expires_at: i64,
        claims: Option<(&TicketClaims, bool)>,
    ) {
        self.records.record(KdcEvent::Ticket(IssuedTicket {
            kind,
            client: format!("{}@{crealm}", joined(cname)),
            realm: ticket.0.to_string(),
            service: joined(ticket.1),
            etype: etype_name(etype),
            expires_at,
            claim_set: match claims {
                Some((_, true)) => "kerberos-pac".to_string(),
                _ => String::new(),
            },
            // Nobody's ticket is nobody's activity.
            username: if crealm == as_exchange::ANONYMOUS_REALM {
                String::new()
            } else {
                joined(cname)
            },
            pac_claims: claims.map_or(0, |(c, _)| c.count),
        }));
    }
}

/// A list of enctypes as a refusal names them.
fn names_of(etypes: &[i64]) -> String {
    etypes
        .iter()
        .map(|id| etype_name(*id))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ids_of(etypes: &[i64]) -> String {
    etypes
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A reply to finish.
struct Finish<'a> {
    msg_type: i64,
    /// The request's padata and bytes, for the checksum over them.
    request: &'a [PaData],
    bytes: &'a [u8],
    nonce: i64,
    shape: &'a sts_kerberos::messages::EncTicketPart,
    ticket: Ticket,
    crealm: &'a str,
    cname: &'a PrincipalName,
    fast: Option<&'a FastState>,
    reply_key: EncryptionKey,
    kvno: Option<i64>,
    usage: u32,
    /// The padata of an unarmored reply, and of an armored one.
    padata: Vec<PaData>,
    fast_padata: Vec<PaData>,
}

/// The flags of a request that came as bytes: this KDC answers
/// PA-REQ-ENC-PA-REP, and says so in every ticket.
fn answers_enc_pa_rep(flags: &mut Vec<u32>) {
    ticket::with_flag(flags, flag::ENC_PA_REP);
}

/// The key and usage a TGS reply is sealed with.
fn tgs_reply_key(
    subkey: Option<&EncryptionKey>,
    session: &EncryptionKey,
) -> (EncryptionKey, u32) {
    match subkey {
        Some(key) => (key.clone(), key_usage::TGS_REP_ENCPART_SUBKEY),
        None => (session.clone(), key_usage::TGS_REP_ENCPART_SESSKEY),
    }
}

/// A METHOD-DATA of hints or offers.
fn method_data(list: &[PaData]) -> Vec<u8> {
    enc_padata_list(list)
}

impl<'a> Refuse<'a> {
    /// A port's refusal, in this exchange's names.
    fn by(refusal: Refusal) -> Refuse<'a> {
        Refuse {
            code: refusal.code,
            error_code: Some(refusal.error_code),
            e_text: refusal.e_text,
            e_data: refusal.e_data,
            ..Refuse::default()
        }
    }
}
