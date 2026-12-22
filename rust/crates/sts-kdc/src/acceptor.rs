// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCEPTOR (`kerberos/krb5_service.js`): what a Kerberos service does
//! with the AP-REQ it is sent (RFC 4120 section 3.2.3, RFC 4121).
//!
//! Every check is made in Node's order and kept, passed or failed, with
//! the sentence a page shows; a refusal carries the KRB-ERROR to answer
//! with and the code to record.
//!
//! **AN AUTHENTICATOR IS ACCEPTED ONCE.** [`ReplayCache::present`] is one
//! check-and-record, so two copies arriving together are not both new, and
//! the cluster's claim after it says the same of every other node. A claim
//! store that cannot be asked is a refusal.
//!
//! String-to-key is CPU work (D22): the caller runs this on the crypto pool.

use serde::Serialize;
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm::DEFAULT_ID;
use sts_kerberos::crypto::{etype_name, key_usage, Enctype};
use sts_kerberos::gss::{self, GssChecksum};
use sts_kerberos::messages::{
    ap_option_names, describe_error, ticket_flag_names, ApRep, ApReq,
    Authenticator, AuthorizationEntry, EncApRepPart, EncTicketPart,
    EncryptedData, EncryptionKey, KrbError, PrincipalName,
};
use sts_kerberos::primitives::to_hex;
use sts_kerberos::time::KrbTime;
use sts_kerberos::Krb5Result;

use crate::kdc::ports::{Database, KdcRandom};
use crate::kdc::ticket::not_yet_valid;
use crate::ports::{KdcClock, KdcMode, KdcSettings};
use crate::preauth::fast::carried_indicators;
use crate::principals::{retained_key, Principal};

/// The cluster claim an accepted Authenticator is spent through.
pub const CLAIM_SCOPE: &str = "krb5.authenticator";
/// How far two nodes' clocks may differ (`CLAIM_SKEW_MS`).
const CLAIM_SKEW_MS: f64 = 60_000.0;
/// `AP_OPTION.MUTUAL_REQUIRED` and `GSS_FLAG.MUTUAL`.
const MUTUAL_REQUIRED: u32 = 2;
const GSS_MUTUAL: u32 = 2;

/// One check, as a page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: Option<String>,
}

/// The account the acceptor holds (`principals.serviceAccount()`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcceptorAccount {
    /// `HTTP/web.example.com`.
    pub spn: String,
    /// It has a key, from its password or stored.
    pub available: bool,
    /// Why it has none.
    pub reason: String,
}

/// Which Authenticators were seen lately, in this realm.
pub trait ReplayCache: Send + Sync {
    /// Drops what is older than the window, then records this one unless it
    /// is there or the cache is full: ONE step, whoever else is asking.
    fn present(&self, key: &str, seen: Seen) -> Presented;
    /// Takes one back that was never accepted.
    fn forget(&self, key: &str);
}

/// When an Authenticator came, and what the cache may hold.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seen {
    pub now_ms: i64,
    pub window_ms: f64,
    pub most: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presented {
    /// New, and recorded: the cache holds this many.
    Recorded(usize),
    Replayed,
    Full,
}

/// A ticket accepted, for the registers. `record` where the caller does not
/// record the authentication itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTicket {
    pub client: String,
    /// `HTTP/web.example.com@EXAMPLE.COM`, as the ticket names it.
    pub service: String,
    /// How the token came.
    pub via: String,
    /// The note of the authentication's record.
    pub note: String,
    pub record: bool,
}

/// `stats.recordAuthentication()` and `applications.seen()`.
pub trait AcceptorRecords: Send + Sync {
    fn accepted(&self, ticket: &ServiceTicket);
}

/// Which trust realm serves a Kerberos realm name.
pub trait Router: Send + Sync {
    fn trust_realm_for(&self, name: &str) -> Option<String>;
}

/// How a token came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked<'a> {
    pub via: &'a str,
    pub record: bool,
    /// The ticket was already routed to this realm.
    pub routed: bool,
}

/// What an accepted ticket and its Authenticator say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketFacts {
    pub cname: PrincipalName,
    pub crealm: String,
    pub sname: PrincipalName,
    pub realm: String,
    pub flags: Vec<String>,
    pub authtime: KrbTime,
    pub starttime: Option<KrbTime>,
    pub endtime: KrbTime,
    pub renew_till: Option<KrbTime>,
    pub authorization_data: Vec<AuthorizationEntry>,
    pub etype: i64,
    pub ctime: KrbTime,
    pub cusec: i64,
}

/// A context established.
#[derive(Clone)]
pub struct Context {
    pub client: String,
    pub ticket_flags: Vec<String>,
    pub auth_indicators: Vec<String>,
    pub gss: Option<GssChecksum>,
    pub initiator_subkey: Option<EncryptionKey>,
    pub acceptor_subkey: Option<EncryptionKey>,
    pub session_key: EncryptionKey,
    pub ticket: TicketFacts,
    /// The AP-REP in its GSS framing, where mutual authentication was asked
    /// for.
    pub reply: Option<Vec<u8>>,
    /// The trust realm that accepted it.
    pub trust_realm: String,
}

/// A refusal, and the KRB-ERROR that says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub error_code: ErrorCode,
    pub reply: Vec<u8>,
}

/// What became of a token.
pub struct Answer {
    pub checks: Vec<Check>,
    pub outcome: Result<Box<Context>, Refused>,
}

pub enum Outcome {
    Answered(Answer),
    /// Another trust realm serves the ticket's realm: ask there, `routed`.
    Elsewhere(String),
}

/// The acceptor of one trust realm.
pub struct Acceptor<'a> {
    /// The trust realm.
    pub id: &'a str,
    /// Its Kerberos realm's name.
    pub realm: &'a str,
    /// The Kerberos realms it serves.
    pub serves: &'a [String],
    pub service_domains: &'a [String],
    pub account: &'a AcceptorAccount,
    pub settings: &'a dyn KdcSettings,
    pub mode: &'a dyn KdcMode,
    pub clock: &'a dyn KdcClock,
    pub random: &'a dyn KdcRandom,
    pub database: &'a dyn Database,
    pub router: &'a dyn Router,
    pub replays: &'a dyn ReplayCache,
    pub claims: &'a dyn Claims,
    pub records: &'a dyn AcceptorRecords,
}

#[derive(Default)]
struct Checks(Vec<Check>);

impl Checks {
    fn add(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        self.0.push(Check {
            name: name.to_string(),
            ok,
            detail: Some(detail.into()),
        });
    }
}

/// Why it stopped: refused, or a fault (Node's `throw`).
enum Stop {
    Refused(Refused),
    Elsewhere(String),
    Failed(sts_kerberos::Krb5Error),
}

impl From<sts_kerberos::Krb5Error> for Stop {
    fn from(e: sts_kerberos::Krb5Error) -> Self {
        Stop::Failed(e)
    }
}

const NOT_A_REPLAY: &str = "not a replay";
const FOR_THIS_SERVICE: &str = "the ticket is for this service";
const KVNO: &str = "key version matches";
const CHECKSUM: &str = "0x8003 checksum parses";
const REPLAYED: &str = "this Authenticator has been seen before — a replay. \
    The triple (client, ctime, cusec) is what identifies one, per RFC 4120 \
    section 3.2.3.";

fn ms_of(time: KrbTime) -> i64 {
    time.0.saturating_mul(1000)
}

fn iso_ms(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(sts_core::time::iso)
        .unwrap_or_default()
}

fn or(list: &[String], none: &str, between: &str) -> String {
    if list.is_empty() {
        none.to_string()
    } else {
        list.join(between)
    }
}

/// The ticket of an AP-REQ, opened, and what it was opened with.
struct Opened {
    ticket: EncTicketPart,
    key: EncryptionKey,
    /// The profile of the ticket's own encryption.
    profile: &'static Enctype,
}

impl Acceptor<'_> {
    /// Answers one GSS InitialContextToken. An `Err` is a fault of this
    /// service's, not a verdict on the token.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn accept(
        &self,
        token: &[u8],
        asked: &Asked<'_>,
    ) -> Krb5Result<Outcome> {
        let mut checks = Checks::default();
        let outcome = match self.decide(token, asked, &mut checks).await {
            Ok(context) => Ok(Box::new(context)),
            Err(Stop::Refused(refused)) => Err(refused),
            Err(Stop::Elsewhere(id)) => return Ok(Outcome::Elsewhere(id)),
            Err(Stop::Failed(e)) => return Err(e),
        };
        Ok(Outcome::Answered(Answer {
            checks: checks.0,
            outcome,
        }))
    }

    /// The acceptor's own name, as components.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn service_principal(&self) -> Vec<String> {
        self.account.spn.split('/').map(String::from).collect()
    }

    // `errorReply()`, with the code that is recorded.
    fn refuse(
        &self,
        error_code: ErrorCode,
        code: i64,
        text: impl Into<String>,
    ) -> Stop {
        let text = text.into();
        tracing::info!(
            "krb5-service: refusing with {} — {text}",
            describe_error(code).name
        );
        let now = self.clock.now_ms();
        let name = PrincipalName {
            r#type: 3,
            name: self.service_principal(),
        };
        let stime = KrbTime(now.div_euclid(1000));
        let mut error = KrbError::new(code, stime, self.realm, name);
        error.susec = now.rem_euclid(1000) * 1000;
        error.e_text = Some(text);
        Stop::Refused(Refused {
            error_code,
            reply: error.encode(),
        })
    }

    async fn decide(
        &self,
        token: &[u8],
        asked: &Asked<'_>,
        checks: &mut Checks,
    ) -> Result<Context, Stop> {
        let ap_req = self.read(token, checks)?;
        if !asked.routed {
            self.route(&ap_req, checks)?;
        }
        let presented = ap_req.ticket.sname.name.join("/");
        let me = self.my_principal(&ap_req, &presented, checks)?;
        let opened = self.open_ticket(&ap_req, &me, checks)?;
        let authenticator =
            self.open_authenticator(&ap_req, &opened.ticket, checks)?;
        self.check_times(&opened.ticket, &authenticator, checks)?;
        self.once(&authenticator, checks).await?;
        let gss = self.read_checksum(&authenticator, checks)?;
        let mutual = ap_req.ap_options.contains(&MUTUAL_REQUIRED)
            || gss.as_ref().is_some_and(|g| g.flags & GSS_MUTUAL != 0);
        let ticket = opened.ticket;
        let client =
            format!("{}@{}", ticket.cname.name.join("/"), ticket.crealm);
        let service = format!("{presented}@{}", ap_req.ticket.realm);
        let wanted = &self.account.spn;
        self.records.accepted(&ServiceTicket {
            client: client.clone(),
            service,
            via: asked.via.to_string(),
            note: format!(
                "The ticket was for {wanted} and decrypted under this \
                 service's own key ({}).{}",
                opened.profile.name,
                if mutual {
                    ""
                } else {
                    " Mutual authentication was not requested, so the client \
                     has no proof it reached the real service."
                }
            ),
            record: asked.record,
        });
        let flags = ticket_flag_names(&ticket.flags);
        tracing::info!(
            "krb5-service: ACCEPTED {client} for {wanted} ({}, flags [{}]{})",
            opened.profile.name,
            flags.join(", "),
            if mutual {
                ", mutual authentication requested"
            } else {
                ""
            }
        );
        let carried = ticket.authorization_data.unwrap_or_default();
        let said = carried_indicators(&carried, &opened.key);
        if let Some(problem) = &said.problem {
            tracing::error!(
                "{}krb5-service: the ticket for {client} carries {problem}; \
                 its authentication indicators are ignored",
                tag(codes::STS_KRB_0153)
            );
        }
        let (acceptor_subkey, reply) = if mutual {
            let (subkey, reply) =
                self.answer(&ticket.key, opened.profile, &authenticator)?;
            (Some(subkey), Some(reply))
        } else {
            (None, None)
        };
        Ok(Context {
            client,
            ticket_flags: flags.clone(),
            auth_indicators: said.indicators,
            gss,
            initiator_subkey: authenticator.subkey,
            acceptor_subkey,
            session_key: ticket.key,
            ticket: TicketFacts {
                cname: ticket.cname,
                crealm: ticket.crealm,
                sname: ap_req.ticket.sname,
                realm: ap_req.ticket.realm,
                flags,
                authtime: ticket.authtime,
                starttime: ticket.starttime,
                endtime: ticket.endtime,
                renew_till: ticket.renew_till,
                authorization_data: carried,
                etype: ap_req.ticket.enc_part.etype,
                ctime: authenticator.ctime,
                cusec: authenticator.cusec,
            },
            reply,
            trust_realm: self.id.to_string(),
        })
    }

    // The token, down to its AP-REQ.
    fn read(&self, bytes: &[u8], checks: &mut Checks) -> Result<ApReq, Stop> {
        let most = self.settings.number("krb5.serviceMaxTokenBytes");
        if bytes.len() as f64 > most {
            return Err(self.refuse(
                codes::STS_KRB_0063,
                60,
                format!(
                    "the token is {} bytes, over this service's limit",
                    bytes.len()
                ),
            ));
        }
        let framing = "GSS InitialContextToken";
        let token = match gss::decode_initial_context_token(bytes) {
            Ok(token) => token,
            Err(e) => {
                checks.add(framing, false, e.message());
                return Err(self.refuse(codes::STS_KRB_0064, 60, e.message()));
            }
        };
        let kind = token.tok_id_name.as_deref();
        checks.add(
            framing,
            true,
            format!(
                "mechanism {}, token id {}",
                token.mech_oid,
                kind.map_or_else(|| to_hex(&token.tok_id), String::from)
            ),
        );
        let is_ap_req = "token is an AP-REQ";
        if token.tok_id != gss::TOK_ID_AP_REQ {
            let what = kind.unwrap_or("unrecognised");
            checks.add(is_ap_req, false, format!("it is {what}"));
            return Err(self.refuse(
                codes::STS_KRB_0065,
                40,
                format!(
                    "this service accepts an AP-REQ; it was sent {}",
                    kind.unwrap_or("something else")
                ),
            ));
        }
        checks.0.push(Check {
            name: is_ap_req.to_string(),
            ok: true,
            detail: None,
        });
        match ApReq::read(&token.inner) {
            Ok(ap_req) => {
                let options = ap_option_names(&ap_req.ap_options);
                checks.add(
                    "AP-REQ decodes",
                    true,
                    format!("ap-options: {}", or(&options, "(none)", ", ")),
                );
                Ok(ap_req)
            }
            Err(e) => {
                checks.add("AP-REQ decodes", false, e.message());
                Err(self.refuse(
                    codes::STS_KRB_0066,
                    60,
                    format!("the AP-REQ does not decode: {e}"),
                ))
            }
        }
    }

    // THE TRUST REALM THAT SERVES THE TICKET'S REALM ANSWERS. An address
    // under a realm's own path answers for that realm only.
    fn route(&self, ap_req: &ApReq, checks: &mut Checks) -> Result<(), Stop> {
        let from = &ap_req.ticket.realm;
        let target = self.router.trust_realm_for(from);
        let serves = or(self.serves, "no Kerberos realm", " and ");
        if self.id != DEFAULT_ID {
            if self.serves.contains(from) && target.as_deref() == Some(self.id)
            {
                return Ok(());
            }
            checks.add(
                "the ticket is from a realm this address serves",
                false,
                format!(
                    "it is from {from}, and trust realm \"{}\" serves \
                     {serves}",
                    self.id
                ),
            );
            return Err(self.refuse(
                codes::STS_KRB_0126,
                35,
                format!(
                    "this ticket is from {from}; this address serves {serves}"
                ),
            ));
        }
        match target {
            Some(id) if id == DEFAULT_ID => Ok(()),
            Some(id) => Err(Stop::Elsewhere(id)),
            None => {
                checks.add(
                    "the ticket is from a realm this service serves",
                    false,
                    format!(
                        "it is from {from}, and this service serves {serves}"
                    ),
                );
                Err(self.refuse(
                    codes::STS_KRB_0126,
                    35,
                    format!(
                        "this ticket is from {from}; this service serves \
                         {serves}"
                    ),
                ))
            }
        }
    }

    // The principal the ticket is for, where it is this service.
    fn my_principal(
        &self,
        ap_req: &ApReq,
        presented: &str,
        checks: &mut Checks,
    ) -> Result<Principal, Stop> {
        let wanted = &self.account.spn;
        let named = &ap_req.ticket.sname.name;
        let found = self
            .database
            .find_or_create_service(named, &ap_req.ticket.realm);
        let another = found.is_some();
        if let Some(me) =
            found.filter(|p| presented == wanted || p.auto_created)
        {
            checks.add(
                FOR_THIS_SERVICE,
                true,
                if presented == wanted {
                    presented.to_string()
                } else {
                    format!(
                        "{presented} (registered on demand for a host this \
                         service answers on; its canonical name is {wanted})"
                    )
                },
            );
            return Ok(me);
        }
        let AcceptorAccount {
            available, reason, ..
        } = self.account;
        let why = if another {
            "that is another account's SPN, configured in this realm with \
             its own key"
                .to_string()
        } else if !available && presented == wanted {
            format!("this service holds no key for its own name: {reason}")
        } else if !self.mode.auto_creates() {
            format!(
                "this service answers only on its configured name (product \
                 mode registers no SPN on demand){}",
                if *available {
                    String::new()
                } else {
                    format!(", and holds no key for that either: {reason}")
                }
            )
        } else {
            format!(
                "this service answers only on {}",
                or(self.service_domains, "(nothing configured)", ", ")
            )
        };
        checks.add(
            FOR_THIS_SERVICE,
            false,
            format!("it is for {presented}, not {wanted} — {why}"),
        );
        Err(self.refuse(
            codes::STS_KRB_0067,
            35,
            format!(
                "this ticket is for {presented}; this service is {wanted} — \
                 {why}"
            ),
        ))
    }

    fn open_ticket(
        &self,
        ap_req: &ApReq,
        me: &Principal,
        checks: &mut Checks,
    ) -> Result<Opened, Stop> {
        let sealed = &ap_req.ticket.enc_part;
        let now = self.clock.now_ms();
        let other = sealed.kvno.filter(|kvno| *kvno != me.kvno);
        let kept = other.and_then(|kvno| {
            let etype = sealed.etype;
            let (key, _) = retained_key(me, etype, Some(kvno), now, self.mode)?;
            let until = me
                .retained
                .iter()
                .filter(|one| one.kvno == kvno && one.expires_at > now)
                .find(|one| one.keys.contains_key(&etype))?
                .expires_at;
            Some((key.to_vec(), kvno, until))
        });
        if let (Some(kvno), None) = (other, &kept) {
            let held: Vec<String> = me
                .retained
                .iter()
                .filter(|one| one.expires_at > now)
                .map(|one| one.kvno.to_string())
                .collect();
            let (shown, said) = if held.is_empty() {
                (String::new(), String::new())
            } else {
                let held = held.join(", ");
                (
                    format!(" (and keeps previous kvno {held})"),
                    format!(" and keeps previous version {held}"),
                )
            };
            checks.add(
                KVNO,
                false,
                format!(
                    "the ticket names kvno {kvno} and this service holds \
                     kvno {}{shown}",
                    me.kvno
                ),
            );
            return Err(self.refuse(
                codes::STS_KRB_0068,
                44,
                format!(
                    "the ticket was encrypted with key version {kvno} and \
                     this service holds version {}{said} — the keytab is out \
                     of date with the account's password",
                    me.kvno
                ),
            ));
        }
        checks.add(
            KVNO,
            true,
            match &kept {
                Some((_, kvno, until)) => format!(
                    "kvno {kvno}, a PREVIOUS version this service still \
                     keeps until {} (current kvno {})",
                    iso_ms(*until),
                    me.kvno
                ),
                None => format!("kvno {}", me.kvno),
            },
        );
        let profile = Enctype::by_id(sealed.etype)?;
        let decrypts = "ticket decrypts with this service's key";
        let opened = match kept {
            Some((key, ..)) => Ok(key),
            None => self.database.long_term_key(me, sealed.etype, self.mode),
        }
        .and_then(|key| {
            let usage = key_usage::KDC_REP_TICKET;
            let plain = profile.decrypt(&key, usage, &sealed.cipher)?;
            Ok((EncTicketPart::read(&plain)?, key))
        });
        match opened {
            Ok((ticket, key)) => {
                let how = format!("{}, key usage 2", profile.name);
                checks.add(decrypts, true, how);
                Ok(Opened {
                    ticket,
                    key: EncryptionKey::new(sealed.etype, key),
                    profile,
                })
            }
            Err(e) => {
                checks.add(decrypts, false, e.message());
                Err(self.refuse(
                    codes::STS_KRB_0069,
                    31,
                    format!(
                        "the ticket does not decrypt with this service's \
                         key: {e}"
                    ),
                ))
            }
        }
    }

    // The Authenticator, and that it speaks for the ticket's client with
    // keys this service uses.
    fn open_authenticator(
        &self,
        ap_req: &ApReq,
        ticket: &EncTicketPart,
        checks: &mut Checks,
    ) -> Result<Authenticator, Stop> {
        let sealed = &ap_req.authenticator;
        let profile = Enctype::by_id(sealed.etype)?;
        let decrypts = "Authenticator decrypts with the session key";
        let usage = key_usage::AP_REQ_AUTH;
        let authenticator = profile
            .decrypt(&ticket.key.key, usage, &sealed.cipher)
            .and_then(|plain| Authenticator::read(&plain));
        let authenticator = match authenticator {
            Ok(authenticator) => authenticator,
            Err(e) => {
                checks.add(decrypts, false, e.message());
                return Err(self.refuse(
                    codes::STS_KRB_0070,
                    31,
                    format!(
                        "the Authenticator does not decrypt with the \
                         ticket's session key at key usage 11: {e}"
                    ),
                ));
            }
        };
        checks.add(decrypts, true, "key usage 11");
        let subkey = authenticator.subkey.as_ref().map(|k| k.etype);
        let withheld = if self.mode.permits_etype(ticket.key.etype) {
            subkey.filter(|etype| !self.mode.permits_etype(*etype))
        } else {
            Some(ticket.key.etype)
        };
        if let Some(etype) = withheld {
            let name = etype_name(etype);
            checks.add(
                "no key of an enctype product mode withholds",
                false,
                name.clone(),
            );
            let which = if etype == ticket.key.etype {
                "ticket's session key"
            } else {
                "Authenticator's subkey"
            };
            return Err(self.refuse(
                codes::STS_KRB_0158,
                14,
                format!(
                    "the {which} is {name}, which this service does not use \
                     in product mode (RFC 8429 deprecates it)"
                ),
            ));
        }
        let same = "Authenticator and ticket name the same client";
        let says = authenticator.cname.name.join("/");
        let named = ticket.cname.name.join("/");
        if says != named || authenticator.crealm != ticket.crealm {
            checks.add(
                same,
                false,
                format!(
                    "the Authenticator says {says}, the ticket says {named}"
                ),
            );
            return Err(self.refuse(
                codes::STS_KRB_0071,
                36,
                "the Authenticator and the ticket name different clients",
            ));
        }
        checks.add(same, true, format!("{named}@{}", ticket.crealm));
        Ok(authenticator)
    }

    fn check_times(
        &self,
        ticket: &EncTicketPart,
        authenticator: &Authenticator,
        checks: &mut Checks,
    ) -> Result<(), Stop> {
        let now = self.clock.now_ms();
        let tolerance = self.settings.number("krb5.clockSkew");
        let out = now.saturating_sub(ms_of(authenticator.ctime));
        let out = out.saturating_abs() as f64 / 1000.0;
        let shown = (out + 0.5).floor();
        let within = "clock skew within tolerance";
        if out > tolerance {
            checks.add(
                within,
                false,
                format!("{shown}s against a {tolerance}s tolerance"),
            );
            return Err(self.refuse(
                codes::STS_KRB_0072,
                37,
                format!(
                    "the Authenticator's clock is {shown} seconds from this \
                     service's (tolerance {tolerance}s)"
                ),
            ));
        }
        checks.add(within, true, format!("{shown}s"));
        let window = "ticket is inside its validity window";
        // RFC 4120 section 3.2.3: KRB_AP_ERR_TKT_NYV.
        let skew = (tolerance * 1000.0) as i64;
        if let Some(why) = not_yet_valid(ticket, now, skew) {
            let start = ticket.starttime.unwrap_or(ticket.authtime).iso();
            checks.add(window, false, format!("it {why}; it starts {start}"));
            return Err(self.refuse(
                codes::STS_KRB_0279,
                33,
                format!("the ticket {why}"),
            ));
        }
        let end = ticket.endtime.iso();
        if ms_of(ticket.endtime) <= now {
            checks.add(window, false, format!("it expired at {end}"));
            return Err(self.refuse(
                codes::STS_KRB_0073,
                32,
                format!("the ticket expired at {end}"),
            ));
        }
        checks.add(window, true, format!("until {end}"));
        Ok(())
    }

    // Here and on every node: an Authenticator is accepted once.
    async fn once(
        &self,
        authenticator: &Authenticator,
        checks: &mut Checks,
    ) -> Result<(), Stop> {
        let key = format!(
            "{}/{}/{}/{}",
            authenticator.crealm,
            authenticator.cname.name.join("/"),
            ms_of(authenticator.ctime),
            authenticator.cusec
        );
        let window = self.settings.number("krb5.clockSkew") * 2.0;
        let most = self.settings.number("krb5.replayCacheMaxEntries");
        let seen = Seen {
            now_ms: self.clock.now_ms(),
            window_ms: window * 1000.0,
            most,
        };
        let held = match self.replays.present(&key, seen) {
            Presented::Recorded(held) => held,
            Presented::Replayed => {
                checks.add(
                    NOT_A_REPLAY,
                    false,
                    "this Authenticator (client, ctime, cusec) has been seen \
                     before",
                );
                return Err(self.refuse(codes::STS_KRB_0074, 34, REPLAYED));
            }
            Presented::Full => {
                checks.add(
                    NOT_A_REPLAY,
                    false,
                    format!(
                        "the replay cache holds its maximum of {most} \
                         Authenticators, every one still inside the replay \
                         window"
                    ),
                );
                return Err(self.refuse(
                    codes::STS_KRB_0075,
                    60,
                    format!(
                        "this acceptor's replay cache is full ({most} \
                         Authenticators seen in the last {window} seconds, \
                         krb5.replayCacheMaxEntries). It refuses a new \
                         Authenticator rather than forgetting one that could \
                         still be replayed; retry shortly."
                    ),
                ));
            }
        };
        let ttl = window * 1000.0 + CLAIM_SKEW_MS;
        match self.claims.claim(CLAIM_SCOPE, &key, self.id, ttl).await {
            Ok(_) => {}
            Err(ClaimRefused::Held) => {
                checks.add(
                    NOT_A_REPLAY,
                    false,
                    "this Authenticator (client, ctime, cusec) was already \
                     accepted by another node against the same store",
                );
                tracing::warn!(
                    "{}krb5-service: an Authenticator this process had not \
                     seen was ALREADY ACCEPTED by another node — a replay \
                     delivered to a different node.",
                    tag(codes::STS_KRB_0116)
                );
                return Err(self.refuse(codes::STS_KRB_0116, 34, REPLAYED));
            }
            Err(ClaimRefused::Store(why)) => {
                self.replays.forget(&key);
                let or = |none: &str| {
                    if why.is_empty() {
                        none.to_string()
                    } else {
                        why.clone()
                    }
                };
                checks.add(
                    NOT_A_REPLAY,
                    false,
                    format!(
                        "whether this Authenticator was already accepted \
                         could not be asked of the claim store ({})",
                        or("no reason")
                    ),
                );
                tracing::error!(
                    "{}krb5-service: the claim store could not be asked \
                     about an Authenticator ({}). It is refused.",
                    tag(codes::STS_KRB_0117),
                    or("no reason given")
                );
                return Err(self.refuse(
                    codes::STS_KRB_0117,
                    60,
                    "this acceptor could not confirm the Authenticator is \
                     not a replay; retry shortly.",
                ));
            }
        }
        checks.add(
            NOT_A_REPLAY,
            true,
            format!(
                "the cache holds {held} recent Authenticator(s), and no node \
                 against the store has accepted this one"
            ),
        );
        Ok(())
    }

    // The 0x8003 "checksum". An Authenticator with none at all goes on.
    fn read_checksum(
        &self,
        authenticator: &Authenticator,
        checks: &mut Checks,
    ) -> Result<Option<GssChecksum>, Stop> {
        let Some(cksum) = &authenticator.cksum else {
            checks.add(
                CHECKSUM,
                false,
                "the Authenticator carries no checksum at all",
            );
            return Ok(None);
        };
        if cksum.r#type != gss::CHECKSUM_TYPE_GSS {
            checks.add(
                CHECKSUM,
                false,
                format!(
                    "the checksum is type {}, not 0x8003 (32771) — a GSS \
                     caller must send the channel-bindings-and-flags \
                     structure",
                    cksum.r#type
                ),
            );
            return Err(self.refuse(
                codes::STS_KRB_0077,
                50,
                format!(
                    "checksum type {} is not appropriate here; a GSS AP-REQ \
                     carries type 32771 (0x8003)",
                    cksum.r#type
                ),
            ));
        }
        match gss::parse_gss_checksum(&cksum.checksum) {
            Ok(info) => {
                checks.add(
                    CHECKSUM,
                    true,
                    format!(
                        "flags: {}{}",
                        or(&info.flag_names, "(none)", "|"),
                        if info.has_channel_bindings {
                            ", with channel bindings"
                        } else {
                            ", no channel bindings"
                        }
                    ),
                );
                Ok(Some(info))
            }
            Err(e) => {
                checks.add(CHECKSUM, false, e.message());
                Err(self.refuse(
                    codes::STS_KRB_0076,
                    50,
                    format!(
                        "the Authenticator's 0x8003 checksum is malformed: \
                         {e}"
                    ),
                ))
            }
        }
    }

    // The AP-REP, with a subkey of this side's. NODE SEALS IT WITH THE
    // PROFILE OF THE TICKET'S OWN ENCRYPTION, not the session key's, so
    // where the two differ this fails or answers as Node does.
    fn answer(
        &self,
        session: &EncryptionKey,
        profile: &Enctype,
        authenticator: &Authenticator,
    ) -> Krb5Result<(EncryptionKey, Vec<u8>)> {
        let subkey = EncryptionKey::new(
            session.etype,
            self.random.bytes(profile.key_bytes)?,
        );
        let sequence = self
            .random
            .bytes(4)?
            .iter()
            .fold(0_i64, |all, byte| (all << 8) | i64::from(*byte));
        let part = EncApRepPart {
            ctime: authenticator.ctime,
            cusec: authenticator.cusec,
            subkey: Some(subkey.clone()),
            seq_number: Some(sequence & 0x7fff_ffff),
        };
        let usage = key_usage::AP_REP_ENCPART;
        let cipher =
            profile.encrypt(&session.key, usage, &part.encode(), None)?;
        let reply = ApRep {
            pvno: 5,
            msg_type: 15,
            enc_part: EncryptedData::new(session.etype, None, cipher),
        };
        let framed = gss::encode_initial_context_token(
            gss::TOK_ID_AP_REP,
            &reply.encode(),
        );
        Ok((subkey, framed))
    }
}
