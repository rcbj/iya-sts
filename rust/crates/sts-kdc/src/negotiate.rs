// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPNEGO OVER HTTP (`kerberos/spnego_exchange.js`; RFC 4559, RFC 4178):
//! an `Authorization: Negotiate` header read, its Kerberos token given to
//! the [`acceptor`](crate::acceptor), and the answer's status, token and
//! headers.
//!
//! One round is the usual exchange. A door that asks for the client's MIC
//! (`want_mic`) keeps the negotiation until the next request, under the
//! digest of a cookie of this browser's own, never the cookie; a
//! continuation without the cookie is matched by the one key its MIC
//! verifies under. A pending negotiation is TAKEN, never read and then
//! deleted, and its end is a cluster claim: it is completed once.
//!
//! Node's `lastExchange()` is not here: nothing reads it.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::secrets::{credential_digest, node_base64};
use sts_kerberos::gss::{self, MicVerdict, Role};
use sts_kerberos::messages::EncryptionKey;
use sts_kerberos::primitives::{from_hex, to_hex};
use sts_kerberos::spnego::{
    self, MicRequirement, NegTokenResp, NegotiationToken, KRB5_MECH_OID,
    MS_KRB5_MECH_OID, NEG_STATE_ACCEPT_COMPLETED, NEG_STATE_ACCEPT_INCOMPLETE,
    NEG_STATE_REJECT, NEG_STATE_REQUEST_MIC,
};
use sts_kerberos::Krb5Result;

use crate::acceptor::{Answer, Asked, Check};
use crate::kdc::ports::{KdcFuture, KdcRandom};
use crate::ports::{KdcClock, KdcSettings};

/// The mechanisms performed here.
pub const SUPPORTED_MECHS: [&str; 2] = [KRB5_MECH_OID, MS_KRB5_MECH_OID];
/// The cookie that ties a request-mic round to its browser.
pub const PENDING_COOKIE: &str = "sts_spnego_negotiation";
/// The cluster claim a pending negotiation is completed through.
pub const CLAIM_SCOPE: &str = "spnego.continuation";
const VIA: &str = "SPNEGO over HTTP (RFC 4559)";

/// How a round ended (`OUTCOMES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    NoAuthorization,
    WrongScheme,
    EmptyToken,
    Undecodable,
    NoCommonMechanism,
    NoMechToken,
    NonKerberosMechanism,
    AcceptorThrew,
    TicketRefused,
    BadMechListMic,
    MicRequired,
    RequestMic,
    NoPendingContinuation,
    ContinuationNoMic,
    Accepted,
}

impl Code {
    // A hot path: a constant; no span.
    pub fn as_str(self) -> &'static str {
        match self {
            Code::NoAuthorization => "no-authorization",
            Code::WrongScheme => "wrong-scheme",
            Code::EmptyToken => "empty-token",
            Code::Undecodable => "undecodable",
            Code::NoCommonMechanism => "no-common-mechanism",
            Code::NoMechToken => "no-mech-token",
            Code::NonKerberosMechanism => "non-kerberos-mechanism",
            Code::AcceptorThrew => "acceptor-threw",
            Code::TicketRefused => "ticket-refused",
            Code::BadMechListMic => "bad-mech-list-mic",
            Code::MicRequired => "mic-required",
            Code::RequestMic => "request-mic",
            Code::NoPendingContinuation => "no-pending-continuation",
            Code::ContinuationNoMic => "continuation-no-mic",
            Code::Accepted => "accepted",
        }
    }

    /// Whether the negotiation is over.
    // A hot path: a constant; no span.
    pub fn terminal(self) -> bool {
        !matches!(
            self,
            Code::NoAuthorization | Code::NoMechToken | Code::RequestMic
        )
    }
}

/// What a request carries that a negotiation reads.
#[derive(Debug, Clone, Default)]
pub struct Presented {
    /// The Authorization header, or ''.
    pub authorization: String,
    /// The Cookie header, or ''.
    pub cookie: String,
    /// The client's address.
    pub address: String,
}

/// One door's way of negotiating.
#[derive(Debug, Clone, Default)]
pub struct Door {
    /// The door's address, which a pending negotiation belongs to.
    pub name: String,
    /// The mechanisms it performs; `None` is [`SUPPORTED_MECHS`].
    pub supported: Option<Vec<String>>,
    pub want_mic: bool,
    pub mutual_off: bool,
    /// How the token came, for the records; '' is the usual sentence.
    pub via: String,
    /// The acceptor records the authentication.
    pub record: bool,
}

/// An encryption key as a pending row keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRow {
    pub etype: i64,
    pub key: String,
}

impl KeyRow {
    fn of(key: &EncryptionKey) -> KeyRow {
        KeyRow {
            etype: key.etype,
            key: to_hex(&key.key),
        }
    }
}

/// A negotiation waiting for its client's MIC: `spnego.pending`'s row,
/// which a node of either runtime reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub at: i64,
    /// The digest of the cookie's value.
    #[serde(default)]
    pub id: String,
    pub door: String,
    #[serde(default)]
    pub address: String,
    pub mech_list_der: String,
    pub selected: String,
    pub initiator_key: Option<KeyRow>,
    pub acceptor_subkey: Option<KeyRow>,
    #[serde(default)]
    pub client: String,
    pub ticket_flags: Option<Vec<String>>,
    #[serde(default)]
    pub auth_indicators: Vec<String>,
    #[serde(default)]
    pub mutual_off: bool,
}

/// The realm's pending negotiations.
pub trait PendingStore: Send + Sync {
    /// Drops those older than `ttl_ms`, then the oldest past `most`.
    fn prune(&self, now_ms: i64, ttl_ms: f64, most: f64);
    fn put(&self, key: &str, pending: &Pending);
    /// Removes one and answers it: ONE step, so it is taken once.
    fn take(&self, key: &str) -> Option<Pending>;
    fn all(&self) -> Vec<(String, Pending)>;
}

/// The Kerberos acceptor behind a door. An `Err` is a fault.
pub trait Accepts: Send + Sync {
    fn accept<'a>(
        &'a self,
        token: &'a [u8],
        asked: Asked<'a>,
    ) -> KdcFuture<'a, Result<Answer, String>>;
}

/// The verdict on one request.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub code: Code,
    pub status: u16,
    pub www_authenticate: String,
    pub reason: String,
    pub error_code: Option<ErrorCode>,
    pub checks: Option<Vec<Check>>,
    /// `name@REALM`, of a ticket accepted.
    pub client: Option<String>,
    pub ticket_flags: Vec<String>,
    pub auth_indicators: Vec<String>,
    pub selected: Option<String>,
    pub requirement: Option<MicRequirement>,
    pub mic_verified: bool,
    /// A bare Kerberos token, with no negotiation around it.
    pub raw_kerberos: bool,
    pub mutual_off: bool,
    pub continuation: bool,
    /// The answer proves this service to the client.
    pub mutual: bool,
    /// The cookie to set, for a round that goes on.
    pub pending_id: Option<String>,
    /// The cookie's negotiation is over: clear it.
    pub pending_spent: bool,
}

impl Verdict {
    fn new(code: Code, www_authenticate: String, reason: String) -> Verdict {
        Verdict {
            code,
            status: if code == Code::Accepted { 200 } else { 401 },
            www_authenticate,
            reason,
            error_code: None,
            checks: None,
            client: None,
            ticket_flags: Vec::new(),
            auth_indicators: Vec::new(),
            selected: None,
            requirement: None,
            mic_verified: false,
            raw_kerberos: false,
            mutual_off: false,
            continuation: false,
            mutual: false,
            pending_id: None,
            pending_spent: false,
        }
    }

    // A hot path: a comparison; no span.
    pub fn ok(&self) -> bool {
        self.code == Code::Accepted
    }

    fn coded(mut self, code: ErrorCode) -> Verdict {
        self.error_code = Some(code);
        self
    }

    fn checked(mut self, checks: Vec<Check>) -> Verdict {
        self.checks = Some(checks);
        self
    }

    fn spent(mut self, spent: bool) -> Verdict {
        self.pending_spent = spent;
        self
    }

    fn over(mut self, selected: &str) -> Verdict {
        self.selected = Some(selected.to_string());
        self
    }
}

/// The names a refused browser is told, so that it can ask for the right
/// ticket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    /// `HTTP/web.example.com`.
    pub spn: String,
    pub realm: String,
    /// `ADVERTISED_SERVICE_HOSTS`: none where no SPN is made on demand.
    pub hosts: Vec<String>,
}

/// One realm's negotiation.
pub struct Negotiator<'a> {
    /// The trust realm.
    pub id: &'a str,
    pub names: &'a Names,
    pub settings: &'a dyn KdcSettings,
    pub clock: &'a dyn KdcClock,
    pub random: &'a dyn KdcRandom,
    pub acceptor: &'a dyn Accepts,
    pub pending: &'a dyn PendingStore,
    pub claims: &'a dyn Claims,
}

/// JavaScript's `\s`.
fn is_space(c: char) -> bool {
    c != '\u{85}' && (c.is_whitespace() || c == '\u{feff}')
}

/// What `/^Negotiate\s+([A-Za-z0-9+/=]*)\s*$/i` finds in a trimmed header:
/// its token, `Err` with the scheme where it is not one.
fn token_of(header: &str) -> Result<&str, String> {
    let trimmed = header.trim_matches(is_space);
    let scheme = "negotiate";
    let token = trimmed
        .get(..scheme.len())
        .filter(|start| start.eq_ignore_ascii_case(scheme))
        .map(|_| &trimmed[scheme.len()..])
        .filter(|rest| rest.starts_with(is_space))
        .map(|rest| rest.trim_start_matches(is_space))
        .filter(|token| {
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        });
    token.ok_or_else(|| match header.split(is_space).next() {
        None | Some("") => "(none)".to_string(),
        Some(scheme) => scheme.to_string(),
    })
}

fn negotiate_header(token: &[u8]) -> String {
    format!("Negotiate {}", STANDARD.encode(token))
}

fn pending_key(door: &str, digest: &str) -> String {
    format!("{door}|{digest}")
}

/// `pendingIdOf()`: the last well-formed cookie of that name.
fn pending_id_of(cookie: &str) -> Option<&str> {
    cookie
        .split(';')
        .filter_map(|one| one.split_once('='))
        .filter(|(name, _)| name.trim_matches(is_space) == PENDING_COOKIE)
        .map(|(_, value)| value.trim_matches(is_space))
        .rfind(|value| {
            (16..=64).contains(&value.len())
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
}

fn verify_continuation(entry: &Pending, mic: &[u8]) -> Krb5Result<MicVerdict> {
    let Some(key) = &entry.initiator_key else {
        return Err(sts_kerberos::Krb5Error::new(
            "the pending negotiation holds no key",
        ));
    };
    spnego::verify_mech_list_mic(
        &from_hex(&key.key)?,
        key.etype,
        mic,
        &from_hex(&entry.mech_list_der)?,
    )
}

const BAD_MIC: &str = "the mechListMIC does not verify";

// The sentence of a MIC that does not verify; `None` where it does.
fn mic_problem(verdict: &Krb5Result<MicVerdict>) -> Option<String> {
    match verdict {
        Ok(v) if v.ok => None,
        Ok(_) => Some(BAD_MIC.to_string()),
        Err(e) if e.message().is_empty() => Some(BAD_MIC.to_string()),
        Err(e) => Some(format!("{BAD_MIC}: {e}")),
    }
}

/// An accepted context, on its way out.
struct Established<'a> {
    client: String,
    ticket_flags: Vec<String>,
    auth_indicators: Vec<String>,
    acceptor_subkey: Option<EncryptionKey>,
    checks: Vec<Check>,
    reply: Option<Vec<u8>>,
    selected: &'a str,
    mech_list_der: Option<&'a [u8]>,
    requirement: MicRequirement,
    raw_kerberos: bool,
    mic_verified: bool,
    mutual_off: bool,
    continuation: bool,
}

impl Negotiator<'_> {
    /// Answers one request at a door. An `Err` is a fault of this
    /// service's.
    #[tracing::instrument(level = "debug", skip_all, fields(door = door.name))]
    pub async fn negotiate(
        &self,
        request: &Presented,
        door: &Door,
    ) -> Krb5Result<Verdict> {
        if request.authorization.is_empty() {
            tracing::info!(
                "krb5-spnego: no Authorization header at {} — answering 401 \
                 with a bare Negotiate challenge",
                door.name
            );
            return Ok(Verdict::new(
                Code::NoAuthorization,
                "Negotiate".to_string(),
                "no Authorization header; challenged".to_string(),
            )
            .coded(codes::STS_KRB_0082));
        }
        let token = match token_of(&request.authorization) {
            Ok(token) => token,
            Err(scheme) => {
                tracing::info!(
                    "krb5-spnego: refusing Authorization scheme {scheme} at \
                     {}",
                    door.name
                );
                return Ok(Verdict::new(
                    Code::WrongScheme,
                    "Negotiate".to_string(),
                    format!("Authorization scheme {scheme}"),
                )
                .coded(codes::STS_KRB_0083));
            }
        };
        if token.is_empty() {
            return Ok(Verdict::new(
                Code::EmptyToken,
                "Negotiate".to_string(),
                "an empty Negotiate token".to_string(),
            )
            .coded(codes::STS_KRB_0084));
        }
        let bytes = node_base64(token);
        match spnego::decode_negotiation_token(&bytes) {
            Err(e) => self.reject(
                Code::Undecodable,
                codes::STS_KRB_0085,
                format!("the Negotiate token does not decode: {e}"),
            ),
            Ok(NegotiationToken::Resp(resp)) => {
                self.continuation(request, &door.name, &resp).await
            }
            Ok(NegotiationToken::RawKerberos(_)) => {
                let first = First {
                    token: &bytes,
                    selected: KRB5_MECH_OID,
                    offered: None,
                };
                self.first(request, door, first).await
            }
            Ok(NegotiationToken::Init(init)) => {
                let performs = |mech: &&String| match &door.supported {
                    Some(only) => only.contains(mech),
                    None => SUPPORTED_MECHS.contains(&mech.as_str()),
                };
                let Some(selected) = init.mech_types.iter().find(performs)
                else {
                    return self.reject(
                        Code::NoCommonMechanism,
                        codes::STS_KRB_0086,
                        "no mechanism in common",
                    );
                };
                let Some(token) = &init.mech_token else {
                    let asked = spnego::encode_neg_token_resp(
                        Some(NEG_STATE_ACCEPT_INCOMPLETE),
                        Some(selected),
                        None,
                        None,
                    )?;
                    return Ok(Verdict::new(
                        Code::NoMechToken,
                        negotiate_header(&asked),
                        "no optimistic mechToken; asked for one".to_string(),
                    )
                    .over(selected)
                    .coded(codes::STS_KRB_0087));
                };
                if !spnego::is_kerberos_mech(selected) {
                    let refused = self.reject(
                        Code::NonKerberosMechanism,
                        codes::STS_KRB_0088,
                        "the selected mechanism is not one this service \
                         performs",
                    )?;
                    return Ok(refused.over(selected));
                }
                let first = First {
                    token,
                    selected,
                    offered: Some(Offered {
                        mechs: &init.mech_types,
                        der: init.mech_list_der.as_deref().unwrap_or(&[]),
                        mic: init.mech_list_mic.as_deref(),
                    }),
                };
                self.first(request, door, first).await
            }
        }
    }

    fn reject(
        &self,
        code: Code,
        error_code: ErrorCode,
        reason: impl Into<String>,
    ) -> Krb5Result<Verdict> {
        let token = spnego::encode_neg_token_resp(
            Some(NEG_STATE_REJECT),
            None,
            None,
            None,
        )?;
        let header = negotiate_header(&token);
        Ok(Verdict::new(code, header, reason.into()).coded(error_code))
    }

    // The client's first token, whose Kerberos half is accepted or not.
    async fn first(
        &self,
        request: &Presented,
        door: &Door,
        first: First<'_>,
    ) -> Krb5Result<Verdict> {
        let asked = Asked {
            via: if door.via.is_empty() { VIA } else { &door.via },
            record: door.record,
            routed: false,
        };
        let answer = match self.acceptor.accept(first.token, asked).await {
            Ok(answer) => answer,
            Err(why) => {
                tracing::error!(
                    "{}krb5-spnego: the acceptor threw: {why}",
                    tag(codes::STS_KRB_0089)
                );
                return self.reject(
                    Code::AcceptorThrew,
                    codes::STS_KRB_0089,
                    format!("the Kerberos acceptor failed: {why}"),
                );
            }
        };
        let checks = answer.checks;
        let context = match answer.outcome {
            Ok(context) => *context,
            Err(refused) => {
                let error = gss::encode_initial_context_token(
                    gss::TOK_ID_KRB_ERROR,
                    &refused.reply,
                );
                let token = spnego::encode_neg_token_resp(
                    Some(NEG_STATE_REJECT),
                    Some(first.selected),
                    Some(&error),
                    None,
                )?;
                return Ok(Verdict::new(
                    Code::TicketRefused,
                    negotiate_header(&token),
                    "the Kerberos AP-REQ was refused".to_string(),
                )
                .over(first.selected)
                .checked(checks)
                .coded(refused.error_code));
            }
        };
        let requirement = match &first.offered {
            None => MicRequirement {
                required: false,
                reason: "There is no mechanism list to protect: this was a \
                         bare Kerberos token with no negotiation around it."
                    .to_string(),
            },
            Some(offered) => {
                spnego::mic_requirement(offered.mechs, Some(first.selected))
            }
        };
        let initiator_key = context
            .initiator_subkey
            .as_ref()
            .unwrap_or(&context.session_key);
        let mut mic_verified = false;
        if let Some(offered) = &first.offered {
            if let Some(mic) = offered.mic {
                let verdict = spnego::verify_mech_list_mic(
                    &initiator_key.key,
                    initiator_key.etype,
                    mic,
                    offered.der,
                );
                if let Some(problem) = mic_problem(&verdict) {
                    let refused = self.reject(
                        Code::BadMechListMic,
                        codes::STS_KRB_0091,
                        problem,
                    )?;
                    return Ok(refused.checked(checks));
                }
                mic_verified = true;
            } else if requirement.required {
                let mut refused = self.reject(
                    Code::MicRequired,
                    codes::STS_KRB_0092,
                    "a mechListMIC was required and none was sent",
                )?;
                refused.requirement = Some(requirement);
                return Ok(refused.checked(checks));
            } else if door.want_mic {
                let row = Pending {
                    at: self.clock.now_ms(),
                    id: String::new(),
                    door: door.name.clone(),
                    address: request.address.clone(),
                    mech_list_der: to_hex(offered.der),
                    selected: first.selected.to_string(),
                    initiator_key: Some(KeyRow::of(initiator_key)),
                    acceptor_subkey: context
                        .acceptor_subkey
                        .as_ref()
                        .map(KeyRow::of),
                    client: context.client,
                    ticket_flags: Some(context.ticket_flags),
                    auth_indicators: context.auth_indicators,
                    mutual_off: door.mutual_off,
                };
                return self.ask_for_mic(row, context.reply);
            }
        }
        self.established(Established {
            client: context.client,
            ticket_flags: context.ticket_flags,
            auth_indicators: context.auth_indicators,
            acceptor_subkey: context.acceptor_subkey,
            checks,
            reply: context.reply,
            selected: first.selected,
            mech_list_der: first.offered.as_ref().map(|o| o.der),
            requirement,
            raw_kerberos: first.offered.is_none(),
            mic_verified,
            mutual_off: door.mutual_off,
            continuation: false,
        })
    }

    fn ttl_ms(&self) -> f64 {
        self.settings.number("krb5.spnegoPendingTtlSeconds") * 1000.0
    }

    fn prune(&self) {
        self.pending.prune(
            self.clock.now_ms(),
            self.ttl_ms(),
            self.settings.number("krb5.spnegoMaxPending"),
        );
    }

    fn ask_for_mic(
        &self,
        mut row: Pending,
        reply: Option<Vec<u8>>,
    ) -> Krb5Result<Verdict> {
        self.prune();
        let id = URL_SAFE_NO_PAD.encode(self.random.bytes(18)?);
        row.id = credential_digest(&id)?;
        self.pending.put(&pending_key(&row.door, &row.id), &row);
        let reply = reply.filter(|_| !row.mutual_off);
        let token = spnego::encode_neg_token_resp(
            Some(NEG_STATE_REQUEST_MIC),
            Some(&row.selected),
            reply.as_deref(),
            None,
        )?;
        let mut verdict = Verdict::new(
            Code::RequestMic,
            negotiate_header(&token),
            "request-mic sent; awaiting the client MIC".to_string(),
        )
        .over(&row.selected)
        .coded(codes::STS_KRB_0093);
        verdict.pending_id = Some(id);
        verdict.client = Some(row.client);
        Ok(verdict)
    }

    // A later token: the client's MIC over the list it offered.
    async fn continuation(
        &self,
        request: &Presented,
        door: &str,
        resp: &NegTokenResp,
    ) -> Krb5Result<Verdict> {
        self.prune();
        let nothing = "there is no negotiation in progress to continue";
        let no_mic = "the continuation carried no mechListMIC";
        let mic = resp.mech_list_mic.as_deref();
        let named = pending_id_of(&request.cookie);
        let (key, entry, verdict) = if let Some(id) = named {
            let key = pending_key(door, &credential_digest(id)?);
            let Some(entry) = self.pending.take(&key) else {
                let refused = self.reject(
                    Code::NoPendingContinuation,
                    codes::STS_KRB_0094,
                    nothing,
                )?;
                return Ok(refused.spent(true));
            };
            let Some(mic) = mic else {
                let refused = self.reject(
                    Code::ContinuationNoMic,
                    codes::STS_KRB_0095,
                    no_mic,
                )?;
                return Ok(refused.spent(true));
            };
            let verdict = verify_continuation(&entry, mic);
            (key, Some(entry), verdict)
        } else {
            let waiting = self.waiting(door, &request.address);
            if waiting.is_empty() {
                return self.reject(
                    Code::NoPendingContinuation,
                    codes::STS_KRB_0094,
                    nothing,
                );
            }
            let Some(mic) = mic else {
                return self.reject(
                    Code::ContinuationNoMic,
                    codes::STS_KRB_0095,
                    no_mic,
                );
            };
            self.match_by_mic(waiting, mic)
        };
        let spent = named.is_some();
        let problem = mic_problem(&verdict);
        let (Some(entry), Ok(verdict), None) = (entry, verdict, &problem)
        else {
            let mut refused = self.reject(
                Code::BadMechListMic,
                codes::STS_KRB_0091,
                problem.unwrap_or_else(|| BAD_MIC.to_string()),
            )?;
            refused.continuation = true;
            return Ok(refused.spent(spent));
        };
        let value = if entry.id.is_empty() { &key } else { &entry.id };
        let ttl = self.ttl_ms().max(1000.0);
        let claim = self.claims.claim(CLAIM_SCOPE, value, self.id, ttl);
        if let Err(refused) = claim.await {
            let (code, said, reason) = match refused {
                ClaimRefused::Held => (
                    codes::STS_KRB_0119,
                    "another process had already completed that negotiation."
                        .to_string(),
                    "that negotiation has already been completed",
                ),
                ClaimRefused::Store(why) => (
                    codes::STS_KRB_0120,
                    format!("it could not be proved unspent ({why})."),
                    "that negotiation could not be checked against those \
                     already completed",
                ),
            };
            tracing::warn!(
                "{}krb5-spnego: a request-mic continuation at {door} was \
                 refused: {said}",
                tag(code)
            );
            let refused =
                self.reject(Code::NoPendingContinuation, code, reason)?;
            return Ok(refused.spent(spent));
        }
        let sender = match verdict.sender_role {
            Role::Initiator => "initiator",
            Role::Acceptor => "acceptor",
        };
        let subkey = match &entry.acceptor_subkey {
            Some(row) => {
                Some(EncryptionKey::new(row.etype, from_hex(&row.key)?))
            }
            None => None,
        };
        let mech_list_der = from_hex(&entry.mech_list_der)?;
        let accepted = self.established(Established {
            client: entry.client,
            ticket_flags: entry.ticket_flags.unwrap_or_default(),
            auth_indicators: entry.auth_indicators,
            acceptor_subkey: subkey,
            checks: vec![Check {
                name: "mechListMIC verifies".to_string(),
                ok: true,
                detail: Some(format!(
                    "sent by the {sender}, sequence {}",
                    verdict.sequence_number
                )),
            }],
            reply: None,
            selected: &entry.selected,
            mech_list_der: Some(&mech_list_der),
            requirement: MicRequirement {
                required: true,
                reason: "This acceptor asked for it with request-mic."
                    .to_string(),
            },
            raw_kerberos: false,
            mic_verified: true,
            mutual_off: entry.mutual_off,
            continuation: true,
        })?;
        Ok(accepted.spent(spent))
    }

    // This door's pending negotiations: this address's before the others',
    // the newest first.
    fn waiting(&self, door: &str, address: &str) -> Vec<(String, Pending)> {
        let mut all = self.pending.all();
        all.retain(|(_, row)| row.door == door && row.initiator_key.is_some());
        all.sort_by_key(|(_, row)| {
            (row.address != address, std::cmp::Reverse(row.at))
        });
        all
    }

    // `matchByMic()`: the one whose key the MIC verifies under, taken.
    fn match_by_mic(
        &self,
        waiting: Vec<(String, Pending)>,
        mic: &[u8],
    ) -> (String, Option<Pending>, Krb5Result<MicVerdict>) {
        let mut last = Err(sts_kerberos::Krb5Error::new(""));
        for (key, row) in waiting {
            let verdict = verify_continuation(&row, mic);
            if mic_problem(&verdict).is_none() {
                // Another request may have taken it since it was read.
                let taken = self.pending.take(&key);
                return (key, taken, verdict);
            }
            last = verdict;
        }
        (String::new(), None, last)
    }

    fn established(&self, made: Established<'_>) -> Krb5Result<Verdict> {
        let mic = made.mech_list_der.zip(made.acceptor_subkey.as_ref());
        let mic = mic.and_then(|(der, key)| {
            spnego::compute_mech_list_mic(
                &key.key,
                key.etype,
                Role::Acceptor,
                true,
                der,
                0,
            )
            .map_err(|e| {
                tracing::warn!(
                    "krb5-spnego: this service could not compute its own \
                     mechListMIC: {e}"
                );
            })
            .ok()
        });
        let reply = made
            .reply
            .filter(|_| !made.continuation && !made.mutual_off);
        let token = spnego::encode_neg_token_resp(
            Some(NEG_STATE_ACCEPT_COMPLETED),
            (!made.continuation).then_some(made.selected),
            reply.as_deref(),
            mic.as_deref(),
        )?;
        tracing::info!(
            "krb5-spnego: ACCEPTED {} for {} over {}{}{}",
            made.client,
            self.names.spn,
            spnego::mech_name(made.selected),
            if made.mic_verified {
                ", mechListMIC verified"
            } else {
                ""
            },
            if made.raw_kerberos {
                " (a bare Kerberos token, no negotiation)"
            } else {
                ""
            }
        );
        let mut verdict = Verdict::new(
            Code::Accepted,
            negotiate_header(&token),
            "the context is established".to_string(),
        )
        .over(made.selected)
        .checked(made.checks);
        verdict.client = Some(made.client);
        verdict.ticket_flags = made.ticket_flags;
        verdict.auth_indicators = made.auth_indicators;
        verdict.requirement = Some(made.requirement);
        verdict.mic_verified = made.mic_verified;
        verdict.raw_kerberos = made.raw_kerberos;
        verdict.mutual_off = made.mutual_off;
        verdict.continuation = made.continuation;
        verdict.mutual = reply.is_some();
        Ok(verdict)
    }

    /// `applyVerdict()`: the headers of the answer. `secure` where the
    /// request came over TLS.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn headers(
        &self,
        verdict: &Verdict,
        secure: bool,
    ) -> Vec<(&'static str, String)> {
        let mut out =
            vec![("WWW-Authenticate", verdict.www_authenticate.clone())];
        if verdict.pending_id.is_some() || verdict.pending_spent {
            let id = verdict.pending_id.as_deref().unwrap_or("");
            let age = if id.is_empty() {
                0.0
            } else {
                (self.ttl_ms() / 1000.0).ceil()
            };
            out.push((
                "Set-Cookie",
                format!(
                    "{PENDING_COOKIE}={id}; Path=/; HttpOnly; \
                     SameSite=Lax{}; Max-Age={age}",
                    if secure { "; Secure" } else { "" }
                ),
            ));
        }
        out.push((
            "X-Krb5-Service-Principal",
            format!("{}@{}", self.names.spn, self.names.realm),
        ));
        if !self.names.hosts.is_empty() {
            out.push(("X-Krb5-Accepts-Spn-Hosts", self.names.hosts.join(",")));
        }
        out.push(("Cache-Control", "no-store".to_string()));
        out
    }
}

/// A first token and what was offered around it.
struct First<'a> {
    token: &'a [u8],
    selected: &'a str,
    /// `None` for a bare Kerberos token.
    offered: Option<Offered<'a>>,
}

struct Offered<'a> {
    mechs: &'a [String],
    /// The list exactly as it arrived.
    der: &'a [u8],
    mic: Option<&'a [u8]>,
}
