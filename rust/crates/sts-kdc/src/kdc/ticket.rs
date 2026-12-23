// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The ticket being built, the times and flags in it, and the PAC.

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_kerberos::crypto::{key_usage, Enctype};
use sts_kerberos::messages::{
    AuthorizationEntry, EncTicketPart, EncryptedData, EncryptionKey,
    PrincipalName, Ticket, Transited,
};
use sts_kerberos::time::KrbTime;
use sts_kerberos::Krb5Result;

use super::Kdc;
use crate::claims::{
    encode_claims_set_metadata, source_type, ClaimInput, ClaimSpec, ClaimValue,
    ClaimsArraySpec, ClaimsSpec, SourcedClaim,
};
use crate::ndr::FileTimeSpec;
use crate::pac::{
    assemble_pac, buffer_type, build_pac, wrap_pac_as_authorization_data,
    ClaimsChange, ClientInfoSpec, Entry, ExtraSidSpec, GroupSpec,
    LogonInfoSpec, Pac, PacSpec, Parsed, Signing, UpnDnsSpec,
};
use crate::principals::Principal;

/// `KDC_OPTION`, the bits read here.
pub mod option {
    pub const FORWARDABLE: u32 = 1;
    pub const FORWARDED: u32 = 2;
    pub const RENEWABLE: u32 = 8;
    pub const CNAME_IN_ADDL_TKT: u32 = 14;
    pub const REQUEST_ANONYMOUS: u32 = 16;
    pub const RENEWABLE_OK: u32 = 27;
    pub const ENC_TKT_IN_SKEY: u32 = 28;
    pub const RENEW: u32 = 30;
}

/// `TICKET_FLAG`, the bits used here.
pub mod flag {
    pub const FORWARDABLE: u32 = 1;
    pub const FORWARDED: u32 = 2;
    pub const INVALID: u32 = 7;
    pub const RENEWABLE: u32 = 8;
    pub const INITIAL: u32 = 9;
    pub const PRE_AUTHENT: u32 = 10;
    pub const HW_AUTHENT: u32 = 11;
    pub const TRANSITED_POLICY_CHECKED: u32 = 12;
    pub const OK_AS_DELEGATE: u32 = 13;
    pub const ENC_PA_REP: u32 = 15;
    pub const ANONYMOUS: u32 = 16;
}

/// Why a presented ticket may not be used yet (RFC 4120 section 3.2.3,
/// `KRB_AP_ERR_TKT_NYV`), put after "the ticket": its start, which is its
/// authtime where it names none, is further ahead than the skew allows, or
/// it carries the INVALID flag. Every ticket somebody presents is asked.
#[tracing::instrument(level = "debug", skip_all)]
pub fn not_yet_valid(
    ticket: &EncTicketPart,
    now_ms: i64,
    skew_ms: i64,
) -> Option<&'static str> {
    if ticket.flags.contains(&flag::INVALID) {
        return Some("carries the INVALID flag");
    }
    let start = ms_of(ticket.starttime.unwrap_or(ticket.authtime));
    (start > now_ms.saturating_add(skew_ms)).then_some("is not yet valid")
}

/// The most a ticket's encoded claims may be (`PAC_CLAIMS_MAX_BYTES`).
pub const PAC_CLAIMS_MAX_BYTES: usize = 65536;
/// Thirty days: how long ago an invented password was set.
const INVENTED_PASSWORD_AGE_MS: i64 = 30 * 24 * 3600 * 1000;

/// An instant as a ticket carries it: whole seconds, rounded down.
// A hot path: called for every time field of every ticket; no span.
pub(crate) fn krb_time(ms: i64) -> KrbTime {
    KrbTime(ms.div_euclid(1000))
}

// A hot path: called for every time field of every ticket; no span.
pub(crate) fn ms_of(t: KrbTime) -> i64 {
    t.0 * 1000
}

/// Adds a flag that is not there yet.
// A hot path: a list operation run several times per ticket; no span.
pub(crate) fn with_flag(flags: &mut Vec<u32>, f: u32) {
    if !flags.contains(&f) {
        flags.push(f);
    }
}

/// A ticket's contents except its authorization data, which is signed over
/// them: `encodeTicketPart()`'s closure.
pub struct TicketShape {
    pub part: EncTicketPart,
    /// What follows the PAC: indicators and the verified CAs.
    pub extra: Vec<AuthorizationEntry>,
}

impl TicketShape {
    /// The EncTicketPart with this authorization data, and the extra.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn encode(&self, data: &[AuthorizationEntry]) -> Krb5Result<Vec<u8>> {
        let all: Vec<_> = data.iter().chain(&self.extra).cloned().collect();
        EncTicketPart {
            authorization_data: (!all.is_empty()).then_some(all),
            ..self.part.clone()
        }
        .encode()
    }

    /// The bytes a ticket signature covers: the PAC as one zero byte.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn placeholder(&self) -> Krb5Result<Vec<u8>> {
        self.encode(&wrap_pac_as_authorization_data(&[0]))
    }

    /// The ticket, sealed. **CPU WORK** (D22), small.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn seal(
        &self,
        data: &[AuthorizationEntry],
        realm: &str,
        sname: &PrincipalName,
        key: &EncryptionKey,
        kvno: Option<i64>,
    ) -> Krb5Result<Ticket> {
        let cipher = Enctype::by_id(key.etype)?.encrypt(
            &key.key,
            key_usage::KDC_REP_TICKET,
            &self.encode(data)?,
            None,
        )?;
        Ok(Ticket {
            tkt_vno: 5,
            realm: realm.to_string(),
            sname: sname.clone(),
            enc_part: EncryptedData::new(key.etype, kvno, cipher),
            raw: None,
        })
    }
}

/// The times and names every ticket has.
pub(crate) struct Shape<'a> {
    pub flags: &'a [u32],
    pub session: &'a EncryptionKey,
    pub crealm: &'a str,
    pub cname: &'a PrincipalName,
    pub transited: Option<Vec<u8>>,
    pub authtime: i64,
    pub starttime: i64,
    pub endtime: i64,
    pub renew_till: Option<i64>,
}

impl Shape<'_> {
    // A hot path: a copy of fields, once per ticket; no span.
    pub(crate) fn build(self) -> TicketShape {
        TicketShape {
            part: EncTicketPart {
                flags: self.flags.to_vec(),
                key: self.session.clone(),
                crealm: self.crealm.to_string(),
                cname: self.cname.clone(),
                transited: self.transited.map(|contents| Transited {
                    r#type: 1,
                    contents,
                }),
                authtime: krb_time(self.authtime),
                starttime: Some(krb_time(self.starttime)),
                endtime: krb_time(self.endtime),
                renew_till: self.renew_till.map(krb_time),
                caddr: None,
                authorization_data: None,
            },
            extra: Vec::new(),
        }
    }
}

// ---- Renewability --------------------------------------------------------

/// What a renewable ticket is decided from: `decideRenewTill()`'s `spec`.
/// Every instant is in milliseconds.
#[derive(Debug, Clone, Copy)]
pub struct RenewAsk<'a> {
    pub options: &'a [u32],
    pub rtime: Option<i64>,
    pub till: i64,
    pub start: i64,
    pub endtime: i64,
    /// The ticket presented is renewable, so what it buys is.
    pub inherited: bool,
    /// The ticket presented: whether it is renewable, and until when.
    pub presented: Option<(bool, Option<i64>)>,
    pub not_after: Option<i64>,
}

/// `decideRenewTill()`: the renew-till of a renewable ticket, or `None`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn renew_till(ask: &RenewAsk<'_>, renew_lifetime_ms: i64) -> Option<i64> {
    if let Some((false, _)) = ask.presented {
        return None;
    }
    let realm_cap = ask.start + renew_lifetime_ms;
    let asked = ask.options.contains(&option::RENEWABLE);
    let (requested, from_ok) = if asked || ask.inherited {
        (ask.rtime.unwrap_or(realm_cap), false)
    } else if ask.options.contains(&option::RENEWABLE_OK)
        && ask.till > ask.endtime
    {
        (ask.till, true)
    } else {
        return None;
    };
    let mut cap = requested.min(realm_cap);
    if let Some((_, Some(until))) = ask.presented {
        cap = cap.min(until);
    }
    if let Some(end) = ask.not_after.filter(|end| cap > *end) {
        cap = end;
        if cap <= ask.endtime {
            return None;
        }
    }
    (!(from_ok && cap <= ask.endtime)).then_some(cap)
}

// ---- Claims in the PAC ---------------------------------------------------

/// The claims of one ticket.
#[derive(Debug, Clone)]
pub(crate) struct TicketClaims {
    pub spec: ClaimsSpec,
    pub count: usize,
    /// How many are the application's own.
    pub own: usize,
}

fn spec_of(one: &SourcedClaim) -> (u16, ClaimSpec) {
    let claim = &one.claim;
    let text = |v: &ClaimValue| match v {
        ClaimValue::Null => ClaimInput::Null,
        ClaimValue::Text(s) => ClaimInput::Text(s.to_text()),
        ClaimValue::Integer(n) => ClaimInput::Text(n.clone()),
        ClaimValue::Bool(b) => ClaimInput::Bool(*b),
    };
    (
        one.source_type,
        ClaimSpec {
            id: claim.id.as_ref().map(|s| s.to_text()).unwrap_or_default(),
            r#type: claim.r#type,
            values: claim.values.iter().map(text).collect(),
        },
    )
}

/// `claimsCarriedBy()`: the client claims of a PAC presented. A buffer that
/// does not decode carries none on.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn claims_carried_by(pac: &[u8]) -> Vec<(u16, ClaimSpec)> {
    let pac = match Pac::parse(pac) {
        Ok(pac) => pac,
        Err(e) => {
            tracing::debug!("Caught in claims_carried_by(): {e}");
            return Vec::new();
        }
    };
    let Some(buffer) = pac.buffer(buffer_type::CLIENT_CLAIMS) else {
        return Vec::new();
    };
    match &buffer.parsed {
        Some(Parsed::ClaimsInfo(info)) => {
            info.claims.iter().map(spec_of).collect()
        }
        _ => {
            tracing::warn!(
                "{}krb5: the PAC presented carries a client claims buffer \
                 that does not decode ({}); the ticket being built carries \
                 none of those claims.",
                tag(codes::STS_KRB_0203),
                buffer.error.as_deref().unwrap_or("no reason recorded")
            );
            Vec::new()
        }
    }
}

/// `claimsSpecFor()`: grouped by source, in the order they came. `None`
/// when there is none, or when they cannot be carried: a ticket is never
/// refused over a claim.
fn claims_spec(claims: &[(u16, ClaimSpec)], who: &str) -> Option<ClaimsSpec> {
    if claims.is_empty() {
        return None;
    }
    let mut spec = ClaimsSpec { arrays: Vec::new() };
    for (source, claim) in claims {
        match spec.arrays.iter_mut().find(|a| a.source_type == *source) {
            Some(array) => array.claims.push(claim.clone()),
            None => spec.arrays.push(ClaimsArraySpec {
                source_type: *source,
                claims: vec![claim.clone()],
            }),
        }
    }
    match encode_claims_set_metadata(&spec) {
        Ok(bytes) if bytes.len() <= PAC_CLAIMS_MAX_BYTES => Some(spec),
        Ok(bytes) => {
            tracing::error!(
                "{}krb5: the PAC claims for {who} encode to {} bytes, over \
                 the {PAC_CLAIMS_MAX_BYTES} a ticket may carry; the ticket \
                 is issued with no claims buffer.",
                tag(codes::STS_KRB_0201),
                bytes.len()
            );
            None
        }
        Err(e) => {
            tracing::error!(
                "{}krb5: the PAC claims for {who} could not be encoded \
                 ({e}); the ticket is issued with no claims buffer.",
                tag(codes::STS_KRB_0202)
            );
            None
        }
    }
}

/// `pacForTarget()`: a service ticket carries neither the attributes nor
/// the requestor's SID, which are a TGT's.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn pac_for_target(pac: &[u8], is_tgt: bool) -> Krb5Result<Vec<u8>> {
    if is_tgt {
        return Ok(pac.to_vec());
    }
    let parsed = Pac::parse(pac)?;
    let kept: Vec<Entry> = parsed
        .buffers
        .iter()
        .filter(|b| {
            b.r#type != buffer_type::ATTRIBUTES_INFO
                && b.r#type != buffer_type::REQUESTOR_SID
        })
        .filter_map(|b| {
            Some(Entry {
                r#type: b.r#type,
                bytes: b.bytes.clone()?,
            })
        })
        .collect();
    Ok(if kept.len() == parsed.buffers.len() {
        pac.to_vec()
    } else {
        assemble_pac(&kept).bytes
    })
}

/// How a PAC is minted: `buildPacFor()`'s options.
pub(crate) struct PacAsk<'a> {
    pub claims: Option<&'a TicketClaims>,
    pub authtime: i64,
    pub client_realm: &'a str,
    pub server_key: &'a EncryptionKey,
    pub kdc_key: &'a EncryptionKey,
    /// The ticket a service ticket's PAC is bound to; `None` for a TGT.
    pub service_ticket: Option<&'a TicketShape>,
    pub pac_requested: bool,
}

impl Kdc<'_> {
    fn claims_on(&self) -> bool {
        self.settings.flag("krb5.pacClaims")
    }

    /// `claimsForTicket()`: the person's claims — what the PAC presented
    /// already says where there is one, else the realm's rows — with the
    /// application's own over them, for a service ticket.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn claims_for_ticket(
        &self,
        username: &str,
        spn: Option<&str>,
        carried: Option<Vec<(u16, ClaimSpec)>>,
    ) -> Option<TicketClaims> {
        if !self.claims_on() {
            return None;
        }
        let rows = |asked: Result<Vec<ClaimSpec>, String>, whose: &str| {
            asked
                .unwrap_or_else(|why| {
                    tracing::error!(
                        "{}krb5: the PAC claims {whose} could not be read \
                         ({why}); the ticket is issued without them.",
                        tag(codes::STS_KRB_0202)
                    );
                    Vec::new()
                })
                .into_iter()
                .map(|claim| (source_type::AD, claim))
                .collect::<Vec<_>>()
        };
        let base = carried.unwrap_or_else(|| {
            rows(self.claims.person(username), &format!("for {username}"))
        });
        let own = spn.map_or(Vec::new(), |spn| {
            rows(
                self.claims.application(spn, username),
                &format!("of the application for {spn}"),
            )
        });
        let count_own = own.len();
        let mut merged: Vec<_> = base
            .into_iter()
            .filter(|(_, c)| !own.iter().any(|(_, o)| o.id == c.id))
            .collect();
        merged.extend(own);
        Some(TicketClaims {
            spec: claims_spec(&merged, username)?,
            count: merged.len(),
            own: count_own,
        })
    }

    /// `resignedClaims()`: what changes in a PAC another KDC, or another
    /// ticket, said: only the application's own rows are merged in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn resigned_claims(
        &self,
        pac: &[u8],
        username: &str,
        spn: Option<&str>,
    ) -> (ClaimsChange, Option<TicketClaims>) {
        if !self.claims_on() || spn.is_none() {
            return (ClaimsChange::Keep, None);
        }
        match self
            .claims_for_ticket(username, spn, Some(claims_carried_by(pac)))
            .filter(|merged| merged.own > 0)
        {
            Some(merged) => {
                (ClaimsChange::Replace(merged.spec.clone()), Some(merged))
            }
            None => (ClaimsChange::Keep, None),
        }
    }

    /// `buildPacFor()`: a PAC for an account this KDC holds.
    ///
    /// **CPU WORK** (D22): it signs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn mint_pac(
        &self,
        client: &Principal,
        ask: &PacAsk<'_>,
    ) -> Krb5Result<Vec<u8>> {
        let identity = &client.pac;
        let name = client.name.first().cloned().unwrap_or_default();
        let sid = self.realm.domain_sid_for(ask.client_realm);
        let own_sid = format!("{sid}-{}", identity.rid);
        let invents = self.mode.invents_claim_values();
        let is_tgt = ask.service_ticket.is_none();
        let spec = PacSpec {
            logon_info: LogonInfoSpec {
                logon_time: FileTimeSpec::At(ask.authtime),
                password_last_set: if invents {
                    FileTimeSpec::At(ask.authtime - INVENTED_PASSWORD_AGE_MS)
                } else {
                    FileTimeSpec::Unset
                },
                password_must_change: identity
                    .password_must_change
                    .map_or(FileTimeSpec::Never, FileTimeSpec::At),
                effective_name: Some(name.as_str().into()),
                full_name: identity.full_name.clone().map(Into::into),
                logon_server: Some(
                    self.settings.text("krb5.logonServer").into(),
                ),
                logon_domain_name: Some(
                    ask.client_realm.split('.').next().unwrap_or("").into(),
                ),
                logon_domain_id: Some(sid),
                user_id: identity.rid,
                primary_group_id: identity.primary_group_rid,
                groups: identity
                    .groups
                    .iter()
                    .map(|rid| GroupSpec {
                        relative_id: *rid,
                        attributes: None,
                    })
                    .collect(),
                extra_sids: identity
                    .extra_sids
                    .iter()
                    .map(|sid| ExtraSidSpec {
                        sid: sid.clone(),
                        attributes: None,
                    })
                    .collect(),
                user_account_control: identity.user_account_control,
                logon_count: u16::from(invents),
                ..LogonInfoSpec::default()
            },
            client_info: ClientInfoSpec {
                client_id: FileTimeSpec::At(ask.authtime),
                name: name.as_str().into(),
            },
            upn_dns: Some(UpnDnsSpec {
                upn: Some(
                    format!("{name}@{}", ask.client_realm.to_lowercase())
                        .into(),
                ),
                dns_domain_name: Some(ask.client_realm.into()),
                sam_name: Some(name.as_str().into()),
                sid: Some(own_sid.clone()),
                ..UpnDnsSpec::default()
            }),
            client_claims: ask.claims.map(|c| c.spec.clone()),
            attributes: is_tgt.then_some(if ask.pac_requested { 1 } else { 2 }),
            requestor_sid: is_tgt.then_some(own_sid),
            delegation_info: None,
        };
        build_pac(
            &spec,
            &Signing {
                server_key: ask.server_key.clone(),
                kdc_key: ask.kdc_key.clone(),
                ticket_bytes: ask
                    .service_ticket
                    .map(TicketShape::placeholder)
                    .transpose()?,
                include_ticket_signature: !is_tgt,
                include_extended_kdc_signature: !is_tgt,
                rodc_identifier: None,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use sts_kerberos::messages::EncryptionKey;

    use super::*;

    #[test]
    fn a_ticket_is_used_from_its_start_on() {
        const NOW: i64 = 1_800_000_000_000;
        const SKEW: i64 = 300_000;
        let at = |after: i64| krb_time(NOW + after);
        let ticket =
            |start: Option<i64>, auth: i64, flags: &[u32]| EncTicketPart {
                flags: flags.to_vec(),
                key: EncryptionKey::new(18, vec![0; 32]),
                crealm: "EXAMPLE.COM".to_string(),
                cname: PrincipalName::new(1, &["alice"]),
                transited: None,
                authtime: at(auth),
                starttime: start.map(at),
                endtime: at(3_600_000),
                renew_till: None,
                caddr: None,
                authorization_data: None,
            };
        let early = Some("is not yet valid");
        let invalid = Some("carries the INVALID flag");
        for (name, ticket, said) in [
            ("ordinary", ticket(Some(-1000), -1000, &[10]), None),
            ("inside", ticket(Some(SKEW), -1000, &[]), None),
            ("beyond", ticket(Some(SKEW + 1000), -1000, &[]), early),
            ("no start", ticket(None, SKEW, &[]), None),
            ("no start, beyond", ticket(None, SKEW + 1000, &[]), early),
            ("its start counts", ticket(Some(0), SKEW + 1000, &[]), None),
            ("INVALID", ticket(Some(-1000), -1000, &[7]), invalid),
        ] {
            assert_eq!(not_yet_valid(&ticket, NOW, SKEW), said, "{name}");
        }
    }
}
