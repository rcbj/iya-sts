// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `mintTicket()`: a ticket without an exchange, for the security token
//! service (WS-Trust's Kerberos tokens). Whoever calls it has decided that
//! the ticket may be issued.

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_kerberos::crypto::etype_name;
use sts_kerberos::messages::{name_type, EncryptionKey, PrincipalName, Ticket};
use sts_kerberos::Krb5Error;

use super::cross_realm::{resigned, Resign};
use super::ticket::{flag, pac_for_target, PacAsk, Shape};
use super::{ids_of, is_tgt, joined, Kdc};
use crate::pac::{wrap_pac_as_authorization_data, DelegationSpec};

/// Whom the ticket names.
#[derive(Debug, Clone, Default)]
pub struct MintClient {
    pub name: Vec<String>,
    /// Empty for this KDC's own realm.
    pub realm: String,
}

/// The ticket asked for.
#[derive(Debug, Clone, Default)]
pub struct MintSpec {
    pub client: MintClient,
    pub service: Vec<String>,
    /// In order of preference; empty for the service's own.
    pub etypes: Vec<i64>,
    pub forwardable: bool,
    pub forwarded: bool,
    /// Capped at the realm's own lifetime, which is also the default.
    pub lifetime_seconds: Option<f64>,
    /// In milliseconds; now where there is none.
    pub authtime: Option<i64>,
    /// The PAC a client of another realm brought.
    pub carried_pac: Option<Vec<u8>>,
    pub delegation: Option<DelegationSpec>,
}

/// A ticket and what its holder needs to use it. Every instant is in
/// milliseconds.
#[derive(Clone)]
pub struct Minted {
    pub ticket: Ticket,
    pub session_key: EncryptionKey,
    pub flags: Vec<u32>,
    pub authtime: i64,
    pub starttime: i64,
    pub endtime: i64,
    pub crealm: String,
    pub cname: PrincipalName,
}

/// Why no ticket was minted.
#[derive(Debug, Clone)]
pub enum MintError {
    Refused {
        code: ErrorCode,
        reason: String,
    },
    /// Node's exception: a key or a PAC that could not be used.
    Fault(Krb5Error),
}

impl From<Krb5Error> for MintError {
    fn from(e: Krb5Error) -> Self {
        MintError::Fault(e)
    }
}

fn refused<T>(code: ErrorCode, reason: String) -> Result<T, MintError> {
    tracing::info!(
        "{}krb5: no ticket was minted for the security token service: \
         {reason}",
        tag(code)
    );
    Err(MintError::Refused { code, reason })
}

impl Kdc<'_> {
    /// `mintTicket()`. **CPU WORK** (D22): it derives keys and signs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mint_ticket(&self, spec: &MintSpec) -> Result<Minted, MintError> {
        let ours = self.our_realm().to_string();
        let cname = PrincipalName {
            r#type: name_type::PRINCIPAL,
            name: spec.client.name.clone(),
        };
        let crealm = if spec.client.realm.is_empty() {
            ours.clone()
        } else {
            spec.client.realm.clone()
        };
        let sname = PrincipalName {
            r#type: name_type::SRV_INST,
            name: spec.service.clone(),
        };
        let to_tgs = is_tgt(&sname);
        let referral = to_tgs && sname.name.get(1) != Some(&ours);
        let who = format!("{}@{crealm}", joined(&cname));
        let Some(service) = self.find(&sname.name, &ours) else {
            return refused(
                codes::STS_KRB_0244,
                format!(
                    "this realm ({ours}) holds no principal {}, so there is \
                     no key to seal a ticket for it with",
                    joined(&sname)
                ),
            );
        };
        let offered: Vec<i64> = self
            .supported(&service)
            .into_iter()
            .filter(|id| self.mode.permits_etype(*id))
            .collect();
        let preference = if spec.etypes.is_empty() {
            &offered
        } else {
            &spec.etypes
        };
        let Some(etype) =
            preference.iter().copied().find(|id| offered.contains(id))
        else {
            return refused(
                codes::STS_KRB_0245,
                format!(
                    "{} offers [{}] and the request named [{}]",
                    joined(&sname),
                    ids_of(&offered),
                    ids_of(preference)
                ),
            );
        };
        let mut client = None;
        if crealm == ours {
            if self.database.person_disabled(&cname.name, &crealm) {
                return refused(
                    codes::STS_KRB_0246,
                    format!("{who} is disabled"),
                );
            }
            let looked = self.database.lookup_user(&cname.name, &crealm);
            let (found, why) = match looked {
                Ok(found) => (found, String::new()),
                Err(why) => (None, format!(" ({})", why.e_text)),
            };
            client = found.or_else(|| {
                self.database.certificate_person(&cname.name, &crealm)
            });
            if client.is_none() {
                return refused(
                    codes::STS_KRB_0247,
                    format!("this KDC holds no account for {who}{why}"),
                );
            }
        } else if spec.carried_pac.is_none() {
            return refused(
                codes::STS_KRB_0248,
                format!(
                    "{who} is of another Kerberos realm and brought no PAC \
                     of their own, and this KDC may not invent one"
                ),
            );
        }
        let mut flags = Vec::new();
        if spec.forwardable
            && !self.delegation.is_protected(&cname.name, &crealm)
        {
            flags.push(flag::FORWARDABLE);
        }
        if spec.forwarded {
            flags.push(flag::FORWARDED);
        }
        if !to_tgs && self.delegation.trusted_for_delegation(&sname.name, &ours)
        {
            flags.push(flag::OK_AS_DELEGATE);
        }
        let at = self.now();
        let authtime = spec.authtime.unwrap_or(at);
        let lifetime = spec
            .lifetime_seconds
            .filter(|s| *s != 0.0 && !s.is_nan())
            .map_or(self.lifetime_ms(), |s| {
                ((s * 1000.0) as i64).min(self.lifetime_ms())
            });
        let endtime = at + lifetime;
        let session = self.session_key(etype)?;
        let server_key = self.key(&service, etype)?;
        let signer = self
            .krbtgt(&ours)
            .map(|krbtgt| self.signing_key(&krbtgt))
            .transpose()?
            .flatten();
        let Some(signer) = signer else {
            return refused(
                codes::STS_KRB_0244,
                format!(
                    "this realm ({ours}) holds no krbtgt key to sign the PAC \
                     with"
                ),
            );
        };
        let kdc_key = if referral { server_key.clone() } else { signer };
        let shape = Shape {
            flags: &flags,
            session: &session,
            crealm: &crealm,
            cname: &cname,
            transited: None,
            authtime,
            starttime: at,
            endtime,
            renew_till: None,
        }
        .build();
        let spn = format!("{}@{ours}", joined(&sname));
        let mut claims = None;
        let pac = match (&client, &spec.carried_pac) {
            (Some(client), _) => {
                claims = self.claims_for_ticket(
                    &joined(&cname),
                    (!to_tgs).then_some(&spn),
                    None,
                );
                self.mint_pac(
                    client,
                    &PacAsk {
                        claims: claims.as_ref(),
                        authtime,
                        client_realm: &crealm,
                        server_key: &server_key,
                        kdc_key: &kdc_key,
                        service_ticket: (!to_tgs).then_some(&shape),
                        pac_requested: true,
                    },
                )?
            }
            (None, carried) => carried.clone().unwrap_or_default(),
        };
        let data = if spec.delegation.is_some() || referral || client.is_none()
        {
            resigned(
                &pac_for_target(&pac, to_tgs)?,
                Resign {
                    server_key: &server_key,
                    kdc_key: &kdc_key,
                    ticket: (!to_tgs || referral).then_some(&shape),
                    extended: !to_tgs,
                    claims: crate::pac::ClaimsChange::Keep,
                    delegation: spec.delegation.clone(),
                },
            )?
        } else {
            wrap_pac_as_authorization_data(&pac)
        };
        let ticket = shape.seal(
            &data,
            &ours,
            &sname,
            &server_key,
            Some(service.kvno),
        )?;
        let kind = if to_tgs { "TGT" } else { "service ticket" };
        self.record_ticket(
            kind,
            (&cname, &crealm),
            (&ours, &sname),
            etype,
            endtime,
            claims.as_ref().map(|c| (c, true)),
        );
        tracing::info!(
            "krb5: minted a {kind} for {who} to {spn} for the security token \
             service ({}{})",
            etype_name(etype),
            if spec.delegation.is_some() {
                ", with S4U_DELEGATION_INFO"
            } else {
                ""
            }
        );
        Ok(Minted {
            ticket,
            session_key: session,
            flags,
            authtime,
            starttime: at,
            endtime,
            crealm,
            cname,
        })
    }
}
