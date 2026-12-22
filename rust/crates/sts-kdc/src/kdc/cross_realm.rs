// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Tickets that cross a trust: the path they took, what their PAC may
//! still say here, and the referral to the next realm.

use sts_core::errors::codes;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::{
    msg_type, name_type, AuthorizationEntry, EncTicketPart, EncryptionKey,
    PrincipalName,
};
use sts_kerberos::Krb5Result;

use super::events::KdcEvent;
use super::ticket::{flag, ms_of, PacAsk, Shape, TicketShape};
use super::{ids_of, joined, Arrival, Finish, Kdc, Refuse, Reply, Step};
use crate::kdc::tgs_exchange::Presented;
use crate::pac::{
    buffer_type, find_pacs, resign_pac, wrap_pac_as_authorization_data,
    ClaimsChange, Pac, Parsed, Signing,
};
use crate::principals::Principal;
use crate::sid_filter::{self, Filtered};
use crate::transited;
use crate::trusts::{PathCheck, Problem};

/// `crossRealmPath()`: the realms a ticket has come through.
pub(super) struct CrossRealmPath {
    pub problem: Option<Problem>,
    /// The transited field of what this ticket buys.
    pub contents: Vec<u8>,
    /// It crossed a trust and its path was checked.
    pub checked: bool,
}

/// Whom a PAC is about: `pacIdentity()`.
pub(super) struct PacUser {
    pub name: String,
    pub realm: String,
}

/// The first PAC of some authorization data.
// A hot path: one lookup, several times a request; the walk it calls has
// its span.
pub(super) fn carried_pac(part: &EncTicketPart) -> Option<Vec<u8>> {
    find_pacs(part.authorization_data.as_deref().unwrap_or(&[]))
        .into_iter()
        .next()
        .map(|found| found.bytes)
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn pac_identity(part: &EncTicketPart) -> Option<PacUser> {
    let pac = match Pac::parse(&carried_pac(part)?) {
        Ok(pac) => pac,
        Err(e) => {
            tracing::debug!("Caught in pac_identity(): {e}");
            return None;
        }
    };
    let parsed = |t| pac.buffer(t).and_then(|b| b.parsed.as_ref());
    Some(PacUser {
        name: match parsed(buffer_type::CLIENT_INFO) {
            Some(Parsed::ClientInfo(info)) => info.name.to_text(),
            _ => String::new(),
        },
        realm: match parsed(buffer_type::UPN_DNS_INFO) {
            Some(Parsed::UpnDnsInfo(info)) => info
                .dns_domain_name
                .as_ref()
                .map(|s| s.to_text())
                .unwrap_or_default(),
            _ => String::new(),
        },
    })
}

/// `pacSids()`: every SID a PAC gives its user, once each.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn pac_sids(pac: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let pac = match Pac::parse(pac) {
        Ok(pac) => pac,
        Err(e) => {
            tracing::debug!("Caught in pac_sids(): {e}");
            return out;
        }
    };
    let Some(info) = pac.logon_info() else {
        return out;
    };
    let mut add = |sid: String| {
        if !sid.is_empty() && !out.contains(&sid) {
            out.push(sid);
        }
    };
    if let Some(domain) = &info.logon_domain_id {
        add(format!("{}-{}", domain.text, info.user_id));
        add(format!("{}-{}", domain.text, info.primary_group_id));
        for group in &info.groups {
            add(format!("{}-{}", domain.text, group.relative_id));
        }
    }
    for extra in &info.extra_sids {
        add(extra
            .sid
            .as_ref()
            .map(|s| s.text.clone())
            .unwrap_or_default());
    }
    if let Some(domain) = &info.resource_group_domain_sid {
        for group in &info.resource_groups {
            add(format!("{}-{}", domain.text, group.relative_id));
        }
    }
    out
}

/// What a referral carries when S4U sends the request on, instead of the
/// ticket presented.
pub(super) struct Onward {
    pub target_realm: String,
    /// The ticket referred: the evidence, or the one presented.
    pub base: Option<EncTicketPart>,
    pub transited_reset: bool,
    pub forwardable: Option<bool>,
    pub pac: OnwardPac,
}

pub(super) enum OnwardPac {
    /// The PAC of the ticket presented.
    Presented,
    /// One built here for a user of this realm, whom a service of another
    /// asked about.
    Home(Box<Principal>),
    /// The evidence ticket's, or none where it has none.
    Evidence(Option<Vec<u8>>),
}

impl Kdc<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn cross_realm_path(
        &self,
        p: &Presented<'_>,
        onward: bool,
    ) -> CrossRealmPath {
        let part = &p.ticket;
        let issuer = p.issuer();
        let answering = p.answering();
        let across = !issuer.is_empty() && issuer != answering;
        // A ticket whose PAC is about somebody else is S4U2Self's, on its
        // way home: the path is that user's.
        let crealm = across
            .then(|| pac_identity(part))
            .flatten()
            .filter(|user| {
                !user.realm.is_empty()
                    && !user.name.is_empty()
                    && user.name != joined(&part.cname)
            })
            .map_or_else(|| part.crealm.clone(), |user| user.realm);
        let (kind, contents) = part
            .transited
            .as_ref()
            .map_or((1, Vec::new()), |t| (t.r#type, t.contents.clone()));
        if !contents.is_empty() && kind != 1 {
            return CrossRealmPath {
                problem: Some(Problem {
                    code: codes::STS_KRB_0228,
                    message: format!(
                        "the ticket's transited field is of type {kind}, and \
                         this KDC reads DOMAIN-X500-COMPRESS (1) only"
                    ),
                }),
                contents,
                checked: false,
            };
        }
        let path = transited::decode(&contents, &crealm, answering);
        let own = self.own(answering);
        let problem = own
            .then(|| {
                self.trusts.path_problem(&PathCheck {
                    crealm: &crealm,
                    issuer,
                    our_realm: answering,
                    transited: &path,
                    onward,
                })
            })
            .and_then(Result::err);
        let mut so_far = path.realms;
        if across && issuer != crealm {
            so_far.push(issuer.to_string());
        }
        CrossRealmPath {
            contents: transited::encode(&so_far),
            checked: own && issuer != answering && problem.is_none(),
            problem,
        }
    }

    /// `filterArriving()`: the PAC of a ticket that came across a trust, as
    /// that trust lets it be believed. Anything else comes back as it is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn filter_arriving(
        &self,
        p: &Presented<'_>,
        pac: &[u8],
        issuer: &str,
        principal: &str,
        from_evidence: bool,
    ) -> Krb5Result<Filtered> {
        let answering = p.answering();
        if issuer.is_empty() || issuer == answering || !self.own(answering) {
            return Ok(Filtered::untouched(
                pac,
                crate::trusts::Boundary::of(&[]),
            ));
        }
        let mut seen = p
            .arrivals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(known) = seen
            .iter()
            .find(|a| a.from_evidence == from_evidence && a.pac == pac)
        {
            return Ok(known.filtered.clone());
        }
        let filtered = sid_filter::filter(
            self.trusts,
            pac,
            issuer,
            &self.realm.domain_sid,
            Some(principal),
        )?;
        if filtered.changed() {
            self.records.record(KdcEvent::SidFiltered {
                partner: issuer.to_string(),
                filtered: Box::new(filtered.clone()),
            });
        }
        seen.push(Arrival {
            from_evidence,
            pac: pac.to_vec(),
            filtered: filtered.clone(),
        });
        Ok(filtered)
    }

    /// `issueReferral()`: a TGT for the next realm, sealed with the trust's
    /// key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn issue_referral(
        &self,
        p: &Presented<'_>,
        trust: &Principal,
        target: &str,
        onward: Option<&Onward>,
    ) -> Step<Reply> {
        let presented = &p.ticket;
        let answering = p.answering();
        let body = &p.request.req_body;
        let path = self.cross_realm_path(p, true);
        if let Some(problem) = path.problem {
            return p.refuse(self, 28, problem.code, problem.message);
        }
        let Some(etype) = self.choose(trust, &body.etypes) else {
            let ours = ids_of(&self.supported(trust));
            return p.refuse(
                self,
                14,
                codes::STS_KRB_0001,
                format!(
                    "a referral to {target} would be sealed with the trust \
                     key, and the trust account offers [{ours}] while the \
                     client offered [{}]. The trust, not the service, is \
                     what has to agree here.",
                    ids_of(&body.etypes)
                ),
            );
        };
        let key = self.key(trust, etype)?;
        let sname =
            PrincipalName::new(name_type::SRV_INST, &["krbtgt", target]);
        let base = onward.and_then(|o| o.base.as_ref()).unwrap_or(presented);
        let own = self.own(answering);
        let across = p.issuer() != answering;
        let mut flags: Vec<u32> = base
            .flags
            .iter()
            .copied()
            .filter(|f| {
                ![
                    flag::INITIAL,
                    flag::TRANSITED_POLICY_CHECKED,
                    flag::OK_AS_DELEGATE,
                ]
                .contains(f)
            })
            .collect();
        if path.checked {
            flags.push(flag::TRANSITED_POLICY_CHECKED);
        }
        if onward.is_some_and(|o| o.forwardable == Some(false)) {
            flags.retain(|f| *f != flag::FORWARDABLE);
        }
        // A referral says ok-as-delegate only where every trust so far did.
        if own
            && (!across || base.flags.contains(&flag::OK_AS_DELEGATE))
            && self.trusts.tgt_delegation_allowed(target)
        {
            flags.push(flag::OK_AS_DELEGATE);
        }
        super::answers_enc_pa_rep(&mut flags);
        let profile = Enctype::by_id(etype)?;
        let session =
            EncryptionKey::new(etype, self.random.bytes(profile.key_bytes)?);
        let endtime = self
            .till(ms_of(body.till), p.at)
            .min(ms_of(base.endtime))
            .min(ms_of(presented.endtime));
        let kdc_key = self
            .krbtgt(answering)
            .map(|krbtgt| self.signing_key(&krbtgt))
            .transpose()?
            .flatten();
        let mut data = self
            .referred_data(p, base, onward, &key, kdc_key.as_ref())
            .await?;
        let shape = Shape {
            flags: &flags,
            session: &session,
            crealm: &base.crealm,
            cname: &base.cname,
            transited: Some(if onward.is_some_and(|o| o.transited_reset) {
                Vec::new()
            } else {
                path.contents
            }),
            authtime: ms_of(base.authtime),
            starttime: p.at,
            endtime,
            renew_till: base.renew_till.map(ms_of),
        }
        .build();
        if let Some(pac) = find_pacs(&data).first() {
            // All three signatures are in the trust key: it is the only one
            // the next realm holds.
            data = resigned(
                &pac.bytes,
                Resign {
                    server_key: &key,
                    kdc_key: &key,
                    ticket: Some(&shape),
                    extended: false,
                    claims: ClaimsChange::Keep,
                    delegation: None,
                },
            )?;
        }
        let ticket =
            shape.seal(&data, answering, &sname, &key, Some(trust.kvno))?;
        tracing::info!(
            "krb5: {answering} has no {} and REFERRED {}@{} to {target}, \
             sealed with the trust key using {}",
            super::components(&body.sname).join("/"),
            joined(&base.cname),
            base.crealm,
            profile.name
        );
        let (reply_key, usage) = p.reply_key();
        Ok(self
            .finish(Finish {
                msg_type: msg_type::TGS_REP,
                request: &p.request.padata,
                bytes: p.bytes,
                nonce: body.nonce,
                shape: &shape.part,
                ticket,
                crealm: &base.crealm,
                cname: &base.cname,
                fast: p.fast.as_ref(),
                reply_key,
                kvno: None,
                usage,
                padata: Vec::new(),
                fast_padata: Vec::new(),
            })
            .await?)
    }

    /// The authorization data a referral starts from.
    async fn referred_data(
        &self,
        p: &Presented<'_>,
        base: &EncTicketPart,
        onward: Option<&Onward>,
        key: &EncryptionKey,
        kdc_key: Option<&EncryptionKey>,
    ) -> Step<Vec<AuthorizationEntry>> {
        let unchanged = || base.authorization_data.clone().unwrap_or_default();
        // Nothing here is signed for good: the referral's own signatures
        // follow.
        let signer = kdc_key.unwrap_or(key);
        match onward.map(|o| &o.pac) {
            Some(OnwardPac::Home(user)) => {
                let pac = self.mint_pac(
                    user,
                    &PacAsk {
                        claims: None,
                        authtime: ms_of(p.ticket.authtime),
                        client_realm: p.answering(),
                        server_key: key,
                        kdc_key: signer,
                        service_ticket: None,
                        pac_requested: true,
                    },
                )?;
                Ok(wrap_pac_as_authorization_data(&pac))
            }
            Some(OnwardPac::Evidence(None)) => Ok(Vec::new()),
            Some(OnwardPac::Evidence(Some(pac))) => {
                Ok(resigned(pac, Resign::plain(key, signer))?)
            }
            Some(OnwardPac::Presented) | None => {
                let across = p.issuer() != p.answering();
                let pac = carried_pac(base)
                    .filter(|_| across && self.own(p.answering()));
                let (Some(pac), Some(signer)) = (pac, kdc_key) else {
                    return Ok(unchanged());
                };
                let filtered = self.filter_arriving(
                    p,
                    &pac,
                    p.issuer(),
                    &format!("{}@{}", joined(&base.cname), base.crealm),
                    false,
                )?;
                if !filtered.refused.is_empty() {
                    return Err(self
                        .refuse(Refuse {
                            code: 12,
                            error_code: Some(codes::STS_KRB_0239),
                            crealm: Some(&base.crealm),
                            cname: Some(&base.cname),
                            realm: Some(p.answering()),
                            sname: p.request.req_body.sname.as_ref(),
                            e_text: format!(
                                "the PAC may not cross the trust with {}: {}",
                                p.issuer(),
                                filtered.refused
                            ),
                            ..Refuse::default()
                        })
                        .into());
                }
                Ok(resigned(&filtered.bytes, Resign::plain(key, signer))?)
            }
        }
    }
}

/// How a PAC somebody else built is signed again.
pub(super) struct Resign<'a> {
    pub server_key: &'a EncryptionKey,
    pub kdc_key: &'a EncryptionKey,
    /// The ticket it is bound to, where it is.
    pub ticket: Option<&'a TicketShape>,
    pub extended: bool,
    pub claims: ClaimsChange,
    pub delegation: Option<crate::pac::DelegationSpec>,
}

impl<'a> Resign<'a> {
    fn plain(
        server_key: &'a EncryptionKey,
        kdc_key: &'a EncryptionKey,
    ) -> Self {
        Resign {
            server_key,
            kdc_key,
            ticket: None,
            extended: false,
            claims: ClaimsChange::Keep,
            delegation: None,
        }
    }
}

/// `resignPac()`, wrapped as a ticket carries it. **CPU WORK** (D22).
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn resigned(
    pac: &[u8],
    how: Resign<'_>,
) -> Krb5Result<Vec<AuthorizationEntry>> {
    let signing = Signing {
        server_key: how.server_key.clone(),
        kdc_key: how.kdc_key.clone(),
        ticket_bytes: how.ticket.map(TicketShape::placeholder).transpose()?,
        include_ticket_signature: how.ticket.is_some(),
        include_extended_kdc_signature: how.extended,
        rodc_identifier: None,
    };
    let pac = resign_pac(pac, &how.claims, how.delegation.as_ref(), &signing)?;
    Ok(wrap_pac_as_authorization_data(&pac))
}
