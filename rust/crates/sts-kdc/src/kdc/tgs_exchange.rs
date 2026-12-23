// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The TGS exchange: `handleTgsReq()` and `answerTgsReq()`.

use std::sync::Mutex;

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_kerberos::asn1;
use sts_kerberos::crypto::{etype_name, key_usage, Enctype};
use sts_kerberos::messages::{
    msg_type, read_authorization_data, ticket_flag_names, ApReq, Authenticator,
    AuthorizationEntry, EncTicketPart, EncryptionKey, KdcReq, PaData,
    PrincipalName,
};
use sts_kerberos::Krb5Result;

use super::as_exchange::rounded_seconds;
use super::cross_realm::{carried_pac, resigned, CrossRealmPath, Resign};
use super::events::{ActKind, DelegationRecord, KdcEvent, Party, Token};
use super::ports::{FastState, RoleQuestion, RoleSubject, TgsArmor};
use super::s4u::{Impersonated, Kind, S4u};
use super::ticket::{
    claims_carried_by, flag, ms_of, not_yet_valid, option, pac_for_target,
    renew_till, with_flag, PacAsk, RenewAsk, Shape, TicketClaims, TicketShape,
};
use super::{
    components, is_tgt, joined, named, names_of, pa, tgs_reply_key, Arrival,
    Finish, Kdc, Refuse, Reply, Step, Stop,
};
use crate::delegation::{Asked, Decision, Mechanism};
use crate::ndr::iso_ms;
use crate::pac::{
    ad_type, buffer_type, find_pacs, wrap_pac_as_authorization_data,
    DelegationSpec, Pac, Parsed,
};
use crate::principals::{sign_out_boundary, Principal};

/// AD-fx-fast-armor and AD-fx-fast-used (RFC 6113).
const AD_FX_FAST_ARMOR: i64 = 71;
const AD_FX_FAST_USED: i64 = 72;
/// AD-INITIAL-VERIFIED-CAS (RFC 4556).
const AD_INITIAL_VERIFIED_CAS: i64 = 9;

/// A TGS-REQ whose ticket and Authenticator are opened and checked.
pub(super) struct Presented<'a> {
    pub request: KdcReq,
    pub bytes: &'a [u8],
    pub ap_req: ApReq,
    pub ticket: EncTicketPart,
    /// The key the ticket was opened with.
    pub opened_with: EncryptionKey,
    pub authenticator: Authenticator,
    pub fast: Option<FastState>,
    /// The KDC's time when it was checked, in milliseconds.
    pub at: i64,
    pub arrivals: Mutex<Vec<Arrival>>,
}

impl Presented<'_> {
    /// The realm that issued the ticket presented.
    // A hot path: a field, read many times a request; no span.
    pub(super) fn issuer(&self) -> &str {
        &self.ap_req.ticket.realm
    }

    /// The realm this KDC is asked to answer as.
    // A hot path: a field, read many times a request; no span.
    pub(super) fn answering(&self) -> &str {
        &self.request.req_body.realm
    }

    // A hot path: a comparison, asked several times a request; no span.
    pub(super) fn asks(&self, bit: u32) -> bool {
        self.request.req_body.kdc_options.contains(&bit)
    }

    /// Whoever holds the ticket.
    // A hot path: a formatted name, for refusals and records; no span.
    pub(super) fn client(&self) -> String {
        format!("{}@{}", joined(&self.ticket.cname), self.ticket.crealm)
    }

    /// The key a reply is sealed with. Without a subkey Node takes the
    /// SESSION key under the enctype of the TICKET, which are not always
    /// the same.
    // A hot path: a copy, once per request; no span.
    pub(super) fn reply_key(&self) -> (EncryptionKey, u32) {
        tgs_reply_key(
            self.authenticator.subkey.as_ref(),
            &EncryptionKey::new(
                self.ap_req.ticket.enc_part.etype,
                self.ticket.key.key.clone(),
            ),
        )
    }

    /// A refusal in the names of the client and the service asked for.
    // A hot path: it only gathers names; Kdc::refuse() logs. No span.
    pub(super) fn refuse<T>(
        &self,
        kdc: &Kdc<'_>,
        code: i64,
        error_code: ErrorCode,
        e_text: String,
    ) -> Step<T> {
        Err(self.refusal(kdc, code, error_code, e_text).into())
    }

    // A hot path: it only gathers names; Kdc::refuse() logs. No span.
    pub(super) fn refusal(
        &self,
        kdc: &Kdc<'_>,
        code: i64,
        error_code: ErrorCode,
        e_text: String,
    ) -> Reply {
        kdc.refuse(Refuse {
            code,
            error_code: Some(error_code),
            crealm: Some(&self.ticket.crealm),
            cname: Some(&self.ticket.cname),
            realm: Some(self.answering()),
            sname: self.request.req_body.sname.as_ref(),
            e_text,
            ..Refuse::default()
        })
    }
}

/// `authorizationTypes()`: the types carried, and those one AD-IF-RELEVANT
/// down.
fn authorization_types(entries: Option<&[AuthorizationEntry]>) -> Vec<i64> {
    let mut out = Vec::new();
    for entry in entries.unwrap_or(&[]) {
        out.push(entry.r#type);
        if entry.r#type == ad_type::IF_RELEVANT {
            out.extend(inside(entry).iter().map(|one| one.r#type));
        }
    }
    out
}

/// What a container holds; nothing where it does not open.
fn inside(entry: &AuthorizationEntry) -> Vec<AuthorizationEntry> {
    asn1::read_tlv(&entry.data, 0, 0)
        .and_then(|t| read_authorization_data(&t))
        .unwrap_or_else(|e| {
            tracing::debug!("Caught in inside(): {e}");
            Vec::new()
        })
}

impl Kdc<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn handle_tgs(
        &self,
        request: KdcReq,
        bytes: &[u8],
    ) -> Step<Reply> {
        let mut fast = None;
        let answer = match self.open_tgs(request, bytes, &mut fast).await {
            Ok(presented) => self.answer_tgs(&presented).await,
            Err(stop) => Err(stop),
        };
        self.armored(answer, fast.as_ref()).await
    }

    /// The till of a ticket that asks for `till`, before what caps it.
    // A hot path: arithmetic, once per ticket; no span.
    pub(super) fn till(&self, till: i64, at: i64) -> i64 {
        if till > at {
            till
        } else {
            self.now() + self.lifetime_ms()
        }
    }

    /// The first half of `answerTgsReq()`: is the ticket real, is the
    /// Authenticator its holder's, and may this ticket buy another?
    async fn open_tgs<'b>(
        &self,
        mut request: KdcReq,
        bytes: &'b [u8],
        fast: &mut Option<FastState>,
    ) -> Step<Presented<'b>> {
        let provider = self.preauth;
        let armored = provider
            .and_then(|_| PaData::find(&request.padata, pa::FX_FAST))
            .cloned();
        if armored.is_none() {
            self.serves_body(&request)?;
        }
        let sname = request.req_body.sname.clone();
        // Before the ticket is open nobody is named.
        let plain = |code, error_code, sname: Option<&PrincipalName>, text| {
            Stop::from(self.refuse(Refuse {
                code,
                error_code: Some(error_code),
                sname,
                e_text: text,
                ..Refuse::default()
            }))
        };
        let Some(pa_tgs) = PaData::find(&request.padata, pa::TGS_REQ).cloned()
        else {
            return Err(plain(
                25,
                codes::STS_KRB_0026,
                sname.as_ref(),
                "a TGS-REQ must carry the TGT in a PA-TGS-REQ; this request \
                 carries none"
                    .to_string(),
            ));
        };
        let ap_req = ApReq::read(&pa_tgs.value).map_err(|e| {
            plain(
                60,
                codes::STS_KRB_0027,
                sname.as_ref(),
                format!(
                    "the PA-TGS-REQ does not contain a readable AP-REQ: {e}"
                ),
            )
        })?;
        let (ticket, opened_with) =
            self.open_presented(&ap_req, sname.as_ref())?;
        let session = &ticket.key;
        let profile = Enctype::by_id(ap_req.authenticator.etype)?;
        let authenticator = profile
            .decrypt(
                &session.key,
                key_usage::TGS_REQ_AUTH,
                &ap_req.authenticator.cipher,
            )
            .and_then(|plain| Authenticator::read(&plain))
            .map_err(|e| {
                tracing::info!(
                    "krb5: the TGS-REQ Authenticator will not decrypt: {e}"
                );
                plain(
                    31,
                    codes::STS_KRB_0030,
                    sname.as_ref(),
                    "the Authenticator does not decrypt with the ticket's \
                     session key at key usage 7"
                        .to_string(),
                )
            })?;
        let subkey = authenticator.subkey.as_ref().map(|k| k.etype);
        let withheld = if !self.mode.permits_etype(session.etype) {
            Some((session.etype, "ticket's session key"))
        } else {
            subkey
                .filter(|etype| !self.mode.permits_etype(*etype))
                .map(|etype| (etype, "Authenticator's subkey"))
        };
        if let Some((etype, which)) = withheld {
            return Err(plain(
                14,
                codes::STS_KRB_0157,
                sname.as_ref(),
                format!(
                    "the {which} is {}, which this KDC does not use in \
                     product mode (RFC 8429 deprecates it)",
                    etype_name(etype)
                ),
            ));
        }
        if authenticator.cname.name.join("/") != joined(&ticket.cname)
            || authenticator.crealm != ticket.crealm
        {
            return Err(plain(
                36,
                codes::STS_KRB_0031,
                sname.as_ref(),
                "the Authenticator and the ticket name different clients"
                    .to_string(),
            ));
        }
        // From here the client is known; the realm is still this KDC's own.
        let client = |code, error_code, text| {
            Stop::from(self.refuse(Refuse {
                code,
                error_code: Some(error_code),
                crealm: Some(&ticket.crealm),
                cname: Some(&ticket.cname),
                sname: sname.as_ref(),
                e_text: text,
                ..Refuse::default()
            }))
        };
        let at = self.now();
        if ms_of(ticket.endtime) <= at {
            return Err(client(
                32,
                codes::STS_KRB_0032,
                format!("the ticket expired at {}", ticket.endtime.iso()),
            ));
        }
        if let Some(why) = not_yet_valid(&ticket, at, self.skew_ms()) {
            return Err(plain(
                33,
                codes::STS_KRB_0033,
                sname.as_ref(),
                format!("the ticket {why}"),
            ));
        }
        if let Some(text) = self.revoked_by_sign_out(&ticket) {
            return Err(client(20, codes::STS_KRB_0034, text));
        }
        let skew = (at - ms_of(authenticator.ctime)).abs();
        if skew > self.skew_ms() {
            return Err(client(
                37,
                codes::STS_KRB_0035,
                format!(
                    "the Authenticator's clock is {} seconds out",
                    rounded_seconds(skew)
                ),
            ));
        }
        let Some(cksum) = &authenticator.cksum else {
            return Err(plain(
                50,
                codes::STS_KRB_0036,
                sname.as_ref(),
                "the TGS-REQ Authenticator carries no checksum over the \
                 request body"
                    .to_string(),
            ));
        };
        let covers = profile
            .verify_checksum(
                &session.key,
                key_usage::TGS_REQ_AUTH_CKSUM,
                &request.req_body.bytes()?,
                &cksum.checksum,
            )
            .unwrap_or_else(|e| {
                tracing::warn!(
                    "krb5: could not verify the request-body checksum: {e}"
                );
                false
            });
        if !covers {
            return Err(client(
                50,
                codes::STS_KRB_0037,
                format!(
                    "the Authenticator's checksum does not match the request \
                     body (checksum type {}, key usage 6)",
                    cksum.r#type
                ),
            ));
        }
        if let (Some(provider), Some(armored)) = (provider, &armored) {
            let opened = provider
                .open_tgs(
                    armored,
                    TgsArmor {
                        ap_req: &pa_tgs.value,
                        ticket_key: session,
                        subkey: authenticator.subkey.as_ref(),
                        realm: &ap_req.ticket.realm,
                        client: &format!(
                            "{}@{}",
                            joined(&ticket.cname),
                            ticket.crealm
                        ),
                    },
                )
                .await
                .map_err(|why| client(why.code, why.error_code, why.e_text))?;
            let mut padata = vec![pa_tgs];
            padata.extend(opened.padata);
            request = KdcReq {
                padata,
                req_body: opened.req_body,
                ..request
            };
            *fast = Some(opened.fast);
            self.serves_body(&request)?;
        }
        let presented = Presented {
            request,
            bytes,
            ap_req,
            ticket,
            opened_with,
            authenticator,
            fast: fast.clone(),
            at,
            arrivals: Mutex::new(Vec::new()),
        };
        self.may_buy(&presented)?;
        Ok(presented)
    }

    fn serves_body(&self, request: &KdcReq) -> Step<()> {
        let body = &request.req_body;
        if self.serves(&body.realm) {
            return Ok(());
        }
        let served = self.realm.served().join(" and ");
        Err(self
            .refuse(Refuse {
                code: 68,
                error_code: Some(codes::STS_KRB_0121),
                sname: body.sname.as_ref(),
                e_text: format!(
                    "this KDC serves {}, not {}",
                    if served.is_empty() {
                        "no realm here"
                    } else {
                        &served
                    },
                    body.realm
                ),
                ..Refuse::default()
            })
            .into())
    }

    /// The ticket presented, opened with the key of whom it is for.
    fn open_presented(
        &self,
        ap_req: &ApReq,
        asked: Option<&PrincipalName>,
    ) -> Step<(EncTicketPart, EncryptionKey)> {
        let ticket = &ap_req.ticket;
        let refuse = |code, error_code, sname, text| {
            Stop::from(self.refuse(Refuse {
                code,
                error_code: Some(error_code),
                sname,
                e_text: text,
                ..Refuse::default()
            }))
        };
        let whose = joined(&ticket.sname);
        let Some(service) = self.find(&ticket.sname.name, &ticket.realm) else {
            let why = self.trust_problem(&ticket.sname.name, &ticket.realm);
            return Err(if why.is_empty() {
                refuse(
                    7,
                    codes::STS_KRB_0028,
                    Some(&ticket.sname),
                    format!(
                        "the ticket presented is for {whose}, which this KDC \
                         does not know"
                    ),
                )
            } else {
                refuse(
                    7,
                    codes::STS_KRB_0229,
                    Some(&ticket.sname),
                    format!(
                        "the ticket presented is for {whose}@{}, and {why}",
                        ticket.realm
                    ),
                )
            });
        };
        let profile = Enctype::by_id(ticket.enc_part.etype)?;
        let opened =
            self.ticket_key(&service, &ticket.enc_part)
                .and_then(|found| match found {
                    Ok(key) => {
                        let plain = profile.decrypt(
                            &key.key,
                            key_usage::KDC_REP_TICKET,
                            &ticket.enc_part.cipher,
                        )?;
                        Ok(Ok((EncTicketPart::read(&plain)?, key)))
                    }
                    Err(text) => Ok(Err(text)),
                });
        match opened {
            Ok(Ok(opened)) => Ok(opened),
            Ok(Err(text)) => Err(refuse(44, codes::STS_KRB_0115, asked, text)),
            Err(e) => {
                tracing::info!(
                    "krb5: the presented ticket will not decrypt: {e}"
                );
                Err(refuse(
                    31,
                    codes::STS_KRB_0029,
                    asked,
                    format!(
                        "the ticket does not decrypt with this KDC's key for \
                         {whose}"
                    ),
                ))
            }
        }
    }

    /// Was the client signed out after this ticket was authenticated? A
    /// renewal keeps its authtime, so it is caught too.
    fn revoked_by_sign_out(&self, ticket: &EncTicketPart) -> Option<String> {
        if !self.settings.flag("logout.kerberosSignOut") {
            return None;
        }
        let at = self.signed_out(&ticket.cname.name, &ticket.crealm)?;
        if ms_of(ticket.authtime) >= sign_out_boundary(at) {
            return None;
        }
        Some(format!(
            "the ticket was authenticated at {} and {}@{} signed out at {}; \
             authenticate again to get a ticket newer than that instant \
             (this one stays refused, renewed or not)",
            ticket.authtime.iso(),
            joined(&ticket.cname),
            ticket.crealm,
            iso_ms(at)
        ))
    }

    /// Only a TGT buys a ticket; anything else may renew itself.
    fn may_buy(&self, p: &Presented<'_>) -> Step<()> {
        let refuse = |code, error_code, text: String| {
            Err(Stop::from(self.refuse(Refuse {
                code,
                error_code: Some(error_code),
                crealm: Some(&p.ticket.crealm),
                cname: Some(&p.ticket.cname),
                sname: p.request.req_body.sname.as_ref(),
                e_text: text,
                ..Refuse::default()
            })))
        };
        let own = &p.ap_req.ticket.sname;
        let tgt = own.name.len() == 2 && own.name[0] == "krbtgt";
        let renews_itself = p.asks(option::RENEW)
            && p.request
                .req_body
                .sname
                .as_ref()
                .is_some_and(|asked| joined(asked) == joined(own))
            && p.answering() == p.issuer();
        if !tgt && !renews_itself {
            return refuse(
                35,
                codes::STS_KRB_0166,
                format!(
                    "the ticket in the PA-TGS-REQ is for {}, not a \
                     ticket-granting service; only a TGT buys other tickets \
                     (a service ticket may only be renewed, naming its own \
                     server)",
                    joined(own)
                ),
            );
        }
        let mut carried =
            authorization_types(p.authenticator.authorization_data.as_deref());
        carried.extend(authorization_types(
            p.ticket.authorization_data.as_deref(),
        ));
        if carried.contains(&AD_FX_FAST_ARMOR) {
            return refuse(
                60,
                codes::STS_KRB_0167,
                "the ticket or Authenticator carries AD-fx-fast-armor (71): \
                 it was made to be FAST armor and cannot buy a ticket"
                    .to_string(),
            );
        }
        if p.fast.is_none() && carried.contains(&AD_FX_FAST_USED) {
            return refuse(
                41,
                codes::STS_KRB_0168,
                "the ticket or Authenticator carries AD-fx-fast-used (72) \
                 and this request is not armored with FAST"
                    .to_string(),
            );
        }
        if p.ticket.flags.contains(&flag::ANONYMOUS) {
            return refuse(
                12,
                codes::STS_KRB_0198,
                "an anonymous ticket is FAST armor on this KDC and buys no \
                 other ticket"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// The second half of `answerTgsReq()`.
    async fn answer_tgs(&self, p: &Presented<'_>) -> Step<Reply> {
        let body = &p.request.req_body;
        let answering = p.answering();
        let s4u_asked = p.request.padata.iter().any(|one| {
            one.r#type == pa::FOR_USER || one.r#type == pa::S4U_X509_USER
        }) || p.asks(option::CNAME_IN_ADDL_TKT);
        let mut service = self.find(components(&body.sname), answering);
        if service.is_none() && s4u_asked && self.own(answering) {
            // The service of an S4U request may be another realm's, and the
            // user's side of it is settled here before it is referred.
            let signer = self
                .krbtgt(answering)
                .map(|krbtgt| self.signing_key(&krbtgt))
                .transpose()?
                .flatten();
            if let Some(signer) = signer {
                let early = self.resolve_s4u(p, &signer)?;
                if let Some(reply) = self.s4u_referral(p, &early).await? {
                    return Ok(reply);
                }
            }
        }
        if service.is_none() {
            match self.elsewhere(p).await? {
                Elsewhere::Referred(reply) => return Ok(reply),
                Elsewhere::Here(created) => service = Some(*created),
            }
        }
        let (Some(service), Some(sname)) = (service, &body.sname) else {
            named(&body.sname)?;
            return Err(Stop::Fault(sts_kerberos::Krb5Error::new(
                "no service",
            )));
        };
        let of_user = self.role_question(p, &service, sname, s4u_asked)?;
        let onward = sname.name.len() == 2
            && sname.name[0] == "krbtgt"
            && sname.name[1] != answering;
        let path = self.cross_realm_path(p, onward);
        if let Some(problem) = &path.problem {
            return p.refuse(self, 28, problem.code, problem.message.clone());
        }
        let Some(krbtgt) = self.krbtgt(answering) else {
            tracing::error!(
                "{}krb5: there is no krbtgt principal for {answering}, so no \
                 ticket can be signed",
                tag(codes::STS_KRB_0022)
            );
            return p.refuse(
                self,
                7,
                codes::STS_KRB_0022,
                format!("this KDC has no krbtgt principal for {answering}"),
            );
        };
        let etype = self.service_etype(p, &service)?;
        let kdc_key = match self.signing_key(&krbtgt)? {
            Some(key) => key,
            None => self.key(&krbtgt, etype)?,
        };
        let user_key = self.user_to_user(p, sname, &krbtgt)?;
        if p.asks(option::FORWARDED) {
            self.may_forward(p, sname)?;
        }
        if p.asks(option::RENEW) {
            self.may_renew(p, sname)?;
        }
        let s4u = self.resolve_s4u(p, &kdc_key)?;
        if let Some(reply) = self.s4u_referral(p, &s4u).await? {
            return Ok(reply);
        }
        let s4u = match s4u {
            S4u::Issue(user) => Some(*user),
            _ => None,
        };
        if of_user {
            self.role_of_user(p, &service, s4u.as_ref())?;
        }
        self.issue_tgs(TgsIssue {
            p,
            service: &service,
            sname,
            path,
            etype,
            kdc_key,
            user_key,
            s4u,
        })
        .await
    }

    /// A service this realm does not hold: another realm's, or one
    /// development registers on sight.
    async fn elsewhere(&self, p: &Presented<'_>) -> Step<Elsewhere> {
        let name = components(&p.request.req_body.sname);
        let answering = p.answering();
        let target = self.realm.realm_for_service(name, self.trusts);
        if let Some(target) = target.as_deref().filter(|t| *t != answering) {
            let krbtgt = ["krbtgt".to_string(), target.to_string()];
            if let Some(trust) = self.find(&krbtgt, answering) {
                return self
                    .issue_referral(p, &trust, target, None)
                    .await
                    .map(Elsewhere::Referred);
            }
        }
        if let Some(created) =
            self.database.find_or_create_service(name, answering)
        {
            return Ok(Elsewhere::Here(Box::new(created)));
        }
        let domains = self.realm.service_domains.join(", ");
        p.refuse(
            self,
            7,
            codes::STS_KRB_0038,
            format!(
                "no such service principal: {}. On Active Directory this is \
                 an SPN that is not registered, or registered on a different \
                 account{}. In development mode this service registers a \
                 service on first sight when its host matches {}, and this \
                 one does not — GET /admin-api/kerberos/principals lists \
                 what it knows.",
                name.join("/"),
                target.map_or(String::new(), |target| format!(
                    ", or a trust with {target} that does not exist"
                )),
                if domains.is_empty() {
                    "(nothing configured)"
                } else {
                    &domains
                }
            ),
        )
    }

    /// The role question about whoever presented the ticket. `Ok(true)` when
    /// it is to be asked of the S4U user instead, once they are known.
    fn role_question(
        &self,
        p: &Presented<'_>,
        service: &Principal,
        sname: &PrincipalName,
        s4u_asked: bool,
    ) -> Step<bool> {
        let presenter = joined(&p.ticket.cname);
        let across =
            self.own(p.answering()) && p.ticket.crealm != p.answering();
        // A TGT for a foreign client is only a referral back.
        let waived = across && is_tgt(sname);
        let of_user = s4u_asked
            && !waived
            && self.settings.text("krb5.s4uRoleSubject") != "service";
        let application =
            format!("{}@{}", service.name.join("/"), p.answering());
        if !waived && !of_user {
            let subject = if across {
                RoleSubject {
                    name: p.client(),
                    cross_realm: true,
                    sids: match carried_pac(&p.ticket) {
                        Some(pac) => self
                            .filter_arriving(
                                p,
                                &pac,
                                p.issuer(),
                                &p.client(),
                                false,
                            )?
                            .believed(),
                        None => Vec::new(),
                    },
                }
            } else {
                RoleSubject {
                    name: presenter.clone(),
                    cross_realm: false,
                    sids: Vec::new(),
                }
            };
            if let Err(why) = self.policy.may_issue(&RoleQuestion {
                application: application.clone(),
                subject,
                actor: None,
            }) {
                return p.refuse(self, 12, codes::STS_KRB_0039, why);
            }
        }
        if !across && !is_tgt(sname) {
            if let Some(why) = self
                .policy
                .role_choice_refusal(&presenter, Some(&application))
            {
                return p.refuse(self, 12, codes::STS_XACML_0332, why);
            }
        }
        Ok(of_user)
    }

    /// The role question about the user a service asks in the name of
    /// (`krb5.s4uRoleSubject` is `user`).
    fn role_of_user(
        &self,
        p: &Presented<'_>,
        service: &Principal,
        s4u: Option<&Impersonated>,
    ) -> Step<()> {
        let presenter = joined(&p.ticket.cname);
        let subject = match s4u {
            None => RoleSubject {
                name: presenter.clone(),
                cross_realm: false,
                sids: Vec::new(),
            },
            Some(user) => {
                let across = self.own(p.answering())
                    && user.client_realm != p.answering();
                let name = joined(&user.client_name);
                RoleSubject {
                    name: if across {
                        format!("{name}@{}", user.client_realm)
                    } else {
                        name
                    },
                    cross_realm: across,
                    sids: if across {
                        user.subject_sids.clone()
                    } else {
                        Vec::new()
                    },
                }
            }
        };
        let answer = self.policy.may_issue(&RoleQuestion {
            application: format!(
                "{}@{}",
                service.name.join("/"),
                p.answering()
            ),
            subject,
            actor: s4u.map(|_| presenter),
        });
        let Err(why) = answer else {
            return Ok(());
        };
        if let Some(user) = s4u {
            self.record_delegation(user.record.refused(&why));
        }
        p.refuse(self, 12, codes::STS_KRB_0039, why)
    }

    // A hot path: it hands one event on; no span.
    pub(super) fn record_delegation(&self, record: DelegationRecord) {
        self.records.record(KdcEvent::Delegation(Box::new(record)));
    }

    fn service_etype(
        &self,
        p: &Presented<'_>,
        service: &Principal,
    ) -> Step<i64> {
        let offered = &p.request.req_body.etypes;
        if let Some(etype) = self.choose(service, offered) {
            return Ok(etype);
        }
        let name = service.name.join("/");
        let ours = names_of(&self.supported(service));
        match self.withheld(offered) {
            Some(text) => p.refuse(
                self,
                14,
                codes::STS_KRB_0156,
                format!("{text}{name} supports {ours}"),
            ),
            None => p.refuse(
                self,
                14,
                codes::STS_KRB_0040,
                format!(
                    "no common encryption type for {name}: it supports {ours}"
                ),
            ),
        }
    }

    /// `userToUserKey()`: the session key of the server's own TGT, which a
    /// server with no long-term key it can use is reached under (RFC 4120
    /// section 3.7).
    fn user_to_user(
        &self,
        p: &Presented<'_>,
        sname: &PrincipalName,
        krbtgt: &Principal,
    ) -> Step<Option<EncryptionKey>> {
        if !p.asks(option::ENC_TKT_IN_SKEY) {
            return Ok(None);
        }
        let answering = p.answering();
        let refuse = |code, text: String| {
            p.refuse(self, code, codes::STS_KRB_0169, text)
        };
        let sent = p.request.req_body.additional_tickets.as_deref();
        let Some(sent) = sent.and_then(<[_]>::first) else {
            return refuse(
                13,
                "ENC-TKT-IN-SKEY needs the server's TGT in \
                 additional-tickets"
                    .to_string(),
            );
        };
        if sent.sname.name != ["krbtgt", answering] || sent.realm != answering {
            return refuse(
                13,
                format!(
                    "the additional ticket is for {}@{}, not \
                     krbtgt/{answering}",
                    joined(&sent.sname),
                    sent.realm
                ),
            );
        }
        let opened = self.ticket_key(krbtgt, &sent.enc_part).and_then(|key| {
            let Ok(key) = key else {
                return Ok(None);
            };
            let plain = Enctype::by_id(sent.enc_part.etype)?.decrypt(
                &key.key,
                key_usage::KDC_REP_TICKET,
                &sent.enc_part.cipher,
            )?;
            EncTicketPart::read(&plain).map(Some)
        });
        let part = match opened {
            Ok(Some(part)) => part,
            other => {
                if let Err(e) = other {
                    tracing::debug!("Caught in Kdc::user_to_user(): {e}");
                }
                return refuse(
                    31,
                    "the additional ticket does not open under this realm's \
                     krbtgt key"
                        .to_string(),
                );
            }
        };
        if let Some(why) = not_yet_valid(&part, self.now(), self.skew_ms()) {
            return refuse(33, format!("the additional ticket {why}"));
        }
        if ms_of(part.endtime) + self.skew_ms() <= self.now() {
            return refuse(
                32,
                format!(
                    "the additional ticket expired at {}",
                    part.endtime.iso()
                ),
            );
        }
        let (asked, owner) = (joined(sname), joined(&part.cname));
        if asked != owner || part.crealm != answering {
            return refuse(
                26,
                format!(
                    "the request names {asked} and the additional ticket was \
                     issued to {owner}@{}",
                    part.crealm
                ),
            );
        }
        if !self.mode.permits_etype(part.key.etype) {
            return refuse(
                14,
                format!(
                    "the additional ticket's session key is {}, which this \
                     KDC does not use in product mode (RFC 8429)",
                    etype_name(part.key.etype)
                ),
            );
        }
        Ok(Some(part.key))
    }

    /// The FORWARDED option: the client hands its credentials over.
    fn may_forward(
        &self,
        p: &Presented<'_>,
        sname: &PrincipalName,
    ) -> Step<()> {
        let answering = p.answering();
        let record = DelegationRecord {
            r#type: ActKind::Forwarded,
            initial: Party {
                presented: Some(p.client()),
                application: None,
                what: "the client handing its own ticket-granting ticket \
                       over"
                    .to_string(),
            },
            intermediary: Party {
                presented: Some(String::new()),
                application: None,
                what: "UNKNOWN, and unknowable here. The client will put \
                       this ticket in a KRB-CRED and give it to whichever \
                       service it chooses; this KDC is never told which, and \
                       is never consulted again"
                    .to_string(),
            },
            target: Party {
                presented: None,
                application: Some(
                    self.delegation.service_id(&sname.name, answering),
                ),
                what: "the ticket asked for — and with a forwarded TGT the \
                       holder can go on to ask for any other"
                    .to_string(),
            },
            consumed: vec![Token {
                kind: "Kerberos TGT".to_string(),
                note: "the client's own, which must itself be FORWARDABLE"
                    .to_string(),
            }],
            ..DelegationRecord::default()
        };
        let refuse = |error_code, text: String| {
            self.record_delegation(record.refused(&text));
            p.refuse(self, 13, error_code, text)
        };
        if !p.ticket.flags.contains(&flag::FORWARDABLE) {
            return refuse(
                codes::STS_KRB_0041,
                "the FORWARDED option needs a FORWARDABLE ticket to forward, \
                 and this one is not. An account flagged NOT_DELEGATED \
                 (\"sensitive and cannot be delegated\") is never issued \
                 one, which is how that flag protects it from every service \
                 at once."
                    .to_string(),
            );
        }
        let client = &p.ticket.cname;
        let known = self.find(&client.name, &p.ticket.crealm).is_some();
        if self.delegation.is_protected(&client.name, &p.ticket.crealm) {
            return refuse(
                codes::STS_KRB_0042,
                format!(
                    "{} is protected from delegation (stsNotDelegated or a \
                     protected group, Active Directory's NOT_DELEGATED and \
                     Protected Users), so its credentials may not be \
                     forwarded. Re-checked here as well as at the AS \
                     exchange, because a forwardable ticket issued before \
                     the flag was set would otherwise still work.",
                    joined(client)
                ),
            );
        }
        if p.issuer() != answering && self.own(answering) {
            let across =
                self.forwarded_across(p, sname, client, &p.ticket.crealm);
            if !across.allowed {
                return refuse(
                    super::s4u::trust_refusal(&across.refusal)
                        .unwrap_or(codes::STS_KRB_0233),
                    format!(
                        "a TGT is not forwarded across the trust with {}: {}",
                        p.issuer(),
                        across.why
                    ),
                );
            }
        }
        let mut record = record.issued(
            "nothing constrains it — that is what UNCONSTRAINED means. The \
             two checks that got this far are on the ACCOUNT (a forwardable \
             ticket, and not NOT_DELEGATED), never on where the credentials \
             may go"
                .to_string(),
            format!(
                "Whoever receives this ticket can obtain tickets to ANYTHING \
                 as {} until it expires, and this KDC will not be asked \
                 about it again. The target service's ok-as-delegate flag is \
                 ADVICE to the client and was enforced nowhere.",
                if known {
                    joined(client)
                } else {
                    "this client".to_string()
                }
            ),
        );
        record.produced = vec![Token {
            kind: "Kerberos TGT".to_string(),
            note: "flagged `forwarded`, to be handed over in a KRB-CRED"
                .to_string(),
        }];
        self.record_delegation(record);
        Ok(())
    }

    /// May a TGT be handed to this service across the trust it came by?
    fn forwarded_across(
        &self,
        p: &Presented<'_>,
        sname: &PrincipalName,
        client: &PrincipalName,
        client_realm: &str,
    ) -> Decision {
        self.delegation.decide(&Asked {
            mechanism: Mechanism::Forwarded,
            requester: &sname.name,
            subject: &client.name,
            target: &sname.name,
            realm: p.answering(),
            rbcd: false,
            subject_realm: Some(client_realm),
            requester_realm: None,
            target_realm: None,
            trust_partner: Some(p.issuer()),
            subject_sids: &[],
        })
    }

    fn may_renew(&self, p: &Presented<'_>, sname: &PrincipalName) -> Step<()> {
        let refuse =
            |code, error_code, text| p.refuse(self, code, error_code, text);
        if !p.ticket.flags.contains(&flag::RENEWABLE) {
            return refuse(
                13,
                codes::STS_KRB_0043,
                "the RENEW option was set but this ticket is not renewable. \
                 Renewability is asked for when the ticket is FIRST obtained \
                 (the RENEWABLE option on the AS-REQ) and cannot be added \
                 afterwards."
                    .to_string(),
            );
        }
        let Some(until) = p.ticket.renew_till else {
            return refuse(
                13,
                codes::STS_KRB_0044,
                "the ticket is flagged renewable but carries no renew-till, \
                 so there is no limit to renew it up to"
                    .to_string(),
            );
        };
        if ms_of(until) <= p.at {
            return refuse(
                32,
                codes::STS_KRB_0045,
                format!(
                    "renew-till passed at {}. A renewable ticket can be \
                     renewed repeatedly but only up to that instant, which \
                     does not move — otherwise it would never expire.",
                    until.iso()
                ),
            );
        }
        let own = joined(&p.ap_req.ticket.sname);
        if joined(sname) != own {
            return refuse(
                13,
                codes::STS_KRB_0046,
                format!(
                    "a renewal must name the SAME service as the ticket \
                     being renewed ({own}), not {}",
                    joined(sname)
                ),
            );
        }
        if let [username] = p.ticket.cname.name.as_slice() {
            if p.ticket.crealm == p.answering() {
                self.records.record(KdcEvent::Activity {
                    username: username.clone(),
                });
            }
        }
        Ok(())
    }

    async fn issue_tgs(&self, i: TgsIssue<'_>) -> Step<Reply> {
        let p = i.p;
        let body = &p.request.req_body;
        let answering = p.answering();
        let (client_name, client_realm) = match &i.s4u {
            Some(user) => (&user.client_name, user.client_realm.as_str()),
            None => (&p.ticket.cname, p.ticket.crealm.as_str()),
        };
        let mut flags = self.tgs_flags(&i, client_name, client_realm);
        let session = self.session_key(i.etype)?;
        let renews = p.asks(option::RENEW);
        let presented_until = p.ticket.renew_till.map(ms_of);
        let endtime = self.till(ms_of(body.till), p.at).min(match renews {
            true => presented_until.unwrap_or(i64::MAX),
            false => ms_of(p.ticket.endtime),
        });
        let renew = if renews {
            presented_until
        } else {
            let renewable = p.ticket.flags.contains(&flag::RENEWABLE)
                && presented_until.is_some();
            let until = renew_till(
                &RenewAsk {
                    options: &body.kdc_options,
                    rtime: body.rtime.map(ms_of),
                    till: ms_of(body.till),
                    start: p.at,
                    endtime,
                    inherited: renewable,
                    presented: Some((renewable, presented_until)),
                    not_after: None,
                },
                self.renew_lifetime_ms(),
            );
            flags.retain(|f| *f != flag::RENEWABLE);
            if until.is_some() {
                flags.push(flag::RENEWABLE);
            }
            until
        };
        // User-to-user names no version: the key is a session's.
        let (service_key, kvno) = match &i.user_key {
            Some(key) => (key.clone(), None),
            None => {
                let etype = self
                    .supported(i.service)
                    .first()
                    .copied()
                    .unwrap_or(i.etype);
                (self.key(i.service, etype)?, Some(i.service.kvno))
            }
        };
        let mut shape = Shape {
            flags: &flags,
            session: &session,
            crealm: client_realm,
            cname: client_name,
            transited: (i.path.checked || !i.path.contents.is_empty())
                .then(|| i.path.contents.clone()),
            authtime: ms_of(p.ticket.authtime),
            starttime: p.at,
            endtime,
            renew_till: renew,
        }
        .build();
        shape.extra = self
            .carried_indicators(&i, client_realm, &shape, &service_key)
            .await?;
        let (data, claims) = self.tgs_pac(
            &i,
            (client_name, client_realm),
            &shape,
            &service_key,
        )?;
        let ticket =
            shape.seal(&data, answering, i.sname, &service_key, kvno)?;
        let certificate = match i.s4u.as_ref().and_then(|u| u.x509.as_ref()) {
            Some((named, key)) => vec![named.reply(key)?],
            None => Vec::new(),
        };
        self.record_tgs(
            &i,
            (client_name, client_realm),
            &flags,
            endtime,
            claims.as_ref(),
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
                crealm: client_realm,
                cname: client_name,
                fast: p.fast.as_ref(),
                reply_key,
                kvno: None,
                usage,
                padata: certificate.clone(),
                fast_padata: certificate,
            })
            .await?)
    }

    fn tgs_flags(
        &self,
        i: &TgsIssue<'_>,
        client_name: &PrincipalName,
        client_realm: &str,
    ) -> Vec<u32> {
        let p = i.p;
        let answering = p.answering();
        let across = p.issuer() != answering && self.own(answering);
        let source_ok = p.ticket.flags.contains(&flag::OK_AS_DELEGATE);
        let mut flags: Vec<u32> = p
            .ticket
            .flags
            .iter()
            .copied()
            .filter(|f| {
                *f != flag::INITIAL
                    && *f != flag::TRANSITED_POLICY_CHECKED
                    && !(across && *f == flag::OK_AS_DELEGATE)
            })
            .collect();
        if i.path.checked {
            // Before the filter in Node, and the filter keeps it.
            flags.push(flag::TRANSITED_POLICY_CHECKED);
        }
        if !flags.contains(&flag::OK_AS_DELEGATE)
            && self
                .delegation
                .trusted_for_delegation(&i.sname.name, answering)
        {
            let ok = !across
                || (source_ok
                    && self
                        .forwarded_across(p, i.sname, client_name, client_realm)
                        .allowed);
            if ok {
                flags.push(flag::OK_AS_DELEGATE);
            }
        }
        match i.s4u.as_ref().map(|u| (&u.kind, u.forwardable)) {
            Some((Kind::ToSelf, forwardable)) => {
                flags.retain(|f| *f != flag::FORWARDABLE);
                if forwardable {
                    flags.push(flag::FORWARDABLE);
                }
            }
            Some((Kind::Proxy { .. }, _)) => {
                let had = flags.contains(&flag::FORWARDABLE);
                flags.retain(|f| *f != flag::FORWARDABLE);
                if had
                    && p.asks(option::FORWARDABLE)
                    && !self
                        .delegation
                        .is_protected(&client_name.name, client_realm)
                {
                    flags.push(flag::FORWARDABLE);
                }
            }
            None => {}
        }
        if p.asks(option::FORWARDED) {
            with_flag(&mut flags, flag::FORWARDED);
        }
        super::answers_enc_pa_rep(&mut flags);
        flags
    }

    /// The authentication indicators and verified CAs of this realm's own
    /// TGT, carried into the ticket it buys.
    async fn carried_indicators(
        &self,
        i: &TgsIssue<'_>,
        client_realm: &str,
        shape: &TicketShape,
        service_key: &EncryptionKey,
    ) -> Krb5Result<Vec<AuthorizationEntry>> {
        let p = i.p;
        let answering = p.answering();
        let Some(provider) = self.preauth.filter(|_| {
            i.s4u.is_none()
                && client_realm == answering
                && p.ap_req.ticket.sname.name == ["krbtgt", answering]
                && p.issuer() == answering
        }) else {
            return Ok(Vec::new());
        };
        let data = p.ticket.authorization_data.as_deref().unwrap_or(&[]);
        let carried = provider.ticket_indicators(data, &p.opened_with).await?;
        if let Some(problem) = &carried.problem {
            tracing::error!(
                "{}krb5: the TGT for {} carries {problem}; its \
                 authentication indicators are NOT carried into the service \
                 ticket",
                tag(codes::STS_KRB_0153),
                p.client()
            );
        }
        let mut out = Vec::new();
        if !carried.indicators.is_empty() {
            out = provider
                .indicator_data(
                    &carried.indicators,
                    shape,
                    &i.kdc_key,
                    service_key,
                )
                .await?;
        }
        out.extend(
            data.iter()
                .filter(|entry| {
                    entry.r#type == ad_type::IF_RELEVANT
                        && inside(entry)
                            .iter()
                            .any(|one| one.r#type == AD_INITIAL_VERIFIED_CAS)
                })
                .cloned(),
        );
        Ok(out)
    }

    /// The PAC of the ticket issued: built here for this realm's own
    /// client, and otherwise the one that was presented, signed again.
    fn tgs_pac(
        &self,
        i: &TgsIssue<'_>,
        client: (&PrincipalName, &str),
        shape: &TicketShape,
        service_key: &EncryptionKey,
    ) -> Step<(Vec<AuthorizationEntry>, Option<TicketClaims>)> {
        let p = i.p;
        let answering = p.answering();
        let (client_name, client_realm) = client;
        let to_tgs = is_tgt(i.sname);
        let spn = format!("{}@{answering}", joined(i.sname));
        let spn = (!to_tgs).then_some(spn.as_str());
        let again = |pac: &[u8], claims, delegation| {
            resigned(
                &pac_for_target(pac, to_tgs)?,
                Resign {
                    server_key: service_key,
                    kdc_key: &i.kdc_key,
                    ticket: (!to_tgs).then_some(shape),
                    extended: !to_tgs,
                    claims,
                    delegation,
                },
            )
        };
        if let Some(Kind::Proxy { evidence, pac, .. }) =
            i.s4u.as_ref().map(|u| &u.kind)
        {
            // The user's PAC is the evidence's: this KDC does not invent
            // one on a service's word.
            let carried = pac.clone().or_else(|| carried_pac(evidence));
            let Some(pac) = carried else {
                return Ok((Vec::new(), None));
            };
            let (change, claims) =
                self.resigned_claims(&pac, &joined(client_name), spn);
            let trail = DelegationSpec {
                s4u2proxy_target: Some(joined(i.sname).into()),
                transited_services: delegated_through(evidence)
                    .into_iter()
                    .chain([Some(p.client().into())])
                    .collect(),
            };
            return Ok((again(&pac, change, Some(trail))?, claims));
        }
        let Some(presented) = carried_pac(&p.ticket) else {
            tracing::info!(
                "krb5: the presented TGT carries no PAC, so neither does the \
                 service ticket issued from it"
            );
            return Ok((Vec::new(), None));
        };
        if client_realm != answering {
            let name = format!("{}@{client_realm}", joined(client_name));
            let filtered =
                self.filter_arriving(p, &presented, p.issuer(), &name, false)?;
            if !filtered.refused.is_empty() {
                return p.refuse(
                    self,
                    12,
                    codes::STS_KRB_0239,
                    format!(
                        "the PAC may not cross the trust with {}: {}",
                        p.issuer(),
                        filtered.refused
                    ),
                );
            }
            // Node reads the claims off the PAC as it was presented, before
            // the filter.
            let (change, claims) = self.resigned_claims(&presented, &name, spn);
            return Ok((again(&filtered.bytes, change, None)?, claims));
        }
        let Some(account) = self.find(&client_name.name, client_realm) else {
            tracing::info!(
                "krb5: the TGT names {}, which is not in the principal \
                 table; issuing a service ticket with NO PAC",
                joined(&p.ticket.cname)
            );
            return Ok((Vec::new(), None));
        };
        let claims = self.claims_for_ticket(
            &joined(client_name),
            spn,
            // A user S4U2Self named has no TGT to take them from.
            i.s4u.is_none().then(|| claims_carried_by(&presented)),
        );
        let pac = self.mint_pac(
            &account,
            &PacAsk {
                claims: claims.as_ref(),
                authtime: ms_of(p.ticket.authtime),
                client_realm,
                server_key: service_key,
                kdc_key: &i.kdc_key,
                service_ticket: (!to_tgs).then_some(shape),
                pac_requested: true,
            },
        )?;
        Ok((wrap_pac_as_authorization_data(&pac), claims))
    }

    fn record_tgs(
        &self,
        i: &TgsIssue<'_>,
        client: (&PrincipalName, &str),
        flags: &[u32],
        endtime: i64,
        claims: Option<&TicketClaims>,
    ) {
        let p = i.p;
        let answering = p.answering();
        let kind = if is_tgt(i.sname) {
            "TGT"
        } else {
            "service ticket"
        };
        let user = format!("{}@{}", joined(client.0), client.1);
        let (service, etype) = (joined(i.sname), etype_name(i.etype));
        let flags = ticket_flag_names(flags).join(", ");
        tracing::info!(
            "krb5: {answering} issued a {kind} for {user} to {service} \
             using {etype}, flags [{flags}]{}",
            i.s4u.as_ref().map_or(String::new(), |u| format!(
                " [S4U2{}, requested by {}]",
                u.kind.name(),
                p.client()
            ))
        );
        self.record_ticket(
            kind,
            client,
            (answering, i.sname),
            i.etype,
            endtime,
            claims.map(|c| (c, client.1 == answering)),
        );
        if let Some(s4u) = &i.s4u {
            let mut record = s4u.record.clone();
            record.produced = vec![Token {
                kind: format!("Kerberos {kind}"),
                note: format!(
                    "for {user} to {service}, {etype}, flags [{flags}]"
                ),
            }];
            self.record_delegation(record);
        }
        let spn = format!("{service}@{answering}");
        let application = self.delegation.service_id(&i.sname.name, answering);
        self.records.record(KdcEvent::ServiceSeen {
            spn: (application == spn).then_some(spn),
            application: application.clone(),
            user: user.clone(),
        });
        self.records.record(KdcEvent::Authentication {
            presented: user,
            method: match &i.s4u {
                None => "TGS-REQ with a TGT (PA-TGS-REQ)".to_string(),
                Some(u) => format!(
                    "S4U2{} (impersonated; presented nothing)",
                    u.kind.name()
                ),
            },
            application: Some(application),
            note: match &i.s4u {
                None => format!("Asked {answering} for {service}."),
                Some(_) => format!(
                    "Requested by {}, which asked for a ticket in this \
                     user's name. The user was not here.",
                    joined(&p.ticket.cname)
                ),
            },
        });
    }
}

/// The services an evidence ticket was already delegated through.
fn delegated_through(
    evidence: &EncTicketPart,
) -> Vec<Option<crate::ndr::WideString>> {
    let pacs = find_pacs(evidence.authorization_data.as_deref().unwrap_or(&[]));
    let Some(found) = pacs.first() else {
        return Vec::new();
    };
    match Pac::parse(&found.bytes) {
        Ok(pac) => match pac
            .buffer(buffer_type::DELEGATION_INFO)
            .and_then(|b| b.parsed.as_ref())
        {
            Some(Parsed::DelegationInfo(info)) => {
                info.transited_services.clone()
            }
            _ => Vec::new(),
        },
        Err(e) => {
            tracing::info!(
                "krb5: could not read the evidence ticket's delegation \
                 info: {e}"
            );
            Vec::new()
        }
    }
}

enum Elsewhere {
    Referred(Reply),
    Here(Box<Principal>),
}

/// A TGS-REQ that will be answered with a ticket.
struct TgsIssue<'a> {
    p: &'a Presented<'a>,
    service: &'a Principal,
    sname: &'a PrincipalName,
    path: CrossRealmPath,
    /// The session key's enctype.
    etype: i64,
    kdc_key: EncryptionKey,
    /// The session key of the server's own TGT, for user-to-user.
    user_key: Option<EncryptionKey>,
    s4u: Option<Impersonated>,
}
