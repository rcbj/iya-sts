// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! S4U: a service asking for a ticket in somebody else's name ([MS-SFU]).
//! `resolveS4u()`, `crossRealmSelf()` and `s4uReferralReply()`.
//!
//! **Nothing here trusts what a service SAYS.** S4U2Self names the user
//! under a checksum in the requester's own key, which is integrity and not
//! authorization; S4U2Proxy presents an evidence ticket whose PAC this KDC
//! signed; and the issuance policy decides both.

use sts_core::errors::{codes, ErrorCode};
use sts_kerberos::crypto::{key_usage, Enctype};
use sts_kerberos::messages::{
    read_pa_pac_options, EncTicketPart, EncryptionKey, PaData, PaForUser,
    PrincipalName, Ticket,
};
use sts_kerberos::primitives::equal_constant_time;
use sts_kerberos::Krb5Result;

use super::cross_realm::{
    carried_pac, pac_identity, pac_sids, Onward, OnwardPac,
};
use super::events::{ActKind, DelegationRecord, Party, Token};
use super::tgs_exchange::Presented;
use super::ticket::{flag, not_yet_valid, option};
use super::{joined, named, pa, Kdc, Reply, Step};
use crate::delegation::{
    user_from_certificate, verify_evidence, Asked, Mechanism, S4uX509User,
};
use crate::principals::{resolve_enterprise, EnterpriseName};

/// `PAC_OPTION.RESOURCE_BASED_CONSTRAINED_DELEGATION`.
const PAC_OPTION_RBCD: u32 = 3;
/// The enctype whose checksum PA-FOR-USER is always made with.
const RC4: i64 = 23;

/// Whose ticket it is, when it is not the presenter's.
pub(super) struct Impersonated {
    pub kind: Kind,
    pub client_name: PrincipalName,
    pub client_realm: String,
    /// The SIDs a user of another realm carries, once filtered.
    pub subject_sids: Vec<String>,
    /// S4U2Self only: may the ticket be evidence?
    pub forwardable: bool,
    /// The PA-S4U-X509-USER to answer, and the key it was verified with.
    pub x509: Option<(S4uX509User, EncryptionKey)>,
    pub record: DelegationRecord,
}

pub(super) enum Kind {
    ToSelf,
    Proxy {
        evidence: Box<EncTicketPart>,
        /// The evidence's PAC as a trust let it in; `None` for this realm's
        /// own evidence.
        pac: Option<Vec<u8>>,
    },
}

impl Kind {
    // A hot path: a constant, for a record and a log line; no span.
    pub(super) fn name(&self) -> &'static str {
        match self {
            Kind::ToSelf => "self",
            Kind::Proxy { .. } => "proxy",
        }
    }
}

/// What an S4U request comes to.
pub(super) enum S4u {
    /// It is not one.
    NotAsked,
    Issue(Box<Impersonated>),
    /// Another realm answers it.
    Refer(Box<Onward>),
}

/// `TRUST_REFUSAL_CODES`: a refusal the trust's own settings made.
// A hot path: a table lookup, once per refusal; no span.
pub(super) fn trust_refusal(refusal: &str) -> Option<ErrorCode> {
    match refusal {
        "trust-disabled" | "trust-direction" => Some(codes::STS_KRB_0230),
        "self-realm" => Some(codes::STS_KRB_0231),
        "classic-across-realms" => Some(codes::STS_KRB_0232),
        "tgt-delegation" => Some(codes::STS_KRB_0233),
        _ => None,
    }
}

/// `s4uByteArray()`: what PA-FOR-USER's checksum covers.
fn s4u_byte_array(user: &PaForUser) -> Vec<u8> {
    // JavaScript's `& 0xff` of each byte: the low 32 bits.
    let mut out = (user.user_name.r#type as u32).to_le_bytes().to_vec();
    for one in &user.user_name.name {
        out.extend_from_slice(one.as_bytes());
    }
    out.extend_from_slice(user.user_realm.as_bytes());
    out.extend_from_slice(if user.auth_package.is_empty() {
        b"Kerberos"
    } else {
        user.auth_package.as_bytes()
    });
    out
}

/// The user a service named, and how a reply names them back.
struct ForUser {
    name: PrincipalName,
    realm: String,
    x509: Option<(S4uX509User, EncryptionKey)>,
}

impl ForUser {
    fn text(&self) -> String {
        joined(&self.name)
    }
}

impl Kdc<'_> {
    /// `refuseS4u()`: the refusal, and the delegation recorded as refused.
    fn refuse_s4u<T>(
        &self,
        p: &Presented<'_>,
        record: &DelegationRecord,
        code: i64,
        error_code: ErrorCode,
        e_text: String,
    ) -> Step<T> {
        let refused = record.refused(&e_text);
        let reply = p.refusal(self, code, error_code, e_text);
        self.record_delegation(refused);
        Err(reply.into())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn resolve_s4u(
        &self,
        p: &Presented<'_>,
        kdc_key: &EncryptionKey,
    ) -> Step<S4u> {
        let find = |t| PaData::find(&p.request.padata, t);
        let for_user = find(pa::FOR_USER);
        let x509 = find(pa::S4U_X509_USER);
        let wants_self = for_user.is_some() || x509.is_some();
        let wants_proxy = p.asks(option::CNAME_IN_ADDL_TKT);
        if !wants_self && !wants_proxy {
            return Ok(S4u::NotAsked);
        }
        let sname = named(&p.request.req_body.sname)?;
        let mut record = DelegationRecord {
            r#type: if wants_self {
                ActKind::S4u2self
            } else {
                ActKind::S4u2proxyClassic
            },
            initial: Party {
                presented: Some(String::new()),
                application: None,
                what: "the user being impersonated, who is not involved in \
                       this exchange"
                    .to_string(),
            },
            intermediary: Party {
                presented: Some(p.client()),
                application: Some(
                    self.delegation
                        .service_id(&p.ticket.cname.name, &p.ticket.crealm),
                ),
                what: "the service that asked, and the only party here that \
                       presented a credential of its own"
                    .to_string(),
            },
            target: Party {
                presented: None,
                application: Some(
                    self.delegation.service_id(&sname.name, p.answering()),
                ),
                what: if wants_self {
                    "itself — S4U2Self is a request for a ticket to yourself"
                } else {
                    "the service being reached on the user's behalf"
                }
                .to_string(),
            },
            consumed: vec![Token {
                kind: "Kerberos TGS ticket".to_string(),
                note: "the requester's own service ticket, presented in the \
                       PA-TGS-REQ"
                    .to_string(),
            }],
            ..DelegationRecord::default()
        };
        if !wants_self {
            return self.s4u_proxy(p, sname, record, kdc_key);
        }
        if wants_proxy {
            return self.refuse_s4u(
                p,
                &record,
                13,
                codes::STS_KRB_0002,
                "PA-FOR-USER and cname-in-addl-tkt were BOTH sent. Those are \
                 the two halves of S4U and they are separate requests: \
                 S4U2Self obtains the evidence ticket, and S4U2Proxy then \
                 presents it."
                    .to_string(),
            );
        }
        let user = match (x509, for_user) {
            (Some(sent), _) => self.user_by_x509(p, sent, &mut record)?,
            (None, Some(sent)) => self.user_by_name(p, sent, &mut record)?,
            (None, None) => return Ok(S4u::NotAsked),
        };
        let user = self.enterprise_user(p, user, &mut record)?;
        let requester = joined(&p.ticket.cname);
        if joined(sname) != requester {
            return self.refuse_s4u(
                p,
                &record,
                13,
                codes::STS_KRB_0006,
                format!(
                    "S4U2Self is a request for a ticket to YOURSELF: \
                     {requester} asked for {}. Reaching another service on a \
                     user's behalf is S4U2Proxy, which needs the evidence \
                     ticket and an authorization to match.",
                    joined(sname)
                ),
            );
        }
        if self.own(p.answering())
            && !(user.realm == p.answering()
                && p.ticket.crealm == p.answering())
        {
            return self.cross_realm_self(p, user, &record);
        }
        self.own_self(p, user, &record)
    }

    // ---- S4U2Self --------------------------------------------------------

    /// The user of a PA-FOR-USER.
    fn user_by_name(
        &self,
        p: &Presented<'_>,
        sent: &PaData,
        record: &mut DelegationRecord,
    ) -> Step<ForUser> {
        let user = match PaForUser::read(&sent.value) {
            Ok(user) => user,
            Err(e) => {
                return self.refuse_s4u(
                    p,
                    record,
                    13,
                    codes::STS_KRB_0003,
                    format!("PA-FOR-USER does not decode: {e}"),
                )
            }
        };
        record.initial.presented =
            Some(format!("{}@{}", joined(&user.user_name), user.user_realm));
        record.consumed.push(Token {
            kind: "PA-FOR-USER".to_string(),
            note: "names the user, checksummed under the requester's TGT \
                   session key — integrity, not authorization"
                .to_string(),
        });
        if !self.legacy_hashes {
            return self.refuse_s4u(
                p,
                record,
                12,
                codes::STS_KRB_0256,
                "S4U2Self is checksummed with HMAC-MD5, which this realm \
                 does not use unless crypto.allowLegacyHashes is on."
                    .to_string(),
            );
        }
        let arcfour = Enctype::by_id(RC4)?;
        let expected = arcfour.checksum(
            &p.ticket.key.key,
            key_usage::PA_FOR_USER_CKSUM,
            &s4u_byte_array(&user),
        )?;
        if !equal_constant_time(&expected, &user.cksum.checksum) {
            return self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0004,
                "the PA-FOR-USER checksum does not verify. It is HMAC-MD5 \
                 (not the session key's own checksum type) at key usage 17, \
                 over the name type as four little-endian bytes then the \
                 name components, the realm and the auth-package \
                 concatenated."
                    .to_string(),
            );
        }
        if user.cksum.r#type != arcfour.checksum_type {
            tracing::info!(
                "krb5: PA-FOR-USER carries cksumtype {} rather than -138",
                user.cksum.r#type
            );
        }
        Ok(ForUser {
            name: user.user_name,
            realm: user.user_realm,
            x509: None,
        })
    }

    /// The user of a PA-S4U-X509-USER, by name, by certificate or by both,
    /// which then have to agree.
    fn user_by_x509(
        &self,
        p: &Presented<'_>,
        sent: &PaData,
        record: &mut DelegationRecord,
    ) -> Step<ForUser> {
        // The Authenticator's subkey where there is one (#2704).
        let (key, whose) = match &p.authenticator.subkey {
            Some(subkey) => {
                (subkey.clone(), "the TGS-REQ Authenticator's subkey")
            }
            None => (p.ticket.key.clone(), "the TGT session key"),
        };
        let x509 = match S4uX509User::read(&sent.value) {
            Ok(x509) => x509,
            Err(e) => {
                return self.refuse_s4u(
                    p,
                    record,
                    13,
                    codes::STS_KRB_0170,
                    format!("PA-S4U-X509-USER does not decode: {e}"),
                )
            }
        };
        record.initial.presented = Some(format!(
            "{}@{}",
            x509.cname
                .as_ref()
                .map_or_else(|| "a certificate".to_string(), joined),
            x509.crealm
        ));
        record.consumed.push(Token {
            kind: "PA-S4U-X509-USER".to_string(),
            note: format!(
                "names the user by {}, checksummed under {whose}",
                match (&x509.certificate, &x509.cname) {
                    (Some(_), Some(_)) => "certificate and name",
                    (Some(_), None) => "certificate",
                    (None, _) => "name",
                }
            ),
        });
        if !x509.verify(&key)? {
            return self.refuse_s4u(
                p,
                record,
                41,
                codes::STS_KRB_0171,
                format!(
                    "the PA-S4U-X509-USER checksum does not verify under \
                     {whose}. It is the required checksum (HMAC-MD5 for RC4) \
                     of the Authenticator's subkey when the TGS-REQ carries \
                     one, and of the TGT session key otherwise ([MS-SFU] \
                     2.2.2), at key usage 26, over the DER of the S4UUserID."
                ),
            );
        }
        let nonce = p.request.req_body.nonce;
        if x509.nonce != nonce {
            return self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0172,
                format!(
                    "the S4UUserID's nonce ({}) is not the request body's \
                     ({nonce})",
                    x509.nonce
                ),
            );
        }
        let mut user = x509.cname.as_ref().map(|c| c.name.clone());
        if let Some(der) = &x509.certificate {
            let mapped = match user_from_certificate(
                self.delegation.policy,
                der,
                &self.realm.id,
            ) {
                Ok(username) => username,
                Err(why) => {
                    return self.refuse_s4u(
                        p,
                        record,
                        6,
                        codes::STS_KRB_0173,
                        format!(
                            "the PA-S4U-X509-USER certificate names nobody \
                             here: {why}"
                        ),
                    )
                }
            };
            if let Some(EnterpriseName::Person { username, .. }) = x509
                .cname
                .as_ref()
                .and_then(|cname| self.enterprise(cname, &x509.crealm))
            {
                user = Some(vec![username]);
            }
            if let Some(user) =
                user.map(|u| u.join("/")).filter(|u| *u != mapped)
            {
                return self.refuse_s4u(
                    p,
                    record,
                    75,
                    codes::STS_KRB_0174,
                    format!(
                        "the PA-S4U-X509-USER name {user} is not the person \
                         its certificate names ({mapped})"
                    ),
                );
            }
            user = Some(vec![mapped]);
        }
        let Some(name) = user else {
            return self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0175,
                "PA-S4U-X509-USER names no user: it carries neither a cname \
                 nor a subject-certificate"
                    .to_string(),
            );
        };
        record.initial.presented =
            Some(format!("{}@{}", name.join("/"), x509.crealm));
        Ok(ForUser {
            name: PrincipalName {
                r#type: x509.cname.as_ref().map_or(1, |c| c.r#type),
                name,
            },
            realm: x509.crealm.clone(),
            x509: Some((x509, key)),
        })
    }

    fn enterprise(
        &self,
        name: &PrincipalName,
        realm: &str,
    ) -> Option<EnterpriseName> {
        resolve_enterprise(
            self.realm,
            name,
            realm,
            self.own_domain,
            self.people,
            self.trusts,
        )
    }

    /// An NT-ENTERPRISE user name, resolved as an AS-REQ's is.
    fn enterprise_user(
        &self,
        p: &Presented<'_>,
        mut user: ForUser,
        record: &mut DelegationRecord,
    ) -> Step<ForUser> {
        match self.enterprise(&user.name, &user.realm) {
            None => {}
            Some(EnterpriseName::Refused {
                code,
                error_code,
                e_text,
            }) => {
                return self.refuse_s4u(
                    p,
                    record,
                    code,
                    error_code,
                    format!("S4U2Self named {}: {e_text}", user.text()),
                )
            }
            Some(EnterpriseName::Person { username, .. }) => {
                let realm = self.realm.realm.clone();
                let name = PrincipalName::new(1, &[&username]);
                record.initial.presented = Some(format!(
                    "{username}@{realm} (named as {})",
                    user.text()
                ));
                if let Some((x509, key)) = user.x509 {
                    let named = x509.with_user(&name, &realm)?;
                    user.x509 = Some((named, key));
                }
                user.name = name;
                user.realm = realm;
            }
            Some(EnterpriseName::Referral { realm, .. }) => user.realm = realm,
        }
        Ok(user)
    }

    /// S4U2Self inside one realm.
    fn own_self(
        &self,
        p: &Presented<'_>,
        user: ForUser,
        record: &DelegationRecord,
    ) -> Step<S4u> {
        let who = format!("{}@{}", user.text(), user.realm);
        if self.database.person_disabled(&user.name.name, &user.realm) {
            return self.refuse_s4u(
                p,
                record,
                18,
                codes::STS_KRB_0129,
                format!("S4U2Self named {who}, whose account is disabled"),
            );
        }
        let Some(found) = self.impersonable(&user) else {
            return self.refuse_s4u(
                p,
                record,
                6,
                codes::STS_KRB_0005,
                format!(
                    "S4U2Self named {who}, which this KDC does not know and \
                     will not create. The name is either reserved ({}), \
                     service-shaped, or in a realm this KDC does not serve",
                    self.reserved()
                ),
            );
        };
        let requester = &p.ticket.cname.name;
        tracing::info!(
            "krb5: S4U2Self — {} is asking for a ticket to itself on behalf \
             of {who} (no involvement from that account at all)",
            requester.join("/")
        );
        let decision = self.delegation.decide(&Asked {
            mechanism: Mechanism::S4U2Self,
            requester,
            subject: &user.name.name,
            target: requester,
            realm: &p.ticket.crealm,
            rbcd: false,
            subject_realm: Some(&user.realm),
            requester_realm: None,
            target_realm: None,
            trust_partner: None,
            subject_sids: &[],
        });
        let record = if decision.allowed {
            record.issued(
                format!(
                    "{} The ticket is FORWARDABLE.",
                    decision.authorized_by
                ),
                "The issuance policy allowed this impersonation, so the \
                 ticket is FORWARDABLE and classic S4U2Proxy can use it as \
                 evidence."
                    .to_string(),
            )
        } else {
            record.issued(
                format!(
                    "nothing — S4U2Self is a request for a ticket to \
                     YOURSELF, so any account with a service ticket can make \
                     it; the issuance policy did not allow it as an \
                     impersonation, so the ticket is NOT forwardable: {}",
                    decision.why
                ),
                "The ticket is NOT forwardable. This succeeds; a classic \
                 S4U2Proxy with it as evidence will fail a step later, \
                 complaining about the evidence rather than about why."
                    .to_string(),
            )
        };
        Ok(S4u::Issue(Box::new(Impersonated {
            kind: Kind::ToSelf,
            client_name: found.principal_name(),
            client_realm: user.realm,
            subject_sids: Vec::new(),
            forwardable: decision.allowed,
            x509: user.x509,
            record,
        })))
    }

    /// `findOrCreateUser()`: the person, or nobody.
    fn impersonable(
        &self,
        user: &ForUser,
    ) -> Option<crate::principals::Principal> {
        self.database
            .lookup_user(&user.name.name, &user.realm)
            .unwrap_or_else(|why| {
                tracing::debug!(
                    "Caught in Kdc::impersonable(): {}",
                    why.e_text
                );
                None
            })
    }

    /// `crossRealmSelf()`: the service and the user are not both of this
    /// realm ([MS-SFU] section 4.2). The request walks to the user's realm,
    /// which builds the PAC, and back to the service's, which issues.
    fn cross_realm_self(
        &self,
        p: &Presented<'_>,
        user: ForUser,
        record: &DelegationRecord,
    ) -> Step<S4u> {
        let ours = p.answering();
        let issuer = p.issuer();
        let requester = joined(&p.ticket.cname);
        let requester_realm = p.ticket.crealm.as_str();
        let name = user.text();
        let who = format!("{name}@{}", user.realm);
        let carries_user = issuer != ours
            && pac_identity(&p.ticket).is_some_and(|carried| {
                carried.name == name
                    && carried.realm.to_uppercase() == user.realm.to_uppercase()
                    && carried.name != requester
            });
        let presented_forwardable = p.ticket.flags.contains(&flag::FORWARDABLE);
        let refer = |to: &str, home: Option<(bool, OnwardPac)>| {
            let Some(next) = self.trusts.next_hop(to) else {
                return self.refuse_s4u(
                    p,
                    record,
                    68,
                    codes::STS_KRB_0234,
                    format!(
                        "S4U2Self for {who} needs a path toward {to}, and no \
                         enabled trust of {ours} routes it \
                         (ou=kerberosTrusts)"
                    ),
                );
            };
            let transited_reset = home.is_some();
            let (forwardable, pac) = match home {
                Some((forwardable, pac)) => (Some(forwardable), pac),
                None => (None, OnwardPac::Presented),
            };
            Ok(S4u::Refer(Box::new(Onward {
                target_realm: next,
                base: None,
                transited_reset,
                forwardable,
                pac,
            })))
        };
        if user.realm == ours {
            if self.database.person_disabled(&user.name.name, ours) {
                return self.refuse_s4u(
                    p,
                    record,
                    18,
                    codes::STS_KRB_0129,
                    format!("S4U2Self named {who}, whose account is disabled"),
                );
            }
            let Some(found) = self.impersonable(&user) else {
                return self.refuse_s4u(
                    p,
                    record,
                    6,
                    codes::STS_KRB_0005,
                    format!(
                        "S4U2Self named {who}, which this KDC does not know \
                         and will not create"
                    ),
                );
            };
            let protected = self.delegation.is_protected(&found.name, ours);
            tracing::info!(
                "krb5: S4U2Self across realms — {ours} is the realm of \
                 {name} and builds their PAC for {requester}@\
                 {requester_realm}, in a referral TGT toward that realm"
            );
            return refer(
                requester_realm,
                Some((
                    presented_forwardable && !protected,
                    OnwardPac::Home(Box::new(found)),
                )),
            );
        }
        if !carries_user {
            return refer(&user.realm, None);
        }
        if requester_realm != ours {
            return refer(requester_realm, None);
        }
        let subject_sids = match carried_pac(&p.ticket) {
            Some(pac) => self
                .filter_arriving(p, &pac, issuer, &who, false)?
                .believed(),
            None => Vec::new(),
        };
        let decision = self.delegation.decide(&Asked {
            mechanism: Mechanism::S4U2Self,
            requester: &p.ticket.cname.name,
            subject: &user.name.name,
            target: &p.ticket.cname.name,
            realm: ours,
            rbcd: false,
            subject_realm: Some(&user.realm),
            requester_realm: None,
            target_realm: None,
            trust_partner: Some(issuer),
            subject_sids: &subject_sids,
        });
        if let Some(code) =
            trust_refusal(&decision.refusal).filter(|_| !decision.allowed)
        {
            return self.refuse_s4u(
                p,
                record,
                12,
                code,
                format!(
                    "S4U2Self for a user of {} was refused: {}",
                    user.realm, decision.why
                ),
            );
        }
        let forwardable = decision.allowed && presented_forwardable;
        let record = record.issued(
            if decision.allowed {
                format!(
                    "{} Across the trust with {issuer}. The ticket is \
                     {}FORWARDABLE.",
                    decision.authorized_by,
                    if forwardable { "" } else { "NOT " }
                )
            } else {
                format!(
                    "nothing — S4U2Self is a request for a ticket to \
                     YOURSELF; the issuance policy did not allow it as an \
                     impersonation, so the ticket is NOT forwardable: {}",
                    decision.why
                )
            },
            format!(
                "Across the trust with {issuer}: the user's realm, {}, built \
                 the PAC.",
                user.realm
            ),
        );
        Ok(S4u::Issue(Box::new(Impersonated {
            kind: Kind::ToSelf,
            client_name: PrincipalName {
                // Node's `type || 1`.
                r#type: if user.name.r#type == 0 {
                    1
                } else {
                    user.name.r#type
                },
                name: user.name.name,
            },
            client_realm: user.realm,
            subject_sids,
            forwardable,
            x509: user.x509,
            record,
        })))
    }

    // ---- S4U2Proxy -------------------------------------------------------

    fn s4u_proxy(
        &self,
        p: &Presented<'_>,
        sname: &PrincipalName,
        mut record: DelegationRecord,
        kdc_key: &EncryptionKey,
    ) -> Step<S4u> {
        let answering = p.answering();
        let additional = p.request.req_body.additional_tickets.as_deref();
        let Some(sent) = additional.and_then(<[_]>::first) else {
            return self.refuse_s4u(
                p,
                &record,
                13,
                codes::STS_KRB_0007,
                "cname-in-addl-tkt was set but additional-tickets is empty. \
                 That option means \"read the client's identity out of the \
                 ticket I am also sending\", and there is none."
                    .to_string(),
            );
        };
        let across = self.own(answering)
            && sent.realm != answering
            && sent.sname.name == ["krbtgt", answering];
        let (part, opened_with) =
            self.open_evidence(p, sent, across, &record)?;
        let subject = format!("{}@{}", joined(&part.cname), part.crealm);
        let forwardable = part.flags.contains(&flag::FORWARDABLE);
        record.initial.presented = Some(subject.clone());
        record.consumed.push(Token {
            kind: "Kerberos evidence ticket".to_string(),
            note: format!(
                "a service ticket to the requester itself, naming {subject}; \
                 forwardable={forwardable}"
            ),
        });
        let filtered = self.evidence_pac(
            p,
            sent,
            &part,
            if across { &opened_with } else { kdc_key },
            across,
            &record,
        )?;

        let wanted = self.proxy_route(p, sname, across);
        let how = self.proxy_permission(p, sname, &wanted, &mut record)?;
        if !forwardable {
            return self.not_forwardable(p, &how, &record);
        }
        let subject_sids = match &filtered {
            Some((_, sids)) => sids.clone(),
            None if part.crealm != answering => {
                carried_pac(&part).map_or(Vec::new(), |pac| pac_sids(&pac))
            }
            None => Vec::new(),
        };
        let partner = if let Some(route) = &wanted.across {
            Some(route.as_str())
        } else if across {
            Some(sent.realm.as_str())
        } else if wanted.requester_foreign {
            Some(p.issuer())
        } else {
            None
        };
        // An empty name is no partner in Node.
        let partner = partner.filter(|name| !name.is_empty());
        let decision = self.delegation.decide(&Asked {
            mechanism: Mechanism::S4U2Proxy,
            requester: &p.ticket.cname.name,
            subject: &part.cname.name,
            target: &sname.name,
            realm: answering,
            rbcd: !how.classic(),
            subject_realm: Some(&part.crealm),
            requester_realm: partner.map(|_| p.ticket.crealm.as_str()),
            target_realm: partner
                .map(|_| wanted.across.as_deref().unwrap_or(answering)),
            trust_partner: partner,
            subject_sids: if partner.is_some() {
                &subject_sids
            } else {
                &[]
            },
        });
        if !decision.allowed {
            let classic_across = decision.refusal == "classic-across-realms";
            let target_side = classic_across && how.vouched;
            let code = if target_side {
                codes::STS_KRB_0242
            } else {
                trust_refusal(&decision.refusal).unwrap_or(codes::STS_KRB_0177)
            };
            let text = if target_side {
                format!(
                    "classic constrained delegation from {} across the trust \
                     is refused by {answering}, the target's realm: its own \
                     krb5.crossRealmClassicDelegation is off (both realms \
                     must turn it on)",
                    p.ticket.crealm
                )
            } else {
                format!(
                    "{}the delegation policy refused this delegation: {}",
                    if classic_across {
                        format!(
                            "classic constrained delegation across the trust \
                             is refused by {answering}{}: its own \
                             krb5.crossRealmClassicDelegation is off (both \
                             realms must turn it on). ",
                            if wanted.across.is_some() {
                                ", the front end's realm"
                            } else {
                                ""
                            }
                        )
                    } else {
                        String::new()
                    },
                    decision.why
                )
            };
            let error = if decision.refusal == "target" { 13 } else { 12 };
            return self.refuse_s4u(p, &record, error, code, text);
        }
        tracing::info!(
            "krb5: S4U2Proxy — {} is reaching {} as {subject}, authorized by \
             {}",
            joined(&p.ticket.cname),
            joined(sname),
            if how.classic() {
                "appAllowedToDelegateTo (classic)"
            } else {
                "appAllowedToActOnBehalfOf (RBCD)"
            }
        );
        if let Some(route) = wanted.across {
            // Node signs the PAC as the evidence carries it, not as a trust
            // it arrived across let it in.
            let pac = carried_pac(&part);
            return Ok(S4u::Refer(Box::new(Onward {
                target_realm: route,
                base: Some(part),
                transited_reset: false,
                forwardable: Some(forwardable),
                pac: OnwardPac::Evidence(pac),
            })));
        }
        let record = record.issued(
            format!(
                "{}; {}",
                how.authority(&record, p),
                decision.authorized_by
            ),
            if how.own_classic && how.rbcd {
                "BOTH attributes permit this. Classic is what the KDC \
                 attributes it to, so removing the resource-based entry \
                 alone would change nothing."
                    .to_string()
            } else {
                String::new()
            },
        );
        Ok(S4u::Issue(Box::new(Impersonated {
            client_name: part.cname.clone(),
            client_realm: part.crealm.clone(),
            kind: Kind::Proxy {
                evidence: Box::new(part),
                pac: filtered.map(|(bytes, _)| bytes),
            },
            subject_sids,
            forwardable,
            x509: None,
            record,
        })))
    }

    /// The evidence ticket: addressed to the requester itself, or a TGT for
    /// this realm that another realm put the user's evidence in.
    fn open_evidence(
        &self,
        p: &Presented<'_>,
        sent: &Ticket,
        across: bool,
        record: &DelegationRecord,
    ) -> Step<(EncTicketPart, EncryptionKey)> {
        let requester = joined(&p.ticket.cname);
        let whose = joined(&sent.sname);
        let service = self
            .find(&sent.sname.name, &sent.realm)
            .filter(|_| across || whose == requester);
        let Some(service) = service else {
            if across {
                let why = self.trust_problem(&sent.sname.name, &sent.realm);
                return self.refuse_s4u(
                    p,
                    record,
                    7,
                    codes::STS_KRB_0236,
                    format!(
                        "the evidence ticket came from {} across a trust \
                         this realm cannot use{}",
                        sent.realm,
                        after_colon(&why)
                    ),
                );
            }
            return self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0008,
                format!(
                    "the evidence ticket is for {whose} but the request \
                     comes from {requester}. A service may only present \
                     evidence addressed to itself — otherwise anyone holding \
                     any service ticket could delegate with it."
                ),
            );
        };
        let open = || -> Krb5Result<_> {
            let profile = Enctype::by_id(sent.enc_part.etype)?;
            let key = match self.ticket_key(&service, &sent.enc_part)? {
                Ok(key) => key,
                Err(text) => return Ok(Err(text)),
            };
            let plain = profile.decrypt(
                &key.key,
                key_usage::KDC_REP_TICKET,
                &sent.enc_part.cipher,
            )?;
            Ok(Ok((EncTicketPart::read(&plain)?, key)))
        };
        match open() {
            Ok(Ok(opened)) => {
                let skew = self.skew_ms();
                match not_yet_valid(&opened.0, self.now(), skew) {
                    None => Ok(opened),
                    Some(why) => self.refuse_s4u(
                        p,
                        record,
                        33,
                        codes::STS_KRB_0033,
                        format!("the evidence ticket {why}"),
                    ),
                }
            }
            Ok(Err(text)) => self.refuse_s4u(
                p,
                record,
                44,
                codes::STS_KRB_0115,
                format!("the evidence ticket: {text}"),
            ),
            Err(e) => self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0009,
                format!(
                    "the evidence ticket does not decrypt with \
                     {requester}'s key: {e}"
                ),
            ),
        }
    }

    /// Is the evidence what a KDC issued? Answers its PAC as the trust it
    /// crossed lets it in, with the SIDs, or `None` for this realm's own.
    fn evidence_pac(
        &self,
        p: &Presented<'_>,
        sent: &Ticket,
        part: &EncTicketPart,
        key: &EncryptionKey,
        across: bool,
        record: &DelegationRecord,
    ) -> Step<Option<(Vec<u8>, Vec<String>)>> {
        if !across {
            return match verify_evidence(part, key, None) {
                Ok(()) => Ok(None),
                Err(why) => self.refuse_s4u(
                    p,
                    record,
                    41,
                    codes::STS_KRB_0176,
                    format!("the evidence ticket was not accepted: {why}"),
                ),
            };
        }
        let checked = match carried_pac(part) {
            Some(pac) => {
                verify_evidence(part, key, Some(&sent.realm)).map(|()| pac)
            }
            None => Err(format!(
                "the cross-realm evidence ticket from {} carries no PAC",
                sent.realm
            )),
        };
        let pac = match checked {
            Ok(pac) => pac,
            Err(why) => {
                return self.refuse_s4u(
                    p,
                    record,
                    41,
                    codes::STS_KRB_0240,
                    format!(
                        "the evidence ticket from across the trust was not \
                         accepted: {why}"
                    ),
                )
            }
        };
        let filtered = self.filter_arriving(
            p,
            &pac,
            &sent.realm,
            &format!("{}@{}", joined(&part.cname), part.crealm),
            true,
        )?;
        if !filtered.refused.is_empty() {
            return self.refuse_s4u(
                p,
                record,
                12,
                codes::STS_KRB_0239,
                format!(
                    "the evidence ticket's PAC may not cross the trust with \
                     {}: {}",
                    sent.realm, filtered.refused
                ),
            );
        }
        let sids = filtered.believed();
        Ok(Some((filtered.bytes, sids)))
    }

    /// Where the back end is, and how the request asks for it.
    fn proxy_route(
        &self,
        p: &Presented<'_>,
        sname: &PrincipalName,
        evidence_across: bool,
    ) -> Wanted {
        let answering = p.answering();
        let resource_based = p.request.padata.iter().any(|one| {
            one.r#type == pa::PAC_OPTIONS
                && read_pa_pac_options(&one.value)
                    .map(|options| options.flags.contains(&PAC_OPTION_RBCD))
                    .unwrap_or_else(|e| {
                        tracing::info!(
                            "krb5: could not read PA-PAC-OPTIONS, treating \
                             RBCD as not requested: {e}"
                        );
                        false
                    })
        });
        let held =
            !self.own(answering) || self.find(&sname.name, answering).is_some();
        Wanted {
            across: (!held)
                .then(|| self.realm.realm_for_service(&sname.name, self.trusts))
                .flatten()
                .filter(|to| !to.is_empty() && to != answering),
            resource_based,
            requester_foreign: p.ticket.crealm != answering,
            evidence_across,
        }
    }

    /// Which of the two attributes permits this, if either.
    fn proxy_permission(
        &self,
        p: &Presented<'_>,
        sname: &PrincipalName,
        wanted: &Wanted,
        record: &mut DelegationRecord,
    ) -> Step<Permission> {
        let front = joined(&p.ticket.cname);
        let back = joined(sname);
        let relation = self.delegation.relationship(
            &p.ticket.cname.name,
            &sname.name,
            wanted.across.as_deref().unwrap_or(p.answering()),
            &p.ticket.crealm,
        );
        let neither = !relation.classic && !relation.rbcd;
        let how = Permission {
            own_classic: relation.classic,
            rbcd: relation.rbcd,
            // The back end's realm holds its attribute, and asks it.
            deferred: neither
                && wanted.across.is_some()
                && wanted.resource_based,
            // The front end's realm asked its own before it referred this.
            vouched: neither
                && wanted.evidence_across
                && wanted.requester_foreign
                && !wanted.resource_based,
        };
        if how.classic() {
            record.r#type = ActKind::S4u2proxyClassic;
        } else if how.rbcd || how.deferred {
            record.r#type = ActKind::S4u2proxyRbcd;
        } else {
            return self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0010,
                format!(
                    "{front} is not authorized to reach {back} on anybody's \
                     behalf. Two attributes could permit it and neither \
                     does: appAllowedToDelegateTo (Active Directory's \
                     msDS-AllowedToDelegateTo) on {front} (classic \
                     constrained delegation, currently [{}]), or \
                     appAllowedToActOnBehalfOf \
                     (msDS-AllowedToActOnBehalfOfOtherIdentity) on {back} \
                     (resource-based, currently [{}]).",
                    relation.delegates_to.join(", "),
                    relation.accepts.join(", ")
                ),
            );
        }
        if !how.own_classic && how.rbcd && !wanted.resource_based {
            return self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0011,
                "this delegation is permitted only by resource-based \
                 constrained delegation, and [MS-SFU] requires \
                 PA-PAC-OPTIONS carrying the resource-based bit for that. \
                 Without it the answer is KDC_ERR_BADOPTION — which says \
                 nothing about padata, so: send PA-PAC-OPTIONS (padata type \
                 167) with bit 3 set."
                    .to_string(),
            );
        }
        Ok(how)
    }

    fn not_forwardable<T>(
        &self,
        p: &Presented<'_>,
        how: &Permission,
        record: &DelegationRecord,
    ) -> Step<T> {
        if how.classic() {
            return self.refuse_s4u(
                p,
                record,
                13,
                codes::STS_KRB_0012,
                format!(
                    "the evidence ticket is not forwardable, which classic \
                     constrained delegation requires. A ticket from S4U2Self \
                     is forwardable only when the requesting service allows \
                     impersonation (appDelegationSemantics, Active \
                     Directory's TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION) and \
                     the user is not protected, so this usually means one of \
                     those on {}. Resource-based delegation needs it too \
                     ([MS-SFU] 3.2.5.2.3).",
                    joined(&p.ticket.cname)
                ),
            );
        }
        self.refuse_s4u(
            p,
            record,
            13,
            codes::STS_KRB_0199,
            "the evidence ticket is not forwardable, and [MS-SFU] section \
             3.2.5.2.3 refuses resource-based constrained delegation with it \
             too (STATUS_ACCOUNT_RESTRICTION, the CVE-2020-16996 update). A \
             ticket from S4U2Self is forwardable only when the requesting \
             service allows impersonation (appDelegationSemantics) and the \
             user is not protected (stsNotDelegated, a protected group)."
                .to_string(),
        )
    }

    // ---- The referral ----------------------------------------------------

    /// `s4uReferralReply()`: the answer where another realm's KDC is the
    /// one to ask, and `None` where this one issues.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn s4u_referral(
        &self,
        p: &Presented<'_>,
        s4u: &S4u,
    ) -> Step<Option<Reply>> {
        let S4u::Refer(onward) = s4u else {
            return Ok(None);
        };
        let target = &onward.target_realm;
        let krbtgt = ["krbtgt".to_string(), target.clone()];
        let Some(trust) = self.find(&krbtgt, p.answering()) else {
            let why = self.trust_problem(&krbtgt, p.answering());
            return p.refuse(
                self,
                7,
                codes::STS_KRB_0235,
                format!(
                    "the S4U request would be referred to {target}, and this \
                     realm holds no usable outgoing trust key for it{}",
                    after_colon(&why)
                ),
            );
        };
        self.issue_referral(p, &trust, target, Some(onward))
            .await
            .map(Some)
    }
}

fn after_colon(why: &str) -> String {
    if why.is_empty() {
        String::new()
    } else {
        format!(": {why}")
    }
}

/// An S4U2Proxy request's back end.
struct Wanted {
    /// The realm that holds it, when that is not this one.
    across: Option<String>,
    /// PA-PAC-OPTIONS asked for resource-based delegation.
    resource_based: bool,
    requester_foreign: bool,
    evidence_across: bool,
}

/// What permits an S4U2Proxy.
struct Permission {
    /// The front end's own `appAllowedToDelegateTo`.
    own_classic: bool,
    /// The back end's own `appAllowedToActOnBehalfOf`.
    rbcd: bool,
    /// The back end's realm will ask its attribute.
    deferred: bool,
    /// The front end's realm asked its attribute.
    vouched: bool,
}

impl Permission {
    fn classic(&self) -> bool {
        self.own_classic || self.vouched
    }

    /// The first half of `authorizedBy`.
    fn authority(
        &self,
        record: &DelegationRecord,
        p: &Presented<'_>,
    ) -> String {
        let id = |party: &Party| party.application.clone().unwrap_or_default();
        if self.vouched {
            format!(
                "the front end's realm, {}, which referred the evidence \
                 after checking appAllowedToDelegateTo on {} (classic \
                 constrained delegation across a trust, \
                 krb5.crossRealmClassicDelegation)",
                p.ticket.crealm,
                p.client()
            )
        } else if self.own_classic {
            format!(
                "appAllowedToDelegateTo on {} (classic constrained \
                 delegation — the permission is on the FRONT END)",
                id(&record.intermediary)
            )
        } else {
            format!(
                "appAllowedToActOnBehalfOf on {} (resource-based — the \
                 permission is on the BACK END, and whoever controls that \
                 entry can set it)",
                id(&record.target)
            )
        }
    }
}
