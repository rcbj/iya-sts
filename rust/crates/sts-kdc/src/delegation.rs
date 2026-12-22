// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who may act for whom at the KDC (`kerberos/krb5_delegation.ts`, #186).
//!
//! **This decides nothing.** It names the parties of an S4U request as the
//! issuance policy knows them, asks the policy, and holds the Kerberos
//! machinery that is not policy: the check of an evidence ticket's PAC
//! (CVE-2020-17049) and PA-S4U-X509-USER's encoding.
//!
//! Node writes the development fixtures' delegation rules onto their
//! entries at the first question. Here that is whoever creates the
//! fixtures: a question may not depend on a write of its own operation
//! being visible (D17).

use serde::Serialize;
use sts_kerberos::asn1;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::{
    AuthorizationEntry, Checksum, EncTicketPart, EncryptionKey, PaData,
    PrincipalName,
};
use sts_kerberos::primitives::equal_constant_time;
use sts_kerberos::{Krb5Error, Krb5Result};

use crate::hex;
use crate::pac::{
    buffer_type, find_pacs, verify_signatures, wrap_pac_as_authorization_data,
    Pac, SignatureVerdict, VerifyKeys,
};
use crate::trusts::{PolicyFacts, Trusts};

/// PA-S4U-X509-USER.
pub const PA_S4U_X509_USER: i64 = 130;
/// [MS-SFU] 2.2.2: the key usage of its checksum, and of a reply's when the
/// request asked for that.
pub const S4U_X509_USER_CKSUM: u32 = 26;
pub const S4U_X509_USER_REPLY_CKSUM: u32 = 27;
/// KERB_S4U_OPTIONS_use_reply_key_usage, 0x20000000: bit 2 counted from
/// the most significant.
pub const OPTION_USE_REPLY_KEY_USAGE: u32 = 2;

/// An application entry, as far as delegation reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceEntry {
    pub identifier: String,
    /// `krb5TrustedForDelegation`.
    pub trusted_for_delegation: Option<String>,
    /// `appAllowedToDelegateTo`, as written.
    pub allowed_to_delegate_to: Vec<String>,
    /// `appAllowedToActOnBehalfOf`, as written.
    pub allowed_to_act_on_behalf_of: Vec<String>,
}

/// What a party may do, as the policy reads its lists: each value as it was
/// written and as what it resolved to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartyFacts {
    pub delegates_to: Vec<String>,
    pub accepts: Vec<String>,
}

/// The three mechanisms the policy is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Mechanism {
    /// A service asking for a ticket to itself for somebody: impersonation.
    S4U2Self,
    /// A front end asking for a ticket to a back end: delegation.
    S4U2Proxy,
    /// A TGT forwarded across a trust: delegation to the service that
    /// receives it.
    #[serde(rename = "forwarded")]
    Forwarded,
}

/// What a question that crossed a trust carries beside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Across {
    /// The trust as its record says, or one that says nothing and is not
    /// enabled when there is no record.
    pub trust: PolicyFacts,
    pub local_realm: String,
    pub subject_realm: String,
    pub actor_realm: String,
    pub target_realm: String,
    /// The front end is a party of another realm, with no entry here.
    pub foreign_source: bool,
    /// The SIDs a subject of another realm carries once filtered.
    pub subject_sids: Vec<String>,
}

/// The question put to the issuance policy, its parties already named as
/// the policy knows them: `common/delegation_policy.ts`'s `decide()`, whose
/// `protocol` is always Kerberos and `targetKind` an audience.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyQuestion {
    pub mechanism: Mechanism,
    pub actor: String,
    pub subject: String,
    /// The application the subject's ticket was for, where there is one.
    pub source: Option<String>,
    pub target: String,
    pub rbcd: bool,
    pub across: Option<Across>,
}

impl PolicyQuestion {
    /// `impersonation` for S4U2Self, `delegation` for the others.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn requested(&self) -> &'static str {
        match self.mechanism {
            Mechanism::S4U2Self => "impersonation",
            Mechanism::S4U2Proxy | Mechanism::Forwarded => "delegation",
        }
    }
}

/// The policy's answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Decision {
    pub allowed: bool,
    /// Which rule refused, as the policy names it, or empty.
    pub refusal: String,
    pub why: String,
    pub authorized_by: String,
}

/// A certificate as the service's one gate for them judges it
/// (`tls_client_certificates.js`'s `identityOf()`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertificateIdentity {
    pub accepted: bool,
    /// `person`, `application`, …
    pub kind: String,
    pub username: String,
    /// The trust realm it names, or empty.
    pub realm: String,
    pub why: String,
}

/// The directory's entries and the issuance policy, for one realm.
pub trait DelegationPolicy: Send + Sync {
    /// The one application a Kerberos service is (#2668): the entry of that
    /// `SPN@REALM`, else the one listing it. An `Err` is a register that
    /// could not answer, and then the service is nobody's.
    fn service(&self, principal: &str) -> Result<Option<ServiceEntry>, String>;
    /// The application of exactly this identifier.
    fn application(&self, identifier: &str) -> Option<ServiceEntry>;
    fn party_facts(&self, name: &str) -> PartyFacts;
    /// Nobody may act for them: their own flag, or a protected group.
    fn subject_protected(&self, name: &str) -> bool;
    fn decide(&self, question: &PolicyQuestion) -> Decision;
    /// Judges a certificate; `None` when it could not be read at all.
    fn certificate(&self, der: &[u8]) -> Option<CertificateIdentity>;
}

/// `identifierOf()`: `SPN@REALM`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn identifier_of(name: &[String], realm: &str) -> String {
    format!("{}@{realm}", name.join("/"))
}

/// An S4U request as the KDC sees it, names still in components.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    pub mechanism: Mechanism,
    pub requester: &'a [String],
    pub subject: &'a [String],
    pub target: &'a [String],
    /// The realm this KDC answers as.
    pub realm: &'a str,
    /// Resource-based delegation is what permits a proxy request.
    pub rbcd: bool,
    /// The realms of parties that are not of `realm`.
    pub subject_realm: Option<&'a str>,
    pub requester_realm: Option<&'a str>,
    pub target_realm: Option<&'a str>,
    /// The realm the ticket arrived from or is referred to.
    pub trust_partner: Option<&'a str>,
    pub subject_sids: &'a [String],
}

/// Which mechanisms the entries configure between two services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Relationship {
    /// The front end's `appAllowedToDelegateTo` names the back end.
    pub classic: bool,
    /// The back end's `appAllowedToActOnBehalfOf` names the front end.
    pub rbcd: bool,
    pub delegates_to: Vec<String>,
    pub accepts: Vec<String>,
}

/// The policy as the KDC of one realm asks it.
pub struct Delegation<'a> {
    pub policy: &'a dyn DelegationPolicy,
    pub trusts: &'a Trusts<'a>,
    /// This realm's Kerberos realm name.
    pub our_realm: &'a str,
}

impl Delegation<'_> {
    fn service(&self, name: &[String], realm: &str) -> Option<ServiceEntry> {
        self.policy
            .service(&identifier_of(name, realm))
            .unwrap_or_else(|why| {
                // The principal stands as its own name, which no entry
                // holds.
                tracing::debug!("Caught in Delegation::service(): {why}");
                None
            })
    }

    /// `serviceIdOf()`: the application a service is, or its `SPN@REALM`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn service_id(&self, name: &[String], realm: &str) -> String {
        self.service(name, realm)
            .map(|entry| entry.identifier)
            .unwrap_or_else(|| identifier_of(name, realm))
    }

    /// `partyName()`: a service by its application, a person of this realm
    /// by username, anybody of another realm whole.
    fn party(&self, name: &[String], realm: &str) -> String {
        if let Some(entry) = self.service(name, realm) {
            return entry.identifier;
        }
        let id = identifier_of(name, realm);
        if realm != self.our_realm || self.policy.application(&id).is_some() {
            return id;
        }
        name.join("/")
    }

    /// `isProtected()`: nobody may act for this principal, so it is given
    /// no forwardable ticket.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_protected(&self, name: &[String], realm: &str) -> bool {
        self.policy.subject_protected(&self.party(name, realm))
    }

    /// `trustedForDelegation()`: unconstrained delegation, which puts
    /// ok-as-delegate on the service's tickets.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn trusted_for_delegation(&self, name: &[String], realm: &str) -> bool {
        self.service(name, realm)
            .and_then(|entry| entry.trusted_for_delegation)
            .is_some_and(|value| value.to_uppercase() == "TRUE")
    }

    /// `relationship()`. Each side is looked for by its application AND by
    /// its principal name, because an entry may say either.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn relationship(
        &self,
        front: &[String],
        back: &[String],
        realm: &str,
        front_realm: &str,
    ) -> Relationship {
        let front_id = self.service_id(front, front_realm);
        let back_id = self.service_id(back, realm);
        let names = |list: &[String], id: &str, principal: String| {
            list.iter().any(|one| one == id || *one == principal)
        };
        let written = |id: &str| self.policy.application(id);
        Relationship {
            classic: names(
                &self.policy.party_facts(&front_id).delegates_to,
                &back_id,
                identifier_of(back, realm),
            ),
            rbcd: names(
                &self.policy.party_facts(&back_id).accepts,
                &front_id,
                identifier_of(front, front_realm),
            ),
            delegates_to: written(&front_id)
                .map(|entry| entry.allowed_to_delegate_to)
                .unwrap_or_default(),
            accepts: written(&back_id)
                .map(|entry| entry.allowed_to_act_on_behalf_of)
                .unwrap_or_default(),
        }
    }

    /// `decide()`: names the parties and asks.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide(&self, asked: &Asked<'_>) -> Decision {
        self.policy.decide(&self.question(asked))
    }

    /// The question [`Delegation::decide`] asks.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn question(&self, asked: &Asked<'_>) -> PolicyQuestion {
        let actor_realm = asked.requester_realm.unwrap_or(asked.realm);
        let target_realm = asked.target_realm.unwrap_or(asked.realm);
        let subject_realm = asked.subject_realm.unwrap_or(asked.realm);
        let actor = self.service_id(asked.requester, actor_realm);
        let across = asked.trust_partner.map(|partner| Across {
            trust: self.trusts.policy_facts(partner).unwrap_or_else(|| {
                PolicyFacts {
                    partner: partner.to_string(),
                    r#type: String::new(),
                    direction: "",
                    attributes: Vec::new(),
                    enabled: false,
                }
            }),
            local_realm: asked.realm.to_string(),
            subject_realm: subject_realm.to_string(),
            actor_realm: actor_realm.to_string(),
            target_realm: target_realm.to_string(),
            foreign_source: actor_realm != asked.realm,
            subject_sids: asked.subject_sids.to_vec(),
        });
        PolicyQuestion {
            mechanism: asked.mechanism,
            subject: self.party(asked.subject, subject_realm),
            source: (asked.mechanism == Mechanism::S4U2Proxy)
                .then(|| actor.clone()),
            actor,
            target: self.service_id(asked.target, target_realm),
            rbcd: asked.rbcd,
            across,
        }
    }
}

// ---- The evidence ticket's PAC -------------------------------------------

/// `verifyEvidence()`: an evidence ticket is encrypted in the FRONT END's
/// own key, so its flags prove nothing by themselves. The PAC's ticket
/// signature covers them, and its KDC signature says who issued it; both
/// are in the krbtgt key, which the front end does not hold.
///
/// `across` is the realm of a ticket that is a referral TGT from a partner.
/// `key` is then the inter-realm key, which signed all three, and the
/// server signature is asked for too.
///
/// CPU work: keyed checksums. `Err` is why the ticket is refused.
#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_evidence(
    evidence: &EncTicketPart,
    key: &EncryptionKey,
    across: Option<&str>,
) -> Result<(), String> {
    let whose = match across {
        Some(realm) => format!("the inter-realm key from {realm}"),
        None => "this KDC's key".to_string(),
    };
    let list = evidence.authorization_data.as_deref().unwrap_or(&[]);
    let pacs = find_pacs(list);
    let Some(found) = pacs.first() else {
        return Err("the evidence ticket carries no PAC, so nothing signed \
                    by this KDC says who it is about or that its flags are \
                    the ones it was issued with"
            .to_string());
    };
    let verdicts = signatures_of(evidence, list, &found.bytes, key, across)
        .map_err(|e| {
            format!(
                "the evidence ticket's PAC could not be read or checked: {e}"
            )
        })?;
    let named = |t: u32| verdicts.iter().find(|one| one.r#type == t);
    let verified = |one: Option<&SignatureVerdict>| {
        one.is_some_and(|one| one.verified == Some(true))
    };
    let ticket = named(buffer_type::TICKET_CHECKSUM);
    if ticket.is_none() {
        return Err("the evidence ticket's PAC has no ticket signature, so \
                    nothing binds its flags to what this KDC issued"
            .to_string());
    }
    if !verified(ticket) {
        return Err(format!(
            "the evidence ticket's PAC ticket signature does not verify \
             with {whose}, so the ticket was altered after it was issued — \
             its flags among what is covered (CVE-2020-17049)"
        ));
    }
    if !verified(named(buffer_type::KDC_CHECKSUM)) {
        return Err(format!(
            "the evidence ticket's PAC KDC signature does not verify with \
             {whose}, so {} the authorization data it carries",
            match across {
                Some(realm) => format!("{realm} did not sign"),
                None => "this KDC did not issue".to_string(),
            }
        ));
    }
    match across {
        Some(realm) if !verified(named(buffer_type::SERVER_CHECKSUM)) => {
            Err(format!(
                "the evidence ticket's PAC server signature does not verify \
                 with {whose}, so its content is not what {realm} signed"
            ))
        }
        _ => Ok(()),
    }
}

fn signatures_of(
    evidence: &EncTicketPart,
    list: &[AuthorizationEntry],
    pac: &[u8],
    key: &EncryptionKey,
    across: Option<&str>,
) -> Krb5Result<Vec<SignatureVerdict>> {
    // The ticket as the signature covered it: the element holding the PAC
    // as the one zero byte the KDC signed over.
    let placeholder = wrap_pac_as_authorization_data(&[0]);
    let mut covered = evidence.clone();
    covered.authorization_data = Some(
        list.iter()
            .flat_map(|entry| {
                if find_pacs(std::slice::from_ref(entry)).is_empty() {
                    vec![entry.clone()]
                } else {
                    placeholder.clone()
                }
            })
            .collect(),
    );
    let ticket_bytes = covered.encode()?;
    Ok(verify_signatures(
        &Pac::parse(pac)?,
        &VerifyKeys {
            server_key: across.map(|_| key),
            kdc_key: Some(key),
            ticket_bytes: Some(&ticket_bytes),
        },
    ))
}

// ---- PA-S4U-X509-USER, [MS-SFU] 2.2.2 ------------------------------------

/// PA-S4U-X509-USER: S4U2Self naming the user by name or by certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S4uX509User {
    /// The S4UUserID's DER exactly as it was sent: what the checksum
    /// covers, and what a reply gives back.
    #[serde(serialize_with = "hex::ser")]
    pub user_id_raw: Vec<u8>,
    pub nonce: i64,
    pub cname: Option<PrincipalName>,
    pub crealm: String,
    #[serde(serialize_with = "hex::opt")]
    pub certificate: Option<Vec<u8>>,
    pub options: Vec<u32>,
    pub cksum: Checksum,
}

impl S4uX509User {
    /// `readS4uX509User()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(bytes: &[u8]) -> Krb5Result<Self> {
        let outer =
            asn1::read_tagged_sequence(asn1::read_tlv(bytes, 0, 0)?.value, 0)?;
        let (Some(user), Some(cksum)) = (outer.get(0), outer.get(1)) else {
            return Err(Krb5Error::new(
                "PA-S4U-X509-USER needs user-id [0] and checksum [1]",
            ));
        };
        let f = asn1::read_tagged_sequence(user.value, 0)?;
        let (Some(nonce), Some(crealm)) = (f.get(0), f.get(2)) else {
            return Err(Krb5Error::new(
                "S4UUserID needs nonce [0] and crealm [2]",
            ));
        };
        Ok(S4uX509User {
            user_id_raw: user.raw.to_vec(),
            nonce: asn1::dec_integer(nonce)?,
            cname: f.get(1).map(PrincipalName::read).transpose()?,
            crealm: asn1::dec_general_string(crealm)?,
            certificate: match f.get(3) {
                Some(t) => Some(asn1::dec_octet_string(t)?.to_vec()),
                None => None,
            },
            options: match f.get(4) {
                Some(t) => asn1::bits_from_flags(asn1::dec_flags(t)?),
                None => Vec::new(),
            },
            cksum: Checksum::read(cksum)?,
        })
    }

    /// `withUser()`: the same with the user the KDC resolved in place of
    /// the one that was asked for (#2705), which the reply then names.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with_user(
        &self,
        cname: &PrincipalName,
        crealm: &str,
    ) -> Krb5Result<Self> {
        let f = asn1::read_tagged_sequence(
            asn1::read_tlv(&self.user_id_raw, 0, 0)?.value,
            0,
        )?;
        let raw = |n: u8| f.get(n).map(|t| t.raw.to_vec());
        Ok(S4uX509User {
            user_id_raw: asn1::enc_tagged_sequence(&[
                (0, raw(0)),
                (1, Some(cname.encode())),
                (2, Some(asn1::enc_general_string(crealm))),
                (3, raw(3)),
                (4, raw(4)),
            ]),
            cname: Some(cname.clone()),
            crealm: crealm.to_string(),
            ..self.clone()
        })
    }

    /// `verifyS4uX509User()`: `key` is the authenticator's subkey where it
    /// has one, else the TGT's session key (#2704). CPU work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verify(&self, key: &EncryptionKey) -> Krb5Result<bool> {
        let expected = Enctype::by_id(key.etype)?.checksum(
            &key.key,
            S4U_X509_USER_CKSUM,
            &self.user_id_raw,
        )?;
        Ok(equal_constant_time(&expected, &self.cksum.checksum))
    }

    /// `replyS4uX509User()`: the padata a reply carries, under the key the
    /// request's was verified with. CPU work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reply(&self, key: &EncryptionKey) -> Krb5Result<PaData> {
        let profile = Enctype::by_id(key.etype)?;
        let usage = if self.options.contains(&OPTION_USE_REPLY_KEY_USAGE) {
            S4U_X509_USER_REPLY_CKSUM
        } else {
            S4U_X509_USER_CKSUM
        };
        let checksum = Checksum {
            r#type: profile.checksum_type,
            checksum: profile.checksum(&key.key, usage, &self.user_id_raw)?,
        };
        Ok(PaData::new(
            PA_S4U_X509_USER,
            asn1::enc_tagged_sequence(&[
                (0, Some(self.user_id_raw.clone())),
                (1, Some(checksum.encode())),
            ]),
        ))
    }
}

/// `userFromCertificate()`: the person of THIS trust realm a certificate
/// names, or why it names none.
#[tracing::instrument(level = "debug", skip_all)]
pub fn user_from_certificate(
    policy: &dyn DelegationPolicy,
    der: &[u8],
    realm_id: &str,
) -> Result<String, String> {
    let identity = policy.certificate(der).unwrap_or_default();
    if !identity.accepted
        || identity.kind == "application"
        || identity.username.is_empty()
    {
        return Err(if identity.why.is_empty() {
            "the certificate was not issued to a person by this realm's \
             certificate authority"
                .to_string()
        } else {
            identity.why
        });
    }
    if !identity.realm.is_empty() && identity.realm != realm_id {
        return Err(
            "the certificate names a person of another trust realm".to_string()
        );
    }
    Ok(identity.username)
}
