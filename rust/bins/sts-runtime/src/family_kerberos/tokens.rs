// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! KERBEROS TOKENS IN WS-TRUST (`kerberos/krb5_tokens.ts`): an AP-REQ of the
//! Kerberos Token Profile accepted, and one made for a subject.
//!
//! * A token is spent by the acceptor, in its one claim, and recorded by
//!   nobody here: the security token service records the authentication.
//! * A token whose bytes are the other form than its type names is refused.
//! * A ticket for a service of another Kerberos realm is walked for as a
//!   client walks it: a referral, then a TGS-REQ to each hop's KDC, which
//!   applies its own trust. A realm no trust realm here serves is not
//!   reached, because no trust record carries its KDC's address.

use std::sync::{Arc, Mutex, PoisonError};

use base64::alphabet::STANDARD as ALPHABET;
use base64::engine::general_purpose::{
    GeneralPurpose, GeneralPurposeConfig, STANDARD,
};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use chrono::{DateTime, Utc};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm as ambient;
use sts_kdc::acceptor::Asked;
use sts_kdc::delegation::Delegation;
use sts_kdc::factors::factors_for;
use sts_kdc::kdc::{
    Kdc as ProtocolKdc, MintClient, MintError, MintSpec, Minted,
};
use sts_kdc::negotiate::Accepts;
use sts_kdc::pac::{find_pacs, DelegationSpec, Pac, Parsed};
use sts_kdc::trusts::Trusts;
use sts_kerberos::crypto::{key_usage as usage, random_bytes, Enctype};
use sts_kerberos::gss::{
    build_gss_checksum, decode_initial_context_token,
    encode_initial_context_token, GssChecksumOptions, CHECKSUM_TYPE_GSS,
    GSS_FLAG_DELEG, TOK_ID_AP_REQ,
};
use sts_kerberos::messages::{
    describe_error, msg_type, name_type, read_kdc_response, ticket_flag_names,
    ApReq, Authenticator, Checksum, EncKdcRepPart, EncKrbCredPart,
    EncryptedData, EncryptionKey, KdcReq, KdcReqBody, KdcResponse, KrbCred,
    KrbCredInfo, PaData, PrincipalName, KDC_OPTIONS,
};
use sts_kerberos::time::KrbTime;
use sts_kerberos::Krb5Result;
use sts_ws_trust::ticket::{Kdc, MintedTicket, TicketOrder};
use sts_ws_trust::verification::{
    KerberosAcceptor, Pending, Ticket, TicketShape,
};

use super::spnego::Behind;
use super::{
    on_pool, Ask, KdcConfig, KdcRules, KerberosFamily, NoTrusts,
    RealmDelegation,
};

/// The enctypes a ticket is issued under, preferred first.
const ISSUE_ETYPES: [i64; 4] = [18, 17, 20, 19];
const GSS_FLAG_CONF: u32 = 16;
const GSS_FLAG_INTEG: u32 = 32;
/// PA-TGS-REQ.
const PA_TGS_REQ: i64 = 1;
const PVNO: i64 = 5;

/// A refusal: its code for the log, and the sentence.
struct No(ErrorCode, String);

impl No {
    // The library has its own code for the refusal; this one says which of
    // Kerberos' own it was.
    fn logged(self, what: &str) -> String {
        tracing::info!("{}krb5-tokens: {what}: {}", tag(self.0), self.1);
        self.1
    }
}

fn fault(code: ErrorCode, e: impl std::fmt::Display) -> No {
    No(code, e.to_string())
}

fn is_gss(value_type: &str) -> bool {
    value_type.contains("#GSS_")
}

/// `kerberosTokenKeyIdentifier()`: the SHA-1 of the token's bytes.
fn key_identifier_of(token: &[u8]) -> String {
    STANDARD.encode(sts_crypto::content_hash::sha1(token))
}

/// `decode()`: the bytes, and the GSS token the acceptor reads.
fn decode(token: &str, value_type: &str) -> Result<(Vec<u8>, Vec<u8>), No> {
    let text: String = token
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    let engine = GeneralPurpose::new(
        &ALPHABET,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let bytes = engine.decode(text).unwrap_or_default();
    if bytes.is_empty() {
        return Err(No(
            codes::STS_KRB_0249,
            "the Kerberos token is empty".to_string(),
        ));
    }
    if is_gss(value_type) {
        let read = decode_initial_context_token(&bytes).ok();
        if read.is_none_or(|t| t.tok_id != TOK_ID_AP_REQ) {
            return Err(No(
                codes::STS_KRB_0249,
                format!(
                    "the token is declared {value_type} and is not a GSS \
                     InitialContextToken carrying an AP-REQ (RFC 4121 \
                     section 4.1)"
                ),
            ));
        }
        return Ok((bytes.clone(), bytes));
    }
    if let Err(e) = ApReq::read(&bytes) {
        return Err(No(
            codes::STS_KRB_0249,
            format!(
                "the token is declared {value_type} and is not an RFC 4120 \
                 AP-REQ ({e})"
            ),
        ));
    }
    let gss = encode_initial_context_token(TOK_ID_AP_REQ, &bytes);
    Ok((bytes, gss))
}

/// What a PAC says of the services that acted; `None` where it says nothing,
/// or cannot be read.
fn delegation_of(pac: &[u8]) -> Option<Vec<String>> {
    Pac::parse(pac).ok()?.buffers.into_iter().find_map(|one| {
        let Some(Parsed::DelegationInfo(info)) = one.parsed else {
            return None;
        };
        let names = info.transited_services.iter();
        Some(names.map(|n| wide(n.as_ref())).collect())
    })
}

fn wide(name: Option<&sts_kdc::ndr::WideString>) -> String {
    name.map(|n| n.to_text()).unwrap_or_default()
}

fn on(name: &str) -> Vec<u32> {
    KDC_OPTIONS
        .iter()
        .filter(|(n, _)| *n == name)
        .map(|(_, bit)| *bit)
        .collect()
}

/// The clock, as an Authenticator writes it.
fn at(now: DateTime<Utc>) -> (KrbTime, i64) {
    (
        KrbTime(now.timestamp()),
        i64::from(now.timestamp_subsec_millis()) * 1000,
    )
}

/// 31 random bits: a nonce and a sequence number are not negative.
fn random_31() -> Krb5Result<i64> {
    let bytes = random_bytes(4)?;
    let n = bytes.iter().fold(0_i64, |n, b| (n << 8) | i64::from(*b));
    Ok(n & 0x7fff_ffff)
}

fn sealed(
    key: &EncryptionKey,
    usage: u32,
    plain: &[u8],
) -> Krb5Result<EncryptedData> {
    let profile = Enctype::by_id(key.etype)?;
    let cipher = profile.encrypt(&key.key, usage, plain, None)?;
    Ok(EncryptedData::new(key.etype, None, cipher))
}

/// The AP-REQ a ticket is presented in.
fn presented(
    ticket: &Minted,
    authenticator: &Authenticator,
    usage: u32,
) -> Krb5Result<Vec<u8>> {
    ApReq {
        pvno: PVNO,
        msg_type: msg_type::AP_REQ,
        ap_options: Vec::new(),
        ticket: ticket.ticket.clone(),
        authenticator: sealed(
            &ticket.session_key,
            usage,
            &authenticator.encode(),
        )?,
    }
    .encode()
}

/// `apRequest()`: the subject's Authenticator, whose subkey is the token's
/// proof key, in the form the type asks for.
fn ap_request(
    ticket: &Minted,
    subkey: &EncryptionKey,
    value_type: &str,
    delegated: Option<Vec<u8>>,
    now: DateTime<Utc>,
) -> Krb5Result<Vec<u8>> {
    let gss = is_gss(value_type);
    let cksum = if gss || delegated.is_some() {
        let mut flags = vec![GSS_FLAG_INTEG, GSS_FLAG_CONF];
        flags.extend(delegated.as_ref().map(|_| GSS_FLAG_DELEG));
        Some(Checksum {
            r#type: CHECKSUM_TYPE_GSS,
            checksum: build_gss_checksum(&GssChecksumOptions {
                flags,
                channel_bindings: None,
                delegation: delegated,
                extensions: None,
            })?,
        })
    } else {
        None
    };
    let (ctime, cusec) = at(now);
    let authenticator = Authenticator {
        vno: PVNO,
        crealm: ticket.crealm.clone(),
        cname: ticket.cname.clone(),
        cksum,
        cusec,
        ctime,
        subkey: Some(subkey.clone()),
        seq_number: Some(random_31()?),
        authorization_data: None,
    };
    let bytes = presented(ticket, &authenticator, usage::AP_REQ_AUTH)?;
    Ok(if gss {
        encode_initial_context_token(TOK_ID_AP_REQ, &bytes)
    } else {
        bytes
    })
}

/// The TGS-REQ that takes a referral to its realm's KDC.
fn tgs_request(
    tgt: &Minted,
    spn: &[String],
    realm: &str,
    now: DateTime<Utc>,
) -> Krb5Result<Vec<u8>> {
    let mut kdc_options = on("FORWARDABLE");
    kdc_options.extend(on("CANONICALIZE"));
    let mut body = KdcReqBody {
        kdc_options,
        cname: None,
        realm: realm.to_string(),
        sname: Some(PrincipalName {
            r#type: name_type::SRV_INST,
            name: spn.to_vec(),
        }),
        from: None,
        till: KrbTime(tgt.endtime.div_euclid(1000)),
        rtime: None,
        nonce: random_31()?,
        etypes: ISSUE_ETYPES.to_vec(),
        addresses: None,
        enc_authorization_data: None,
        additional_tickets: None,
        raw: None,
    };
    let raw = body.encode()?;
    let key = &tgt.session_key;
    let profile = Enctype::by_id(key.etype)?;
    let checksum =
        profile.checksum(&key.key, usage::TGS_REQ_AUTH_CKSUM, &raw)?;
    body.raw = Some(raw);
    let (ctime, cusec) = at(now);
    let authenticator = Authenticator {
        vno: PVNO,
        crealm: tgt.crealm.clone(),
        cname: tgt.cname.clone(),
        cksum: Some(Checksum {
            r#type: profile.checksum_type,
            checksum,
        }),
        cusec,
        ctime,
        subkey: None,
        seq_number: None,
        authorization_data: None,
    };
    let ap_req = presented(tgt, &authenticator, usage::TGS_REQ_AUTH)?;
    KdcReq {
        pvno: PVNO,
        msg_type: msg_type::TGS_REQ,
        padata: vec![PaData::new(PA_TGS_REQ, ap_req)],
        req_body: body,
    }
    .encode()
}

/// The ticket and the services it passed through, or the KDC's refusal.
type Forwarding = Result<(Minted, Vec<String>), (i64, String)>;

/// A hop's reply: the ticket it gave, and the service it is for.
fn given(reply: &[u8], tgt: &Minted) -> Krb5Result<Forwarding> {
    let rep = match read_kdc_response(reply)? {
        KdcResponse::Error { error, .. } => {
            let said = error.e_text.filter(|t| !t.is_empty());
            let said = said.map(|t| format!(" — {t}")).unwrap_or_default();
            return Ok(Err((error.error_code, said)));
        }
        KdcResponse::Reply { rep, .. } => rep,
    };
    let part =
        EncKdcRepPart::read(&Enctype::by_id(rep.enc_part.etype)?.decrypt(
            &tgt.session_key.key,
            usage::TGS_REP_ENCPART_SESSKEY,
            &rep.enc_part.cipher,
        )?)?;
    let start = part.starttime.unwrap_or(part.authtime);
    Ok(Ok((
        Minted {
            ticket: rep.ticket,
            session_key: part.key,
            flags: part.flags,
            authtime: part.authtime.0 * 1000,
            starttime: start.0 * 1000,
            endtime: part.endtime.0 * 1000,
            crealm: rep.crealm,
            cname: rep.cname,
        },
        part.sname.name,
    )))
}

/// What a ticket is asked for with, whichever KDC gives it.
struct Wanted {
    subject: Vec<String>,
    subject_realm: String,
    spn: Vec<String>,
    realm: String,
    spec: MintSpec,
    forward_tgt: bool,
}

impl KerberosFamily {
    /// Accepts a Kerberos token, and reads its ticket.
    #[tracing::instrument(level = "debug", skip(self, token))]
    pub(crate) async fn accept_token(
        self: &Arc<Self>,
        token: &str,
        value_type: &str,
        via: &str,
    ) -> Result<Ticket, String> {
        let refused = "a Kerberos token was refused";
        let (bytes, gss) =
            decode(token, value_type).map_err(|no| no.logged(refused))?;
        let asked = Asked {
            via,
            record: false,
            routed: false,
        };
        let behind = Behind(self.clone());
        let answer = behind.accept(&gss, asked).await.map_err(|why| {
            fault(codes::STS_KRB_0250, why).logged(refused);
            "The Kerberos token was refused: the acceptor failed.".to_string()
        })?;
        let context = match answer.outcome {
            Ok(context) => context,
            Err(no) => {
                let last = answer.checks.iter().rev().find(|c| !c.ok);
                let why = last.map_or_else(
                    || "the acceptor did not accept it".to_string(),
                    |c| match c.detail.as_deref().unwrap_or("") {
                        "" => format!("{} failed", c.name),
                        detail => format!("{} failed ({detail})", c.name),
                    },
                );
                let why = format!("The Kerberos token was refused: {why}.");
                return Err(No(no.error_code, why).logged(refused));
            }
        };
        let ticket = &context.ticket;
        let components = ticket.cname.name.clone();
        let own_realm = ticket.crealm == self.realm_here();
        let is_service = components.len() > 1;
        let whole = format!("{}@{}", components.join("/"), ticket.crealm);
        let pacs = find_pacs(&ticket.authorization_data);
        let pac = pacs.into_iter().next().map(|p| p.bytes);
        let acted = pac.as_deref().and_then(delegation_of);
        let factors = factors_for(
            &ticket.flags,
            &context.auth_indicators,
            own_realm,
            &format!("a Kerberos token ({via})"),
        );
        let shape = if acted.is_some() {
            TicketShape::S4u2Proxy
        } else if ticket.flags.iter().any(|f| f == "forwarded") {
            TicketShape::Forwarded
        } else {
            TicketShape::Own
        };
        tracing::info!("krb5-tokens: ACCEPTED a Kerberos token for {whole}");
        let key = context.initiator_subkey.as_ref();
        Ok(Ticket {
            name: if !is_service && own_realm {
                components.join("/")
            } else {
                whole
            },
            components,
            realm: ticket.crealm.clone(),
            is_service,
            own_realm,
            key_identifier: key_identifier_of(&bytes),
            amr: factors.amr,
            method: factors.method,
            shape,
            transited: acted.unwrap_or_default(),
            pac,
            signing_key: key.unwrap_or(&context.session_key).key.clone(),
        })
    }

    // The ambient realm's Kerberos realm. A hot path: one lookup; no span.
    pub(super) fn realm_here(&self) -> String {
        let here = ambient::current_id();
        self.principals.contexts.of(&here).kerberos.realm.clone()
    }

    // Whether nobody may act for a principal: the realm's policy, over no
    // trust, which says nothing of it.
    fn protected_here(&self, name: &[String], realm: &str) -> bool {
        let deps = &self.shared.deps;
        let id = ambient::current_id();
        let local = self.realm_here();
        let policy = RealmDelegation {
            policies: self.policies.clone(),
            local: local.clone(),
        };
        let (settings, mode) = (
            KdcConfig(deps.settings.clone()),
            KdcRules(deps.mode.clone()),
        );
        let trusts = Trusts::read(&id, &NoTrusts, &settings, &mode);
        Delegation {
            policy: &policy,
            trusts: &trusts,
            our_realm: &local,
        }
        .is_protected(name, realm)
    }

    // The ambient realm's KDC, asked something other than a message, on the
    // crypto pool.
    async fn look<T: Send + 'static>(
        self: &Arc<Self>,
        look: impl FnOnce(&ProtocolKdc<'_>) -> T + Send + 'static,
    ) -> Result<T, No> {
        let found: Arc<Mutex<Option<T>>> = Arc::default();
        let (family, kept) = (self.clone(), found.clone());
        // Boxed: the KDC's whole state would lie in every caller's.
        let work = Box::pin(async move {
            let look = move |kdc: &ProtocolKdc<'_>| {
                let made = look(kdc);
                *kept.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(made);
            };
            family.ask(&[], Ask::Look(Box::new(look))).await;
        });
        on_pool(&self.shared.deps.threads.crypto, work)
            .await
            .map_err(|why| No(codes::STS_KRB_0204, why))?;
        let made = found.lock().unwrap_or_else(PoisonError::into_inner).take();
        made.ok_or_else(|| {
            No(codes::STS_KRB_0204, "the KDC gave no answer".to_string())
        })
    }

    async fn mint(self: &Arc<Self>, spec: MintSpec) -> Result<Minted, No> {
        match self.look(move |kdc| kdc.mint_ticket(&spec)).await? {
            Ok(minted) => Ok(minted),
            Err(MintError::Refused { code, reason }) => Err(No(code, reason)),
            Err(MintError::Fault(e)) => Err(fault(codes::STS_KRB_0204, e)),
        }
    }

    /// `acrossTrusts()`.
    async fn across_trusts(
        self: &Arc<Self>,
        wanted: &Wanted,
    ) -> Result<Minted, No> {
        let target = wanted.realm.clone();
        let hop = self.look(move |kdc| kdc.trusts.next_hop(&target)).await?;
        let Some(mut hop) = hop else {
            return Err(No(
                codes::STS_KRB_0251,
                format!(
                    "no trust of {} routes to the Kerberos realm {}",
                    self.realm_here(),
                    wanted.realm
                ),
            ));
        };
        let mut current = self
            .mint(MintSpec {
                service: vec!["krbtgt".to_string(), hop.clone()],
                ..wanted.spec.clone()
            })
            .await?;
        let settings = &self.shared.deps.settings;
        let most = settings.value_of("krb5.maxReferralHops").as_int().max(1);
        for _ in 0..most {
            let registry = &self.shared.deps.registry;
            let served = self.principals.contexts.trust_realm_for(&hop);
            let Some(there) = served.and_then(|id| registry.get(&id)) else {
                return Err(No(
                    codes::STS_KRB_0252,
                    format!(
                        "the Kerberos realm {hop} is served by no trust \
                         realm of this service, and no trust record carries \
                         the address of its KDC"
                    ),
                ));
            };
            let unread = |e| fault(codes::STS_KRB_0253, e);
            let request = tgs_request(&current, &wanted.spn, &hop, Utc::now())
                .map_err(unread)?;
            let family = self.clone();
            let work = Box::pin(async move {
                family.ask(&request, Ask::Answer { pinned: false }).await
            });
            let crypto = &self.shared.deps.threads.crypto;
            let reply = on_pool(crypto, ambient::run(there, work))
                .await
                .map_err(|why| No(codes::STS_KRB_0253, why))?;
            let (issued, named) =
                match given(&reply.bytes, &current).map_err(unread)? {
                    Ok(done) => done,
                    Err((error, said)) => {
                        let code = reply.refusal.as_ref().map(|r| r.code);
                        return Err(No(
                            code.unwrap_or(codes::STS_KRB_0253),
                            format!(
                                "the KDC of {hop} refused the ticket for {}: \
                             {}{said}",
                                wanted.spn.join("/"),
                                describe_error(error).name
                            ),
                        ));
                    }
                };
            match named.as_slice() {
                [first, further, ..]
                    if first == "krbtgt" && *further != hop =>
                {
                    hop.clone_from(further);
                    current = issued;
                }
                _ => return Ok(issued),
            }
        }
        Err(No(
            codes::STS_KRB_0254,
            format!(
                "reaching {} took more than krb5.maxReferralHops ({most}) \
                 crossings",
                wanted.realm
            ),
        ))
    }

    /// `forwardedCredential()`: a forwarded TGT, sealed under the
    /// Authenticator's subkey for the one service the token is for.
    async fn forwarded(
        self: &Arc<Self>,
        wanted: &Wanted,
        subkey: &EncryptionKey,
        now: DateTime<Utc>,
    ) -> Result<Vec<u8>, No> {
        let local = self.realm_here();
        let krbtgt = vec!["krbtgt".to_string(), local.clone()];
        let tgt = self
            .mint(MintSpec {
                client: wanted.spec.client.clone(),
                service: krbtgt.clone(),
                etypes: ISSUE_ETYPES.to_vec(),
                forwardable: true,
                forwarded: true,
                ..MintSpec::default()
            })
            .await?;
        let time = |ms: i64| Some(KrbTime(ms.div_euclid(1000)));
        let part = EncKrbCredPart {
            ticket_info: vec![KrbCredInfo {
                key: tgt.session_key.clone(),
                prealm: Some(tgt.crealm.clone()),
                pname: Some(tgt.cname.clone()),
                flags: Some(tgt.flags.clone()),
                authtime: time(tgt.authtime),
                starttime: time(tgt.starttime),
                endtime: time(tgt.endtime),
                renew_till: None,
                srealm: Some(local),
                sname: Some(PrincipalName {
                    r#type: name_type::SRV_INST,
                    name: krbtgt,
                }),
                caddr: None,
            }],
            nonce: None,
            timestamp: Some(at(now).0),
            usec: Some(0),
            s_address: None,
            r_address: None,
        };
        let sealed = part
            .encode()
            .and_then(|plain| sealed(subkey, usage::KRB_CRED_ENCPART, &plain))
            .map_err(|e| fault(codes::STS_KRB_0204, e))?;
        Ok(KrbCred {
            pvno: PVNO,
            msg_type: msg_type::CRED,
            tickets: vec![tgt.ticket],
            enc_part: sealed,
        }
        .encode())
    }

    /// `issue()`: a token for a subject, to a Kerberos service.
    async fn issue_token(
        self: &Arc<Self>,
        order: &TicketOrder<'_>,
    ) -> Result<MintedTicket, No> {
        let local = self.realm_here();
        let or_local = |realm: &str| match realm {
            "" => local.clone(),
            other => other.to_string(),
        };
        let parts = |name: &str| name.split('/').map(String::from).collect();
        let spn: Vec<String> = parts(&order.target.spn);
        let subject: Vec<String> = parts(&order.subject);
        let subject_realm =
            or_local(order.subject_realm.as_deref().unwrap_or(""));
        let delegation = (!order.transited.is_empty()).then(|| {
            let named = |n: &String| Some(n.as_str().into());
            DelegationSpec {
                s4u2proxy_target: Some(order.target.spn.as_str().into()),
                transited_services: order.transited.iter().map(named).collect(),
            }
        });
        let wanted = Wanted {
            spec: MintSpec {
                client: MintClient {
                    name: subject.clone(),
                    realm: subject_realm.clone(),
                },
                service: spn.clone(),
                etypes: ISSUE_ETYPES.to_vec(),
                forwardable: order.forwardable,
                forwarded: false,
                lifetime_seconds: order.lifetime_seconds.map(|s| s as f64),
                authtime: None,
                carried_pac: order.carried_pac.map(<[u8]>::to_vec),
                delegation,
            },
            subject,
            subject_realm,
            spn,
            realm: or_local(&order.target.realm),
            forward_tgt: order.forward_tgt,
        };
        tracing::debug!(
            subject = %wanted.subject.join("/"),
            realm = %wanted.subject_realm,
            "krb5-tokens: a token is issued"
        );
        let ticket = if wanted.realm == local {
            self.mint(wanted.spec.clone()).await?
        } else {
            self.across_trusts(&wanted).await?
        };
        let made = |e| fault(codes::STS_KRB_0204, e);
        let etype = ticket.session_key.etype;
        let profile = Enctype::by_id(etype).map_err(made)?;
        let key = random_bytes(profile.key_bytes).map_err(made)?;
        let subkey = EncryptionKey::new(etype, key);
        let now = Utc::now();
        let delegated = if wanted.forward_tgt {
            Some(self.forwarded(&wanted, &subkey, now).await?)
        } else {
            None
        };
        let bytes =
            ap_request(&ticket, &subkey, order.token_type, delegated, now)
                .map_err(made)?;
        let created =
            DateTime::from_timestamp(now.timestamp(), 0).unwrap_or(now);
        let skew = self.shared.deps.settings.value_of("krb5.clockSkew");
        let skew = match skew.as_int() {
            0 => 300,
            s => s,
        };
        tracing::info!(
            "krb5-tokens: ISSUED a Kerberos token for {}@{} to {}@{} ({})",
            order.subject,
            wanted.subject_realm,
            order.target.spn,
            wanted.realm,
            ticket_flag_names(&ticket.flags).join(", ")
        );
        Ok(MintedTicket {
            token: STANDARD.encode(&bytes),
            key_identifier: key_identifier_of(&bytes),
            proof_key: subkey.key,
            etype,
            created,
            expires: created + chrono::Duration::seconds(skew),
            service_principal: format!("{}@{}", order.target.spn, wanted.realm),
        })
    }
}

/// The realm's acceptor and KDC, as the security token service asks them.
pub(crate) struct Tokens(pub(crate) Arc<KerberosFamily>);

impl KerberosAcceptor for Tokens {
    fn accept<'a>(
        &'a self,
        token: &'a str,
        value_type: &'a str,
        via: &'static str,
    ) -> Pending<'a, Result<Ticket, String>> {
        Box::pin(
            async move { self.0.accept_token(token, value_type, via).await },
        )
    }
}

impl Kdc for Tokens {
    fn protected(&self, components: &[&str], realm: &str) -> bool {
        let name: Vec<String> =
            components.iter().map(|c| c.to_string()).collect();
        self.0.protected_here(&name, realm)
    }

    fn issue<'a>(
        &'a self,
        order: TicketOrder<'a>,
    ) -> Pending<'a, Result<MintedTicket, String>> {
        Box::pin(async move {
            self.0
                .issue_token(&order)
                .await
                .map_err(|no| no.logged("no Kerberos token was issued"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BARE: &str = "http://docs.oasis-open.org/wss/\
        oasis-wss-kerberos-token-profile-1.1#Kerberosv5_AP_REQ";
    const GSS: &str = "http://docs.oasis-open.org/wss/\
        oasis-wss-kerberos-token-profile-1.1#GSS_Kerberosv5_AP_REQ";

    // An AP-REQ under a key of the test's own.
    fn made(value_type: &str) -> Vec<u8> {
        let key = EncryptionKey::new(18, vec![7; 32]);
        let name = |n: &str| PrincipalName {
            r#type: name_type::PRINCIPAL,
            name: vec![n.to_string()],
        };
        let ticket = Minted {
            ticket: sts_kerberos::messages::Ticket {
                tkt_vno: PVNO,
                realm: "ONE.EXAMPLE".into(),
                sname: name("web"),
                enc_part: EncryptedData::new(18, None, vec![1; 40]),
                raw: None,
            },
            session_key: key.clone(),
            flags: Vec::new(),
            authtime: 0,
            starttime: 0,
            endtime: 0,
            crealm: "ONE.EXAMPLE".into(),
            cname: name("ann"),
        };
        ap_request(&ticket, &key, value_type, None, Utc::now()).unwrap()
    }

    #[test]
    fn a_token_is_the_form_its_type_names() {
        for (own, other) in [(BARE, GSS), (GSS, BARE)] {
            let bytes = made(own);
            let text = STANDARD.encode(&bytes);
            let (read, gss) = decode(&text, own).ok().unwrap();
            assert_eq!(read, bytes);
            let inner = decode_initial_context_token(&gss).unwrap().inner;
            assert!(ApReq::read(&inner).is_ok());
            // The same bytes, declared the other form.
            let no = decode(&text, other).err().unwrap();
            assert_eq!(no.0, codes::STS_KRB_0249);
            // As base64url, broken over lines and unpadded.
            let text = text.replace('+', "-").replace('/', "_");
            let text = text.trim_end_matches('=').replace("AA", "A\n A");
            assert_eq!(decode(&text, own).ok().unwrap().0, bytes);
        }
        for none in ["", " \n", "*"] {
            assert_eq!(
                decode(none, BARE).err().unwrap().0,
                codes::STS_KRB_0249
            );
        }
    }

    #[test]
    fn a_number_of_the_protocol_is_not_negative() {
        for _ in 0..200 {
            let n = random_31().unwrap();
            assert!((0..=i64::from(i32::MAX)).contains(&n));
        }
    }
}
