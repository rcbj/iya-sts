// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! FAST (RFC 6113), the encrypted challenge inside it, and authentication
//! indicators (RFC 8129, RFC 7751): `kerberos/krb5_fast.ts`.
//!
//! The one armor is an AP-REQ (`FX_FAST_ARMOR_AP_REQUEST`): a TGT of a
//! realm this KDC answers as, with a subkey. A TGS-REQ's is implicit, the
//! PA-TGS-REQ's own ticket and subkey, or that one too.
//!
//! **CPU WORK** (D22): every message is several AES passes and HMACs, small
//! ones, on the thread that answers the request.

use serde::{Deserialize, Serialize};
use sts_core::errors::codes;
use sts_kerberos::asn1;
use sts_kerberos::crypto::{etype_name, key_usage as usage, Enctype};
use sts_kerberos::fast::{
    ad, enc_fast_reply, enc_indicators, fast_option, key_usage, otp_flag,
    otp_format, pa, read_indicators, Cammac, FastFinished, FastReq,
    FastRequest, FastResponse, OtpChallenge, TokenInfo, VerifierMac,
    ARMOR_AP_REQUEST,
};
use sts_kerberos::messages::{
    enc_authorization_data, enc_padata_list, read_authorization_data, ApReq,
    Authenticator, AuthorizationEntry, Checksum, EncTicketPart, EncryptedData,
    EncryptionKey, KdcReq, KrbError, PaData, PaEncTsEnc, PrincipalName,
};
use sts_kerberos::primitives::to_hex;
use sts_kerberos::Krb5Result;

use super::otp::OtpCodes;
use super::{
    at_realm, cf2, refuse, seal, unseal, Once, PreauthRealm, ANONYMOUS_REALM,
};
use crate::enctypes;
use crate::kdc::ports::{
    CarriedIndicators, ChallengeProof, FastState, FinishReply, KdcFuture,
    Opened, OtpProof, Preauth, Refusal, TgsArmor,
};
use crate::kdc::ticket::{krb_time, ms_of, not_yet_valid, TicketShape};
use crate::principals::{retained_key, Principal};

/// The scope an encrypted challenge is claimed in.
pub const CHALLENGE_SCOPE: &str = "krb5.encrypted-challenge";
/// How long a PA-FX-COOKIE, and the OTP challenge in it, is good for.
pub const COOKIE_LIFETIME_MS: i64 = 10 * 60 * 1000;
const COOKIE_MAGIC: &[u8; 4] = b"STS1";
/// The highest bit of the FastOptions a KDC may not ignore.
const LAST_CRITICAL_OPTION: u32 = 15;
/// The least random bytes in an OTP nonce.
const OTP_NONCE_BYTES: usize = 32;
/// NT-WELLKNOWN.
const NT_WELLKNOWN: i64 = 11;

/// FAST for one trust realm.
#[derive(Clone, Copy)]
pub struct Fast<'a> {
    pub realm: PreauthRealm<'a>,
    /// The authenticator codes a person holds.
    pub codes: &'a dyn OtpCodes,
}

/// What an armor AP-REQ proved.
struct Armor {
    key: EncryptionKey,
    realm: String,
    client: String,
}

/// What a PA-FX-COOKIE holds.
#[derive(Serialize, Deserialize)]
struct Cookie {
    v: i64,
    /// The principal it was made for.
    c: String,
    /// When, in milliseconds.
    t: i64,
    /// The OTP challenge's nonce, in hex; empty where none was offered.
    n: String,
}

/// The checksum an armor key makes, with its own enctype's type.
fn keyed_checksum(
    key: &EncryptionKey,
    usage: u32,
    message: &[u8],
) -> Krb5Result<Checksum> {
    let profile = Enctype::by_id(key.etype)?;
    Ok(Checksum {
        r#type: profile.checksum_type,
        checksum: profile.checksum(&key.key, usage, message)?,
    })
}

/// Does a checksum of the key's own type cover the message?
fn covers(
    key: &EncryptionKey,
    usage: u32,
    message: &[u8],
    given: &Checksum,
) -> bool {
    let checked = Enctype::by_id(key.etype).and_then(|profile| {
        Ok(given.r#type == profile.checksum_type
            && profile.verify_checksum(
                &key.key,
                usage,
                message,
                &given.checksum,
            )?)
    });
    checked.unwrap_or_else(|e| {
        tracing::debug!("Caught in covers(): {e}");
        false
    })
}

/// The microseconds of an instant in milliseconds.
fn usec(ms: i64) -> i64 {
    ms.rem_euclid(1000) * 1000
}

impl Fast<'_> {
    /// Is the client to be hidden from who reads the outer reply?
    fn hides(fast: &FastState) -> bool {
        fast.fast_options.contains(&fast_option::HIDE_CLIENT_NAMES)
    }

    /// The armor's enctypes, the subkey first: which of them the mode
    /// withholds.
    fn withheld(
        &self,
        subkey: &EncryptionKey,
        ticket: &EncryptionKey,
    ) -> Option<(i64, bool)> {
        let permits =
            |k: &EncryptionKey| self.realm.mode.permits_etype(k.etype);
        if !permits(subkey) {
            return Some((subkey.etype, true));
        }
        (!permits(ticket)).then_some((ticket.etype, false))
    }

    /// `armorFromApReq()`: the armor key of an AP-REQ to a krbtgt here.
    #[tracing::instrument(level = "debug", skip_all)]
    fn armor_from_ap_req(&self, value: &[u8]) -> Result<Armor, Refusal> {
        let r = &self.realm;
        let ap = match ApReq::read(value) {
            Ok(ap) => ap,
            Err(e) => {
                tracing::debug!("Caught in armor_from_ap_req(): {e}");
                return refuse(
                    24,
                    codes::STS_KRB_0136,
                    "the FX_FAST_ARMOR_AP_REQUEST armor is not an AP-REQ",
                );
            }
        };
        let realm = ap.ticket.realm.clone();
        let sname = &ap.ticket.sname.name;
        let ours = matches!(sname.as_slice(), [first, second]
            if first == "krbtgt" && *second == realm)
            && r.realm.served().contains(&realm);
        if !ours {
            return refuse(
                24,
                codes::STS_KRB_0137,
                format!(
                    "the armor ticket is for {}, not for the \
                     ticket-granting service of a realm this KDC serves",
                    at_realm(sname, &realm)
                ),
            );
        }
        let Some(krbtgt) = r.krbtgt(&realm) else {
            let why = if r.krbtgt_unavailable.is_empty() {
                "none is configured"
            } else {
                r.krbtgt_unavailable
            };
            return refuse(
                31,
                codes::STS_KRB_0137,
                format!(
                    "this KDC holds no krbtgt key for {realm} to open the \
                     armor ticket with: {why}"
                ),
            );
        };
        let sealed = &ap.ticket.enc_part;
        let mut kept = None;
        if let Some(kvno) = sealed
            .kvno
            .filter(|v| krbtgt.directory_keys && *v != krbtgt.kvno)
        {
            let now = r.clock.now_ms();
            match retained_key(&krbtgt, sealed.etype, Some(kvno), now, r.mode) {
                Some((key, _)) => kept = Some(key.to_vec()),
                None => {
                    return refuse(
                        44,
                        codes::STS_KRB_0164,
                        format!(
                            "the armor ticket was sealed under key version \
                             {kvno} of krbtgt/{realm}, which holds version \
                             {} and no longer keeps that one",
                            krbtgt.kvno
                        ),
                    )
                }
            }
        }
        let opened = match kept {
            Some(key) => Ok(key),
            None => r.database.long_term_key(&krbtgt, sealed.etype, r.mode),
        }
        .and_then(|key| unseal(sealed, &key, usage::KDC_REP_TICKET))
        .and_then(|plain| EncTicketPart::read(&plain));
        let part = match opened {
            Ok(part) => part,
            Err(e) => {
                tracing::debug!("Caught in armor_from_ap_req(): {e}");
                return refuse(
                    31,
                    codes::STS_KRB_0137,
                    format!(
                        "the armor ticket does not decrypt with this KDC's \
                         key for krbtgt/{realm}"
                    ),
                );
            }
        };
        self.armor_of(&ap, &part, realm)
    }

    /// The rest of it, once the ticket is open: its times, and what its
    /// holder proved.
    #[tracing::instrument(level = "debug", skip_all)]
    fn armor_of(
        &self,
        ap: &ApReq,
        part: &EncTicketPart,
        realm: String,
    ) -> Result<Armor, Refusal> {
        let r = &self.realm;
        let (now, skew) = (r.now(), r.skew_ms());
        if ms_of(part.endtime) + skew <= now {
            return refuse(
                32,
                codes::STS_KRB_0137,
                format!("the armor ticket expired at {}", part.endtime.iso()),
            );
        }
        if let Some(why) = not_yet_valid(part, now, skew) {
            return refuse(
                33,
                codes::STS_KRB_0137,
                format!("the armor ticket {why}"),
            );
        }
        let proof =
            unseal(&ap.authenticator, &part.key.key, usage::AP_REQ_AUTH)
                .and_then(|plain| Authenticator::read(&plain));
        let proof = match proof {
            Ok(proof) => proof,
            Err(e) => {
                tracing::debug!("Caught in armor_of(): {e}");
                return refuse(
                    31,
                    codes::STS_KRB_0138,
                    "the armor AP-REQ's Authenticator does not decrypt with \
                     the armor ticket's session key at key usage 11",
                );
            }
        };
        if proof.cname.name != part.cname.name || proof.crealm != part.crealm {
            return refuse(
                36,
                codes::STS_KRB_0138,
                "the armor Authenticator and the armor ticket name \
                 different clients",
            );
        }
        if r.skewed(ms_of(proof.ctime)) {
            return refuse(
                37,
                codes::STS_KRB_0138,
                "the armor Authenticator's clock is outside the tolerance",
            );
        }
        let Some(subkey) = &proof.subkey else {
            return refuse(
                24,
                codes::STS_KRB_0138,
                "the armor AP-REQ's Authenticator carries no subkey, which \
                 FX_FAST_ARMOR_AP_REQUEST requires",
            );
        };
        if let Some((etype, sub)) = self.withheld(subkey, &part.key) {
            return refuse(
                14,
                codes::STS_KRB_0159,
                format!(
                    "the FAST armor {} is {}, which this KDC does not use \
                     in product mode (RFC 8429 deprecates it)",
                    if sub {
                        "subkey"
                    } else {
                        "ticket's session key"
                    },
                    etype_name(etype)
                ),
            );
        }
        match cf2(subkey, &part.key, "subkeyarmor", "ticketarmor") {
            Ok(key) => Ok(Armor {
                key,
                realm,
                client: at_realm(&part.cname.name, &part.crealm),
            }),
            Err(e) => {
                tracing::debug!("Caught in armor_of(): {e}");
                refuse(
                    24,
                    codes::STS_KRB_0138,
                    format!(
                        "no armor key can be made from a {} subkey",
                        etype_name(subkey.etype)
                    ),
                )
            }
        }
    }

    /// `openFastReq()`: the inner request, once its checksum covers the
    /// outer one.
    #[tracing::instrument(level = "debug", skip_all)]
    fn open_fast_req(
        &self,
        armored: &FastRequest,
        armor: Armor,
        covered: &[u8],
        what: &str,
    ) -> Result<Opened, Refusal> {
        let Armor { key, realm, client } = armor;
        if !covers(
            &key,
            key_usage::FAST_REQ_CHKSUM,
            covered,
            &armored.req_checksum,
        ) {
            let kind = Enctype::find(key.etype).map_or(0, |p| p.checksum_type);
            return refuse(
                41,
                codes::STS_KRB_0139,
                format!(
                    "the FAST req-checksum does not cover this request's \
                     body under the armor key (key usage 50, checksum type \
                     {kind})"
                ),
            );
        }
        let sealed = &armored.enc_fast_req;
        let inner = if sealed.etype == key.etype {
            unseal(sealed, &key.key, key_usage::FAST_ENC)
                .and_then(|plain| FastReq::read(&plain))
                .map_err(|e| e.to_string())
        } else {
            Err(format!(
                "the enc-fast-req is {} and the armor key {}",
                etype_name(sealed.etype),
                etype_name(key.etype)
            ))
        };
        let inner = match inner {
            Ok(inner) => inner,
            Err(why) => {
                return refuse(
                    31,
                    codes::STS_KRB_0140,
                    format!(
                        "the armored KrbFastReq does not open under the \
                         armor key: {why}"
                    ),
                )
            }
        };
        let critical: Vec<String> = inner
            .fast_options
            .iter()
            .filter(|bit| {
                **bit <= LAST_CRITICAL_OPTION
                    && **bit != fast_option::HIDE_CLIENT_NAMES
            })
            .map(u32::to_string)
            .collect();
        if !critical.is_empty() {
            return refuse(
                93,
                codes::STS_KRB_0141,
                format!(
                    "FAST option bit(s) {} are critical and not implemented \
                     here (only hide-client-names, bit 1, is)",
                    critical.join(", ")
                ),
            );
        }
        if inner.req_body.realm != realm {
            return refuse(
                24,
                codes::STS_KRB_0137,
                format!(
                    "the armor ticket is for krbtgt/{realm} and the request \
                     is for {}; the armor must identify the ticket-granting \
                     service of the realm asked",
                    inner.req_body.realm
                ),
            );
        }
        tracing::info!(
            "krb5-fast: {what} armored by a TGT for {client} ({} armor key)",
            etype_name(key.etype)
        );
        Ok(Opened {
            fast: FastState {
                armor_key: key,
                nonce: inner.req_body.nonce,
                realm,
                cookie: PaData::find(&inner.padata, pa::FX_COOKIE).cloned(),
                fast_options: inner.fast_options,
                armor_client: client,
            },
            padata: inner.padata,
            req_body: inner.req_body,
        })
    }

    /// `openAsRequest()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn open_as_request(
        &self,
        request: &KdcReq,
        sent: &PaData,
    ) -> Result<Opened, Refusal> {
        let armored = match FastRequest::read(&sent.value) {
            Ok(armored) => armored,
            Err(e) => {
                tracing::debug!("Caught in open_as_request(): {e}");
                return refuse(
                    24,
                    codes::STS_KRB_0136,
                    "PA-FX-FAST does not decode as a PA-FX-FAST-REQUEST",
                );
            }
        };
        let armor = match &armored.armor {
            Some(armor) if armor.r#type == ARMOR_AP_REQUEST => armor,
            Some(armor) => {
                return refuse(
                    24,
                    codes::STS_KRB_0136,
                    format!(
                        "armor type {} is not implemented here; the one \
                         armor type is FX_FAST_ARMOR_AP_REQUEST (1)",
                        armor.r#type
                    ),
                )
            }
            None => {
                return refuse(
                    24,
                    codes::STS_KRB_0136,
                    "an AS-REQ armored with FAST must carry its armor",
                )
            }
        };
        let armor = self.armor_from_ap_req(&armor.value)?;
        // The body as it arrived: the checksum is over those bytes.
        let Some(raw) = request.req_body.raw.as_deref() else {
            return refuse(
                41,
                codes::STS_KRB_0139,
                "the request's body as it was sent is not known",
            );
        };
        self.open_fast_req(&armored, armor, raw, "an AS-REQ")
    }

    /// `openTgsRequest()`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn open_tgs_request(
        &self,
        sent: &PaData,
        given: &TgsArmor<'_>,
    ) -> Result<Opened, Refusal> {
        let armored = match FastRequest::read(&sent.value) {
            Ok(armored) => armored,
            Err(e) => {
                tracing::debug!("Caught in open_tgs_request(): {e}");
                return refuse(
                    24,
                    codes::STS_KRB_0165,
                    "PA-FX-FAST does not decode as a PA-FX-FAST-REQUEST",
                );
            }
        };
        let armor = match &armored.armor {
            Some(armor) if armor.r#type == ARMOR_AP_REQUEST => Armor {
                // The request is the presented ticket's realm's, whatever
                // the armor's.
                realm: given.realm.to_string(),
                ..self.armor_from_ap_req(&armor.value)?
            },
            Some(armor) => {
                return refuse(
                    24,
                    codes::STS_KRB_0165,
                    format!(
                        "armor type {} is not implemented here; a TGS-REQ \
                         is armored implicitly, or with \
                         FX_FAST_ARMOR_AP_REQUEST (1)",
                        armor.r#type
                    ),
                )
            }
            None => self.implicit_armor(given)?,
        };
        self.open_fast_req(&armored, armor, given.ap_req, "a TGS-REQ")
    }

    /// The armor of the PA-TGS-REQ itself: its subkey and its ticket's key.
    #[tracing::instrument(level = "debug", skip_all)]
    fn implicit_armor(&self, given: &TgsArmor<'_>) -> Result<Armor, Refusal> {
        let Some(subkey) = given.subkey else {
            return refuse(
                24,
                codes::STS_KRB_0165,
                "a TGS-REQ armored implicitly must carry a subkey in its \
                 PA-TGS-REQ Authenticator (RFC 6113 section 5.4.2)",
            );
        };
        if let Some((etype, _)) = self.withheld(subkey, given.ticket_key) {
            return refuse(
                14,
                codes::STS_KRB_0159,
                format!(
                    "the implicit FAST armor would be {}, which this KDC \
                     does not use in product mode (RFC 8429 deprecates it)",
                    etype_name(etype)
                ),
            );
        }
        match cf2(subkey, given.ticket_key, "subkeyarmor", "ticketarmor") {
            Ok(key) => Ok(Armor {
                key,
                realm: given.realm.to_string(),
                client: given.client.to_string(),
            }),
            Err(e) => {
                tracing::debug!("Caught in implicit_armor(): {e}");
                refuse(
                    24,
                    codes::STS_KRB_0165,
                    format!(
                        "no armor key can be made from a {} subkey",
                        etype_name(subkey.etype)
                    ),
                )
            }
        }
    }

    /// `wrapError()`: a KRB-ERROR inside the armor, with its METHOD-DATA
    /// beside it, and an outer one that says no more than the code.
    #[tracing::instrument(level = "debug", skip_all)]
    fn armor_error(
        &self,
        reply: &[u8],
        fast: &FastState,
    ) -> Krb5Result<Vec<u8>> {
        let mut error = KrbError::read(reply)?;
        if error.ctime.is_none() {
            error.cusec = None;
        }
        let beside = error.e_data_pa_data.take().flatten();
        error.e_data = None;
        let mut padata = vec![PaData::new(pa::FX_ERROR, error.encode())];
        padata.extend(beside.unwrap_or_default());
        let response = FastResponse {
            padata,
            strengthen_key: None,
            finished: None,
            nonce: fast.nonce,
        };
        let sealed = self.seal_response(fast, &response)?;
        if Self::hides(fast)
            && (error.cname.is_some()
                || error.crealm.as_ref().is_some_and(|r| !r.is_empty()))
        {
            let (crealm, cname) = nobody();
            error.crealm = Some(crealm);
            error.cname = Some(cname);
        }
        error.e_data = Some(enc_padata_list(&[sealed]));
        Ok(error.encode())
    }

    /// PA-FX-FAST-REPLY.
    fn seal_response(
        &self,
        fast: &FastState,
        response: &FastResponse,
    ) -> Krb5Result<PaData> {
        let sealed = seal(
            &fast.armor_key,
            None,
            key_usage::FAST_REP,
            &response.encode(),
        )?;
        Ok(PaData::new(pa::FX_FAST, enc_fast_reply(&sealed)))
    }

    /// `offers()`: what may be sent inside the armor.
    #[tracing::instrument(level = "debug", skip_all)]
    fn offered(
        &self,
        client: &Principal,
        fast: &FastState,
        otp: bool,
    ) -> Krb5Result<Vec<PaData>> {
        let r = &self.realm;
        let mut out = Vec::new();
        let mut nonce = Vec::new();
        if otp {
            // RFC 6560 section 4.1: the time and as many random bytes as
            // the armor key has.
            let seconds = r.clock.now_ms().div_euclid(1000) as u32;
            nonce.extend(seconds.to_be_bytes());
            let size = OTP_NONCE_BYTES.max(fast.armor_key.key.len());
            nonce.extend(r.random.bytes(size)?);
            let challenge = OtpChallenge {
                nonce: nonce.clone(),
                service: Some(fast.realm.clone()),
                token_info: vec![TokenInfo {
                    flags: vec![
                        otp_flag::COLLECT_PIN,
                        otp_flag::SEPARATE_PIN_REQUIRED,
                    ],
                    vendor: None,
                    challenge: None,
                    length: None,
                    format: Some(otp_format::DECIMAL),
                    token_id: None,
                    alg_id: None,
                    hashing: false,
                }],
                salt: None,
                s2kparams: None,
            };
            out.push(PaData::new(pa::OTP_CHALLENGE, challenge.encode()?));
        }
        out.push(PaData::new(pa::ENCRYPTED_CHALLENGE, Vec::new()));
        let cookie = Cookie {
            v: 1,
            c: at_realm(&client.name, &fast.realm),
            t: r.clock.now_ms(),
            n: to_hex(&nonce),
        };
        let body = serde_json::to_vec(&cookie)
            .map_err(|e| sts_kerberos::Krb5Error::new(e.to_string()))?;
        let sealed = r.seal_token(
            &fast.realm,
            COOKIE_MAGIC,
            key_usage::FX_COOKIE,
            &body,
        )?;
        out.extend(sealed.map(|value| PaData::new(pa::FX_COOKIE, value)));
        Ok(out)
    }

    /// `openCookie()`: the nonce of the OTP challenge this KDC sent this
    /// principal not long ago, in hex. The empty string is a cookie that
    /// went with none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn challenged(
        &self,
        client: &Principal,
        fast: &FastState,
    ) -> Option<String> {
        let r = &self.realm;
        let sent = fast.cookie.as_ref()?;
        let opened = r.open_token(
            &fast.realm,
            COOKIE_MAGIC,
            key_usage::FX_COOKIE,
            &sent.value,
        );
        let body = match opened {
            Ok(body) => body?,
            Err(e) => {
                tracing::debug!("Caught in challenged(): {e}");
                return None;
            }
        };
        let cookie: Cookie = match serde_json::from_slice(&body) {
            Ok(cookie) => cookie,
            Err(e) => {
                tracing::debug!("Caught in challenged(): {e}");
                return None;
            }
        };
        let ours = cookie.v == 1
            && cookie.c == at_realm(&client.name, &fast.realm)
            && r.clock.now_ms().saturating_sub(cookie.t) < COOKIE_LIFETIME_MS;
        ours.then_some(cookie.n)
    }

    /// `checkEncryptedChallenge()`: a timestamp under the armor key and the
    /// client's, claimed once.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn challenge(
        &self,
        client: &Principal,
        etype: i64,
        sent: &PaData,
        fast: &FastState,
    ) -> Result<ChallengeProof, Refusal> {
        let r = &self.realm;
        let read = asn1::read_tlv(&sent.value, 0, 0)
            .and_then(|t| EncryptedData::read(&t));
        let sealed = match read {
            Ok(sealed) => sealed,
            Err(e) => {
                tracing::debug!("Caught in challenge(): {e}");
                return refuse(
                    24,
                    codes::STS_KRB_0142,
                    "PA-ENCRYPTED-CHALLENGE is not an EncryptedData",
                );
            }
        };
        // The challenge key has the armor's enctype, whichever long-term
        // key is in it, so the client's own choice is tried for.
        let mut tried = vec![etype];
        tried.extend(
            enctypes::supported(client, &r.realm.etypes, r.mode)
                .into_iter()
                .filter(|one| *one != etype),
        );
        let found = tried.into_iter().find_map(|one| {
            match self.open_challenge(client, one, &sealed, fast) {
                Ok(found) => found,
                Err(e) => {
                    tracing::debug!("Caught in challenge(): {e}");
                    None
                }
            }
        });
        let Some((long_term, said)) = found else {
            return refuse(24, codes::STS_KRB_0142, "PREAUTH_FAILED");
        };
        if r.skewed(ms_of(said.patimestamp)) {
            return refuse(
                37,
                codes::STS_KRB_0143,
                "the encrypted challenge's timestamp is outside the clock \
                 tolerance",
            );
        }
        match r.once(CHALLENGE_SCOPE, &to_hex(&sealed.cipher)).await {
            Once::Fresh => {}
            Once::Used => {
                return refuse(
                    34,
                    codes::STS_KRB_0144,
                    "this encrypted challenge has been presented before",
                )
            }
            Once::Unproved => {
                return refuse(
                    60,
                    codes::STS_KRB_0145,
                    "the encrypted challenge could not be proved unused \
                     just now; try again",
                )
            }
        }
        let now = r.now();
        let answer = cf2(
            &fast.armor_key,
            &long_term,
            "kdcchallengearmor",
            "challengelongterm",
        )
        .and_then(|key| {
            let said = PaEncTsEnc::encode(krb_time(now), Some(usec(now)));
            seal(&key, None, key_usage::ENC_CHALLENGE_KDC, &said)
        });
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => {
                // The same two keys made the client's half.
                tracing::debug!("Caught in challenge(): {e}");
                return refuse(60, codes::STS_KRB_0145, e.to_string());
            }
        };
        tracing::info!(
            "krb5-fast: the encrypted challenge verified for {} ({} \
             long-term key)",
            client.name.join("/"),
            etype_name(long_term.etype)
        );
        Ok(ChallengeProof {
            etype: long_term.etype,
            kdc_padata: vec![PaData::new(
                pa::ENCRYPTED_CHALLENGE,
                answer.encode(),
            )],
        })
    }

    /// The timestamp, where one of the client's keys opens it. `None` for
    /// a challenge of another enctype than this armor's.
    fn open_challenge(
        &self,
        client: &Principal,
        etype: i64,
        sealed: &EncryptedData,
        fast: &FastState,
    ) -> Krb5Result<Option<(EncryptionKey, PaEncTsEnc)>> {
        let r = &self.realm;
        let long_term = EncryptionKey::new(
            etype,
            r.database.long_term_key(client, etype, r.mode)?,
        );
        let key = cf2(
            &fast.armor_key,
            &long_term,
            "clientchallengearmor",
            "challengelongterm",
        )?;
        if sealed.etype != key.etype {
            return Ok(None);
        }
        let plain = unseal(sealed, &key.key, key_usage::ENC_CHALLENGE_CLIENT)?;
        Ok(Some((long_term, PaEncTsEnc::read(&plain)?)))
    }

    /// `finishAsReply()`: the KrbFastResponse of a reply, and its key
    /// strengthened by one only the armor reveals.
    #[tracing::instrument(level = "debug", skip_all)]
    fn finished(
        &self,
        reply: FinishReply<'_>,
    ) -> Krb5Result<(Vec<PaData>, EncryptionKey)> {
        let r = &self.realm;
        let etype = reply.reply_key.etype;
        let size = Enctype::by_id(etype)?.key_bytes;
        let strengthen = EncryptionKey::new(etype, r.random.bytes(size)?);
        let key =
            cf2(&strengthen, &reply.reply_key, "strengthenkey", "replykey")?;
        let now = r.now();
        let response = FastResponse {
            padata: reply.padata,
            strengthen_key: Some(strengthen),
            finished: Some(FastFinished {
                timestamp: krb_time(now),
                usec: usec(now),
                crealm: reply.crealm.to_string(),
                cname: reply.cname.clone(),
                ticket_checksum: keyed_checksum(
                    &reply.fast.armor_key,
                    key_usage::FAST_FINISHED,
                    &reply.ticket.encode(),
                )?,
            }),
            nonce: reply.fast.nonce,
        };
        Ok((vec![self.seal_response(reply.fast, &response)?], key))
    }
}

/// The client an outer reply names where the real one is hidden.
fn nobody() -> (String, PrincipalName) {
    (
        ANONYMOUS_REALM.to_string(),
        PrincipalName::new(NT_WELLKNOWN, &["WELLKNOWN", "ANONYMOUS"]),
    )
}

/// `indicatorAuthData()`: an AD-CAMMAC the KDC and the service can each
/// check, inside AD-IF-RELEVANT.
#[tracing::instrument(level = "debug", skip_all)]
pub fn indicator_auth_data(
    indicators: &[String],
    ticket: &TicketShape,
    kdc_key: &EncryptionKey,
    service_key: &EncryptionKey,
) -> Krb5Result<Vec<AuthorizationEntry>> {
    let named: Vec<String> = indicators
        .iter()
        .filter(|i| !i.is_empty())
        .cloned()
        .collect();
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let elements = vec![AuthorizationEntry {
        r#type: ad::AUTHENTICATION_INDICATOR,
        data: enc_indicators(&named),
    }];
    let elements_bytes = enc_authorization_data(&elements);
    let verifier =
        |key: &EncryptionKey, over: &[u8]| -> Krb5Result<Option<VerifierMac>> {
            Ok(Some(VerifierMac {
                identifier: None,
                kvno: None,
                enctype: Some(key.etype),
                mac: keyed_checksum(key, key_usage::CAMMAC, over)?,
            }))
        };
    let cammac = Cammac {
        // The ticket itself, with the elements as its authorization data:
        // what binds them to this one.
        kdc_verifier: verifier(kdc_key, &ticket.encode(&elements)?)?,
        svc_verifier: verifier(service_key, &elements_bytes)?,
        elements_bytes,
        elements,
    };
    Ok(vec![AuthorizationEntry {
        r#type: ad::IF_RELEVANT,
        data: enc_authorization_data(&[AuthorizationEntry {
            r#type: ad::CAMMAC,
            data: cammac.encode(),
        }]),
    }])
}

/// `ticketIndicators()`: what a ticket's AD-CAMMACs say, where the key the
/// ticket was sealed with says it too.
#[tracing::instrument(level = "debug", skip_all)]
pub fn carried_indicators(
    carried: &[AuthorizationEntry],
    key: &EncryptionKey,
) -> CarriedIndicators {
    let mut cammacs = Vec::new();
    for entry in carried {
        if entry.r#type == ad::CAMMAC {
            cammacs.push(entry.data.clone());
        } else if entry.r#type == ad::IF_RELEVANT {
            let inner = asn1::read_tlv(&entry.data, 0, 0)
                .and_then(|t| read_authorization_data(&t));
            match inner {
                Ok(list) => cammacs.extend(
                    list.into_iter()
                        .filter(|one| one.r#type == ad::CAMMAC)
                        .map(|one| one.data),
                ),
                Err(e) => {
                    tracing::debug!("Caught in carried_indicators(): {e}");
                }
            }
        }
    }
    let mut out = CarriedIndicators::default();
    for bytes in cammacs {
        let believed = match Cammac::read(&bytes) {
            Ok(cammac) => cammac
                .svc_verifier
                .as_ref()
                .is_some_and(|v| {
                    covers(
                        key,
                        key_usage::CAMMAC,
                        &cammac.elements_bytes,
                        &v.mac,
                    )
                })
                .then_some(cammac),
            Err(e) => {
                tracing::debug!("Caught in carried_indicators(): {e}");
                None
            }
        };
        let Some(cammac) = believed else {
            out.problem = Some(
                "an AD-CAMMAC whose svc-verifier does not verify under the \
                 key the ticket is sealed with"
                    .to_string(),
            );
            continue;
        };
        for element in cammac
            .elements
            .iter()
            .filter(|one| one.r#type == ad::AUTHENTICATION_INDICATOR)
        {
            match read_indicators(&element.data) {
                Ok(list) => {
                    for one in list {
                        if !out.indicators.contains(&one) {
                            out.indicators.push(one);
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!("Caught in carried_indicators(): {e}");
                    out.problem = Some(
                        "an AD-AUTHENTICATION-INDICATOR that does not decode"
                            .to_string(),
                    );
                }
            }
        }
    }
    out
}

impl Preauth for Fast<'_> {
    fn open_as<'a>(
        &'a self,
        request: &'a KdcReq,
        _bytes: &'a [u8],
        armored: &'a PaData,
    ) -> KdcFuture<'a, Result<Opened, Refusal>> {
        Box::pin(async move { self.open_as_request(request, armored) })
    }

    fn open_tgs<'a>(
        &'a self,
        armored: &'a PaData,
        armor: TgsArmor<'a>,
    ) -> KdcFuture<'a, Result<Opened, Refusal>> {
        Box::pin(async move { self.open_tgs_request(armored, &armor) })
    }

    fn offers<'a>(
        &'a self,
        client: &'a Principal,
        fast: &'a FastState,
        otp: bool,
    ) -> KdcFuture<'a, Krb5Result<Vec<PaData>>> {
        Box::pin(async move { self.offered(client, fast, otp) })
    }

    fn advertisement(&self) -> PaData {
        PaData::new(pa::FX_FAST, Vec::new())
    }

    fn check_otp<'a>(
        &'a self,
        client: &'a Principal,
        etype: i64,
        sent: &'a PaData,
        fast: &'a FastState,
    ) -> KdcFuture<'a, Result<OtpProof, Refusal>> {
        Box::pin(self.one_time_password(client, etype, sent, fast))
    }

    fn check_challenge<'a>(
        &'a self,
        client: &'a Principal,
        etype: i64,
        sent: &'a PaData,
        fast: &'a FastState,
    ) -> KdcFuture<'a, Result<ChallengeProof, Refusal>> {
        Box::pin(self.challenge(client, etype, sent, fast))
    }

    fn wrap_error<'a>(
        &'a self,
        reply: &'a [u8],
        fast: &'a FastState,
    ) -> KdcFuture<'a, Krb5Result<Vec<u8>>> {
        Box::pin(async move { self.armor_error(reply, fast) })
    }

    fn finish<'a>(
        &'a self,
        reply: FinishReply<'a>,
    ) -> KdcFuture<'a, Krb5Result<(Vec<PaData>, EncryptionKey)>> {
        Box::pin(async move { self.finished(reply) })
    }

    fn outer_client(
        &self,
        fast: &FastState,
        crealm: &str,
        cname: &PrincipalName,
    ) -> (String, PrincipalName) {
        if Self::hides(fast) {
            nobody()
        } else {
            (crealm.to_string(), cname.clone())
        }
    }

    fn ticket_indicators<'a>(
        &'a self,
        carried: &'a [AuthorizationEntry],
        key: &'a EncryptionKey,
    ) -> KdcFuture<'a, Krb5Result<CarriedIndicators>> {
        Box::pin(async move { Ok(carried_indicators(carried, key)) })
    }

    fn indicator_data<'a>(
        &'a self,
        indicators: &'a [String],
        ticket: &'a TicketShape,
        kdc_key: &'a EncryptionKey,
        service_key: &'a EncryptionKey,
    ) -> KdcFuture<'a, Krb5Result<Vec<AuthorizationEntry>>> {
        Box::pin(async move {
            indicator_auth_data(indicators, ticket, kdc_key, service_key)
        })
    }
}
