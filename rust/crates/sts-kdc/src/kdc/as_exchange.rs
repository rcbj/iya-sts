// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The AS exchange: `handleAsReq()` and what it asks.
//!
//! **A key is really checked in every mode.** Development creates an unknown
//! user on sight, and still a timestamp that does not open with that user's
//! key is refused.

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_kerberos::asn1;
use sts_kerberos::crypto::{etype_name, key_usage, Enctype};
use sts_kerberos::messages::{
    enc_authorization_data, enc_etype_info2, msg_type, name_type,
    read_pa_pac_request, ticket_flag_names, AuthorizationEntry, EncryptedData,
    EncryptionKey, KdcReq, PaData, PaEncTsEnc, PrincipalName,
};
use sts_kerberos::Krb5Result;

use super::events::KdcEvent;
use super::ports::{
    FastState, PkinitAsk, PkinitProof, Refusal, RoleQuestion, RoleSubject,
    SignInDetail, Unusable,
};
use super::ticket::{
    flag, krb_time, ms_of, option, renew_till, PacAsk, RenewAsk, Shape,
};
use super::{
    components, is_tgt, joined, method_data, names_of, pa, Finish, Kdc, Refuse,
    Reply, Step,
};
use crate::ndr::iso_ms;
use crate::pac::{ad_type, wrap_pac_as_authorization_data};
use crate::principals::{resolve_enterprise, sign_out_boundary};
use crate::principals::{EnterpriseName, Principal};

/// The enctypes an anonymous reply key can be of, best first.
const ANONYMOUS_REPLY_ETYPES: [i64; 4] = [20, 19, 18, 17];
/// RFC 8062 section 3.
pub(super) const ANONYMOUS_REALM: &str = "WELLKNOWN:ANONYMOUS";
const WELLKNOWN: i64 = 11;
/// arcfour, whose key has no salt to announce.
const RC4: i64 = 23;

/// How a client proved itself.
#[derive(Default)]
struct Proof {
    method: String,
    indicators: Vec<String>,
    /// The enctype the client answered in, where it chose another.
    etype: Option<i64>,
    reply_key: Option<EncryptionKey>,
    kdc_padata: Vec<PaData>,
    pkinit: Option<PkinitProof>,
}

fn is_anonymous(cname: &PrincipalName) -> bool {
    cname.name == ["WELLKNOWN", "ANONYMOUS"]
}

/// JavaScript's `Math.round` of a positive number of milliseconds, in
/// seconds.
// A hot path: arithmetic, run once per request; no span.
pub(crate) fn rounded_seconds(ms: i64) -> i64 {
    (ms + 500) / 1000
}

impl Kdc<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn handle_as(
        &self,
        request: KdcReq,
        bytes: &[u8],
    ) -> Step<Reply> {
        let armored = PaData::find(&request.padata, pa::FX_FAST);
        let (Some(provider), Some(armored)) = (self.preauth, armored) else {
            return self.answer_as(request, bytes, None).await;
        };
        let opened = match provider.open_as(&request, bytes, armored).await {
            Ok(opened) => opened,
            Err(refusal) => {
                let body = &request.req_body;
                return Ok(self.refuse(Refuse {
                    crealm: Some(&body.realm),
                    cname: body.cname.as_ref(),
                    sname: body.sname.as_ref(),
                    // Never the armor's own e-data: there is none.
                    e_data: None,
                    ..Refuse::by(refusal)
                }));
            }
        };
        let inner = KdcReq {
            padata: opened.padata,
            req_body: opened.req_body,
            ..request
        };
        let answer = self.answer_as(inner, bytes, Some(&opened.fast)).await;
        self.armored(answer, Some(&opened.fast)).await
    }

    /// A refusal naming the client and the service of an AS-REQ.
    fn refuse_as<T>(
        &self,
        request: &KdcReq,
        code: i64,
        error_code: ErrorCode,
        e_text: String,
    ) -> Step<T> {
        self.refuse_as_by(
            request,
            Refusal {
                code,
                error_code,
                e_text,
                e_data: None,
            },
        )
    }

    fn refuse_as_by<T>(&self, request: &KdcReq, why: Refusal) -> Step<T> {
        let body = &request.req_body;
        Err(self
            .refuse(Refuse {
                crealm: Some(&body.realm),
                cname: body.cname.as_ref(),
                sname: body.sname.as_ref(),
                ..Refuse::by(why)
            })
            .into())
    }

    async fn answer_as(
        &self,
        mut request: KdcReq,
        bytes: &[u8],
        fast: Option<&FastState>,
    ) -> Step<Reply> {
        let realm = request.req_body.realm.clone();
        let served = self.realm.served().join(" and ");
        if !self.serves(&realm) {
            return Err(self
                .refuse(Refuse {
                    code: 68,
                    error_code: Some(codes::STS_KRB_0018),
                    sname: request.req_body.sname.as_ref(),
                    e_text: format!("this KDC serves {served}, not {realm}"),
                    ..Refuse::default()
                })
                .into());
        }
        let Some(cname) = request.req_body.cname.clone() else {
            return Err(self
                .refuse(Refuse {
                    code: 6,
                    error_code: Some(codes::STS_KRB_0019),
                    sname: request.req_body.sname.as_ref(),
                    e_text: "no client name in the request".to_string(),
                    ..Refuse::default()
                })
                .into());
        };
        let pkinit = self.pkinit.filter(|p| p.enabled());
        if pkinit.is_some() && is_anonymous(&cname) {
            return self.answer_anonymous(&request, bytes, fast).await;
        }
        let cname = self.client_name(&mut request, cname, &realm)?;
        if self.database.person_disabled(&cname.name, &realm) {
            return self.refuse_as(
                &request,
                18,
                codes::STS_KRB_0129,
                "the account is disabled".to_string(),
            );
        }
        let find = |t: i64| PaData::find(&request.padata, t);
        let client = self.client_of(&request, &cname, &realm)?;
        let service = self
            .find(components(&request.req_body.sname), &realm)
            .zip(request.req_body.sname.clone());
        let Some((service, sname)) = service else {
            return self.refuse_as(
                &request,
                7,
                codes::STS_KRB_0021,
                format!(
                    "no such service principal: {} in {realm}",
                    components(&request.req_body.sname).join("/")
                ),
            );
        };
        let Some(krbtgt) = self.krbtgt(&realm) else {
            tracing::error!(
                "{}krb5: there is no krbtgt principal, so no ticket can be \
                 signed",
                tag(codes::STS_KRB_0022)
            );
            return self.refuse_as(
                &request,
                7,
                codes::STS_KRB_0022,
                "this KDC has no krbtgt principal".to_string(),
            );
        };
        let include_pac = pac_requested(&request.padata);
        if client.revoked {
            return self.refuse_as(
                &request,
                18,
                codes::STS_KRB_0023,
                "the account is disabled or locked out".to_string(),
            );
        }
        if client.password_expired {
            return self.refuse_as(
                &request,
                23,
                codes::STS_KRB_0024,
                "the password has expired and must be changed".to_string(),
            );
        }
        let etypes = request.req_body.etypes.clone();
        let Some(etype) = self.choose(&client, &etypes) else {
            let ours = names_of(&self.supported(&client));
            return match self.withheld(&etypes) {
                Some(text) => self.refuse_as(
                    &request,
                    14,
                    codes::STS_KRB_0156,
                    format!("{text}offer one of {ours}"),
                ),
                None => self.refuse_as(
                    &request,
                    14,
                    codes::STS_KRB_0025,
                    format!(
                        "no common encryption type: this principal supports \
                         {ours}"
                    ),
                ),
            };
        };

        let factor = self.database.second_factor(&client.name, &realm);
        let alone_refused = factor.needed && !self.password_alone;
        let sent = Sent {
            timestamp: find(pa::ENC_TIMESTAMP),
            challenge: fast
                .and_then(|f| Some((find(pa::ENCRYPTED_CHALLENGE)?, f))),
            otp: fast.and_then(|f| Some((find(pa::OTP_REQUEST)?, f))),
            certificate: pkinit.and_then(|_| find(pa::PK_AS_REQ)),
        };
        if (client.requires_pre_auth || alone_refused) && sent.nothing() {
            let offers =
                self.offers(&client, &request, fast, factor.totp).await?;
            return self.refuse_as_by(
                &request,
                Refusal {
                    code: 25,
                    error_code: codes::STS_KRB_0013,
                    e_text: "NEEDED_PREAUTH".to_string(),
                    e_data: Some(offers),
                },
            );
        }
        let proof = self
            .prove(&request, bytes, &client, etype, &sent, fast)
            .await?;
        self.after_proof(&request, &client, etype, proof.as_ref())?;
        if proof.as_ref().is_some_and(|p| {
            p.pkinit.is_none() && !p.indicators.iter().any(|i| i == "otp")
        }) && alone_refused
        {
            let why = if factor.holds {
                "this account holds a second factor"
            } else if factor.by_user {
                "a second factor is required of this account"
            } else {
                "this realm requires a second factor of everybody"
            };
            return self.refuse_as(
                &request,
                12,
                codes::STS_KRB_0135,
                format!(
                    "a password alone is not enough: {why}. {}",
                    if factor.totp {
                        "Use FAST armor with OTP pre-authentication and \
                         your authenticator app code (kinit -T <armor \
                         ccache>)."
                    } else {
                        "Kerberos can take an authenticator app code (FAST \
                         with OTP) or a smart-card certificate (PKINIT, \
                         kinit -X X509_user_identity=...); enrol either on \
                         the portal."
                    }
                ),
            );
        }
        self.allowed(&request, &cname, &realm, &sname, proof.as_ref())
            .await?;
        if self.settings.flag("logout.kerberosSignOut") {
            self.await_sign_out_second(&client).await;
        }
        self.issue_as(AsIssue {
            request: &request,
            bytes,
            fast,
            client: &client,
            cname: &cname,
            realm: &realm,
            service: &service,
            sname: &sname,
            krbtgt: &krbtgt,
            etype,
            proof: proof.unwrap_or_default(),
            include_pac,
        })
        .await
    }

    /// The client as the exchange names it: an NT-ENTERPRISE name becomes
    /// the person it names, in the request too.
    fn client_name(
        &self,
        request: &mut KdcReq,
        cname: PrincipalName,
        realm: &str,
    ) -> Step<PrincipalName> {
        match resolve_enterprise(
            self.realm,
            &cname,
            realm,
            self.own_domain,
            self.people,
            self.trusts,
        ) {
            None => Ok(cname),
            Some(EnterpriseName::Person { username, .. }) => {
                let name =
                    PrincipalName::new(name_type::PRINCIPAL, &[&username]);
                request.req_body.cname = Some(name.clone());
                Ok(name)
            }
            Some(EnterpriseName::Refused {
                code,
                error_code,
                e_text,
            }) => self.refuse_as(request, code, error_code, e_text),
            Some(EnterpriseName::Referral { realm: to, suffix }) => Err(self
                .refuse(Refuse {
                    code: 68,
                    error_code: Some(codes::STS_KRB_0276),
                    crealm: Some(&to),
                    cname: Some(&cname),
                    sname: request.req_body.sname.as_ref(),
                    e_text: format!(
                        "the enterprise name {} is routed to {to} by the \
                         trust suffix {suffix} (RFC 6806 section 4)",
                        joined(&cname)
                    ),
                    ..Refuse::default()
                })
                .into()),
        }
    }

    fn client_of(
        &self,
        request: &KdcReq,
        cname: &PrincipalName,
        realm: &str,
    ) -> Step<Principal> {
        let by_password = request.padata.iter().any(|one| {
            [pa::ENC_TIMESTAMP, pa::ENCRYPTED_CHALLENGE, pa::OTP_REQUEST]
                .contains(&one.r#type)
        });
        let refusal = match self.database.lookup_user(&cname.name, realm) {
            Ok(Some(client)) => return Ok(client),
            Ok(None) => None,
            Err(why) => Some(why),
        };
        if !by_password
            && self.pkinit.is_some_and(|p| p.enabled())
            && refusal
                .as_ref()
                .is_some_and(|r| r.error_code == codes::STS_KRB_0104)
        {
            // No Kerberos keys, and no key was claimed: a certificate may
            // still answer.
            if let Some(client) =
                self.database.certificate_person(&cname.name, realm)
            {
                return Ok(client);
            }
        }
        let Unusable { error_code, e_text } =
            refusal.unwrap_or_else(|| Unusable {
                error_code: codes::STS_KRB_0020,
                e_text: format!(
                    "no such principal: {}. Every other username would have \
                     been created on the spot; this one is either reserved \
                     ({}) or has more than one component, which makes it a \
                     service name rather than a user",
                    joined(cname),
                    self.reserved()
                ),
            });
        self.refuse_as(request, 6, error_code, e_text)
    }

    /// `reservedUnknown()`, as a sentence lists it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn reserved(&self) -> String {
        self.settings
            .list("krb5.unknownUsers")
            .iter()
            .map(|name| name.to_lowercase())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// `preAuthRequiredReply()`: the METHOD-DATA of KDC_ERR_PREAUTH_REQUIRED.
    async fn offers(
        &self,
        client: &Principal,
        request: &KdcReq,
        fast: Option<&FastState>,
        otp: bool,
    ) -> Krb5Result<Vec<u8>> {
        let mut methods = match (self.preauth, fast) {
            (Some(provider), Some(fast)) => {
                provider.offers(client, fast, otp).await?
            }
            (provider, _) => {
                let mut plain =
                    vec![PaData::new(pa::ENC_TIMESTAMP, Vec::new())];
                plain.extend(provider.map(|p| p.advertisement()));
                plain
            }
        };
        if let Some(pkinit) = self.pkinit {
            let realm = &request.req_body.realm;
            methods.extend(pkinit.offers(request, realm).await?);
        }
        methods.extend(self.salt_hints(client, &request.req_body.etypes)?);
        Ok(method_data(&methods))
    }

    /// The pre-authentication sent, checked: the strongest of what was sent
    /// is the one that counts.
    async fn prove(
        &self,
        request: &KdcReq,
        bytes: &[u8],
        client: &Principal,
        etype: i64,
        sent: &Sent<'_>,
        fast: Option<&FastState>,
    ) -> Step<Option<Proof>> {
        let principal =
            format!("{}@{}", client.name.join("/"), request.req_body.realm);
        let inside = if fast.is_some() { " inside FAST" } else { "" };
        // The salt comes with KDC_ERR_PREAUTH_FAILED, for a client that
        // derived its key with another.
        let failed = |mut why: Refusal| {
            why.e_data = None;
            if why.code == 24 {
                why.e_data = Some(method_data(
                    &self.salt_hints(client, &request.req_body.etypes)?,
                ));
            }
            self.refuse_as_by(request, why)
        };
        if sent.password() && self.failures.blocked(&principal).await {
            return failed(preauth_failed(codes::STS_KRB_0255));
        }
        if let (Some(pkinit), Some(sent)) = (self.pkinit, sent.certificate) {
            let checked = pkinit
                .check(PkinitAsk {
                    sent,
                    request,
                    bytes,
                    realm: &request.req_body.realm,
                    etype,
                    anonymous: false,
                })
                .await;
            let proof = match checked {
                Ok(proof) => proof,
                Err(why) => return self.refuse_as_by(request, why),
            };
            return Ok(Some(Proof {
                method: format!("PA-PK-AS-REQ{inside}, {}", proof.method),
                indicators: proof.indicators.clone(),
                etype: None,
                reply_key: Some(proof.reply_key.clone()),
                kdc_padata: proof.kdc_padata.clone(),
                pkinit: Some(proof),
            }));
        }
        let (counts, checked) = if let (Some(provider), Some((sent, fast))) =
            (self.preauth, sent.otp)
        {
            let r = provider.check_otp(client, etype, sent, fast).await;
            (
                r.as_ref().is_err_and(|why| why.code == 24),
                r.map(|proof| Proof {
                    method: "PA-OTP-REQUEST inside FAST (password and an \
                             authenticator code)"
                        .to_string(),
                    indicators: proof.indicators,
                    reply_key: Some(proof.reply_key),
                    ..Proof::default()
                }),
            )
        } else if let (Some(provider), Some((sent, fast))) =
            (self.preauth, sent.challenge)
        {
            let r = provider.check_challenge(client, etype, sent, fast).await;
            (
                r.as_ref().is_err_and(|why| why.code == 24),
                r.map(|proof| Proof {
                    method: "PA-ENCRYPTED-CHALLENGE inside FAST".to_string(),
                    etype: Some(proof.etype),
                    kdc_padata: proof.kdc_padata,
                    ..Proof::default()
                }),
            )
        } else if let Some(sent) = sent.timestamp {
            let r = self.check_timestamp(client, etype, sent)?;
            (
                // Only a key that did not open it is a guess.
                r.as_ref()
                    .is_err_and(|why| why.error_code == codes::STS_KRB_0016),
                r.map(|()| Proof {
                    method: format!("PA-ENC-TIMESTAMP{inside}"),
                    ..Proof::default()
                }),
            )
        } else {
            return Ok(None);
        };
        match checked {
            Ok(proof) => {
                self.failures.succeeded(&principal).await;
                Ok(Some(proof))
            }
            Err(why) => {
                if counts {
                    self.failures.failed(&principal).await;
                }
                failed(why)
            }
        }
    }

    /// `checkEncTimestamp()`: does the timestamp open with this principal's
    /// key, and is it now?
    fn check_timestamp(
        &self,
        client: &Principal,
        etype: i64,
        sent: &PaData,
    ) -> Krb5Result<Result<(), Refusal>> {
        let refused = |code, error_code, e_text: &str| {
            Ok(Err(Refusal {
                code,
                error_code,
                e_text: e_text.to_string(),
                e_data: None,
            }))
        };
        let profile = Enctype::by_id(etype)?;
        let key = self.key(client, etype)?;
        let encrypted = match asn1::read_tlv(&sent.value, 0, 0)
            .and_then(|t| EncryptedData::read(&t))
        {
            Ok(encrypted) => encrypted,
            Err(e) => {
                tracing::warn!(
                    "krb5: PA-ENC-TIMESTAMP does not decode as \
                     EncryptedData: {e}"
                );
                return refused(
                    24,
                    codes::STS_KRB_0014,
                    "PA-ENC-TIMESTAMP is not well formed",
                );
            }
        };
        if encrypted.etype != etype {
            return refused(
                24,
                codes::STS_KRB_0015,
                "PA-ENC-TIMESTAMP was encrypted with a different etype",
            );
        }
        let plain = match profile.decrypt(
            &key.key,
            key_usage::AS_REQ_PA_ENC_TIMESTAMP,
            &encrypted.cipher,
        ) {
            Ok(plain) => plain,
            Err(e) => {
                tracing::info!(
                    "krb5: pre-authentication failed for {}: {e}",
                    client.name.join("/")
                );
                return Ok(Err(preauth_failed(codes::STS_KRB_0016)));
            }
        };
        let stamp = match PaEncTsEnc::read(&plain) {
            Ok(stamp) => stamp,
            Err(e) => {
                tracing::debug!("Caught in Kdc::check_timestamp(): {e}");
                return refused(
                    24,
                    codes::STS_KRB_0014,
                    "the decrypted PA-ENC-TS-ENC is not well formed",
                );
            }
        };
        let skew = (self.now() - ms_of(stamp.patimestamp)).abs();
        if skew > self.skew_ms() {
            return refused(
                37,
                codes::STS_KRB_0017,
                &format!("clock skew is {} seconds", rounded_seconds(skew)),
            );
        }
        Ok(Ok(()))
    }

    /// What a password that verified may still be refused over.
    fn after_proof(
        &self,
        request: &KdcReq,
        client: &Principal,
        etype: i64,
        proof: Option<&Proof>,
    ) -> Step<()> {
        if proof.is_some_and(|p| p.pkinit.is_some()) {
            return Ok(());
        }
        if proof.is_some()
            && self.verifies_credentials
            && self
                .database
                .password_reset_required(&client.name.join("/"))
        {
            return self.refuse_as(
                request,
                23,
                codes::STS_KRB_0257,
                "this password has to be changed at the sign-in screen first"
                    .to_string(),
            );
        }
        let used = proof.and_then(|p| p.etype).unwrap_or(etype);
        match self.database.outdated_key(client, used) {
            Some(why) => {
                self.refuse_as(request, 23, why.error_code, why.e_text)
            }
            None => Ok(()),
        }
    }

    /// The policy's three questions: the risk of this sign-in, the roles the
    /// service requires, and a role the person would have to choose.
    async fn allowed(
        &self,
        request: &KdcReq,
        cname: &PrincipalName,
        realm: &str,
        sname: &PrincipalName,
        proof: Option<&Proof>,
    ) -> Step<()> {
        let detail =
            proof.map_or_else(SignInDetail::default, |p| SignInDetail {
                indicators: p.indicators.clone(),
                pkinit: p.pkinit.is_some(),
                hardware: p.pkinit.as_ref().is_some_and(|k| k.hardware),
                method: p.method.clone(),
            });
        if self.realm.own_person(&cname.name, realm) {
            if let Some(why) =
                self.policy.sign_in(&cname.name, realm, &detail).await
            {
                return self.refuse_as(request, 12, why.error_code, why.e_text);
            }
        }
        let username = joined(cname);
        let application = format!("{}@{realm}", joined(sname));
        let application = (!is_tgt(sname)).then_some(application);
        if let Some(application) = &application {
            if let Err(why) = self.policy.may_issue(&RoleQuestion {
                application: application.clone(),
                subject: RoleSubject {
                    name: username.clone(),
                    cross_realm: false,
                    sids: Vec::new(),
                },
                actor: None,
            }) {
                return self.refuse_as(request, 12, codes::STS_KRB_0039, why);
            }
        }
        match self
            .policy
            .role_choice_refusal(&username, application.as_deref())
        {
            Some(why) => {
                self.refuse_as(request, 12, codes::STS_XACML_0332, why)
            }
            None => Ok(()),
        }
    }

    /// `awaitSignOutSecond()`: a ticket's authtime has whole seconds, so one
    /// issued in the second of a sign-out would be refused as from before
    /// it. The rest of that second is waited out.
    async fn await_sign_out_second(&self, client: &Principal) {
        let Some(at) = self.signed_out(&client.name, &client.realm) else {
            return;
        };
        let boundary = sign_out_boundary(at);
        if boundary - self.now() > 1000 {
            tracing::info!(
                "krb5: {}'s sign-out boundary is ahead of this KDC's clock \
                 by more than a second, which only a krb5.clockOffset moved \
                 back since can do. Not waited for; the ticket about to be \
                 issued will be refused KDC_ERR_TGT_REVOKED.",
                client.key()
            );
            return;
        }
        loop {
            let ahead = boundary - self.now();
            if ahead <= 0 {
                return;
            }
            self.pause.pause(ahead.unsigned_abs()).await;
        }
    }

    /// `signedOutAt()`: the sign-out in force of a principal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn signed_out(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<i64> {
        self.find(name, realm)?.sign_out.effective(self.now())
    }

    async fn issue_as(&self, i: AsIssue<'_>) -> Step<Reply> {
        let body = &i.request.req_body;
        let proven = !i.proof.method.is_empty();
        let pkinit = i.proof.pkinit.as_ref();
        let authtime = self.now();
        let cap = authtime + self.lifetime_ms();
        let till = Some(ms_of(body.till))
            .filter(|t| *t > authtime)
            .unwrap_or(cap);
        let not_after = pkinit.and_then(|p| p.not_after);
        let endtime = till.min(cap).min(not_after.unwrap_or(i64::MAX));
        let renew = renew_till(
            &RenewAsk {
                options: &body.kdc_options,
                rtime: body.rtime.map(ms_of),
                till: ms_of(body.till),
                start: authtime,
                endtime,
                inherited: false,
                presented: None,
                not_after,
            },
            self.renew_lifetime_ms(),
        );
        let mut flags = vec![flag::INITIAL];
        if body.kdc_options.contains(&option::FORWARDABLE) {
            if self.delegation.is_protected(&i.client.name, i.realm) {
                tracing::info!(
                    "krb5: {} is protected from delegation, so its TGT is \
                     NOT forwardable however it was asked for",
                    i.client.name.join("/")
                );
            } else {
                flags.push(flag::FORWARDABLE);
            }
        }
        if renew.is_some() {
            flags.push(flag::RENEWABLE);
        }
        if proven {
            flags.push(flag::PRE_AUTHENT);
        }
        if pkinit.is_some_and(|p| p.hardware) {
            flags.push(flag::HW_AUTHENT);
        }
        if self
            .delegation
            .trusted_for_delegation(&i.service.name, i.realm)
        {
            flags.push(flag::OK_AS_DELEGATE);
        }
        super::answers_enc_pa_rep(&mut flags);

        let session_etype =
            self.choose(i.service, &body.etypes).unwrap_or(i.etype);
        let session = self.session_key(session_etype)?;
        let ticket_etype = self
            .supported(i.service)
            .first()
            .copied()
            .unwrap_or(i.etype);
        let service_key = self.key(i.service, ticket_etype)?;
        let kdc_key = match self.signing_key(i.krbtgt)? {
            Some(key) => key,
            None => self.key(i.krbtgt, i.etype)?,
        };
        let mut shape = Shape {
            flags: &flags,
            session: &session,
            crealm: i.realm,
            cname: i.cname,
            transited: None,
            authtime,
            starttime: authtime,
            endtime,
            renew_till: renew,
        }
        .build();
        if let Some(provider) =
            self.preauth.filter(|_| !i.proof.indicators.is_empty())
        {
            shape.extra = provider
                .indicator_data(
                    &i.proof.indicators,
                    &shape,
                    &kdc_key,
                    &service_key,
                )
                .await?;
        }
        if let Some(cas) = pkinit.and_then(|p| p.verified_cas.clone()) {
            shape.extra.push(AuthorizationEntry {
                r#type: ad_type::IF_RELEVANT,
                data: enc_authorization_data(&[cas]),
            });
        }
        let to_tgs = is_tgt(i.sname);
        let mut claims = None;
        let data = if i.include_pac == Some(false) {
            tracing::info!(
                "krb5: the client asked for NO PAC (PA-PAC-REQUEST \
                 include=false), so this ticket carries none."
            );
            Vec::new()
        } else {
            let spn = format!("{}@{}", joined(i.sname), i.realm);
            claims = self.claims_for_ticket(
                &joined(i.cname),
                (!to_tgs).then_some(&spn),
                None,
            );
            wrap_pac_as_authorization_data(&self.mint_pac(
                i.client,
                &PacAsk {
                    claims: claims.as_ref(),
                    authtime,
                    client_realm: i.realm,
                    server_key: &service_key,
                    kdc_key: &kdc_key,
                    service_ticket: (!to_tgs).then_some(&shape),
                    pac_requested: i.include_pac == Some(true),
                },
            )?)
        };
        let ticket = shape.seal(
            &data,
            i.realm,
            i.sname,
            &service_key,
            Some(i.service.kvno),
        )?;
        let long_term = i.fast.is_none() && i.proof.reply_key.is_none();
        let reply_key = match i.proof.reply_key.clone() {
            Some(key) => key,
            None => self.key(i.client, i.proof.etype.unwrap_or(i.etype))?,
        };
        tracing::info!(
            "krb5: issued a TGT for {}@{} to {} using {}, flags [{}], \
             expiring {}",
            joined(i.cname),
            i.realm,
            joined(i.sname),
            etype_name(i.etype),
            ticket_flag_names(&flags).join(", "),
            iso_ms(endtime)
        );
        self.record_ticket(
            "TGT",
            (i.cname, i.realm),
            (i.realm, i.sname),
            i.etype,
            endtime,
            claims.as_ref().map(|c| (c, true)),
        );
        self.records.record(KdcEvent::Authentication {
            presented: format!("{}@{}", joined(i.cname), i.realm),
            method: if proven {
                format!("AS-REQ with {}", i.proof.method)
            } else {
                "AS-REQ without pre-authentication".to_string()
            },
            application: None,
            note: format!(
                "Encryption type {}. The client proved possession of its \
                 long-term key, which is the only credential this service \
                 genuinely checks.{}",
                etype_name(i.etype),
                if i.proof.indicators.is_empty() {
                    String::new()
                } else {
                    format!(
                        " It also proved an authenticator app code, so the \
                         ticket carries the authentication indicator(s) {} \
                         (RFC 8129).",
                        i.proof.indicators.join(", ")
                    )
                }
            ),
        });
        let mut padata = Vec::new();
        if long_term && reply_key.etype != RC4 {
            padata = vec![PaData::new(
                pa::ETYPE_INFO2,
                enc_etype_info2(
                    &self.etype_info2(i.client, &[reply_key.etype])?,
                ),
            )];
        }
        if pkinit.is_some() {
            padata.clone_from(&i.proof.kdc_padata);
        }
        Ok(self
            .finish(Finish {
                msg_type: msg_type::AS_REP,
                request: &i.request.padata,
                bytes: i.bytes,
                nonce: body.nonce,
                shape: &shape.part,
                ticket,
                crealm: i.realm,
                cname: i.cname,
                fast: i.fast,
                reply_key,
                kvno: long_term.then_some(i.client.kvno),
                usage: key_usage::AS_REP_ENCPART,
                padata,
                fast_padata: i.proof.kdc_padata,
            })
            .await?)
    }

    /// `krb5RandomKey()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn session_key(&self, etype: i64) -> Krb5Result<EncryptionKey> {
        let n = Enctype::by_id(etype)?.key_bytes;
        Ok(EncryptionKey::new(etype, self.random.bytes(n)?))
    }

    // ---- Anonymous PKINIT, RFC 8062 --------------------------------------

    /// `answerAnonymousAsReq()`: a TGT for nobody, which here is FAST armor
    /// and buys nothing.
    async fn answer_anonymous(
        &self,
        request: &KdcReq,
        bytes: &[u8],
        fast: Option<&FastState>,
    ) -> Step<Reply> {
        let body = &request.req_body;
        let realm = &body.realm;
        let refuse = |code, text: String| {
            self.refuse_as::<()>(request, code, codes::STS_KRB_0198, text)
        };
        let pkinit = match self.pkinit {
            Some(pkinit) if pkinit.anonymous_enabled() => pkinit,
            _ => {
                return self.refuse_as(
                    request,
                    6,
                    codes::STS_KRB_0198,
                    "anonymous PKINIT is off in this realm \
                     (krb5.anonymousPkinit)"
                        .to_string(),
                )
            }
        };
        if !body.kdc_options.contains(&option::REQUEST_ANONYMOUS) {
            refuse(
                13,
                "the anonymous principal asks with the anonymous KDC option \
                 (RFC 8062 section 4.1)"
                    .to_string(),
            )?;
        }
        let sname = match &body.sname {
            Some(s) if s.name == ["krbtgt", realm] => s,
            _ => {
                return self.refuse_as(
                    request,
                    12,
                    codes::STS_KRB_0198,
                    format!(
                        "an anonymous ticket here is FAST armor, so only \
                         krbtgt/{realm} is issued to the anonymous principal"
                    ),
                )
            }
        };
        let Some(krbtgt) = self.krbtgt(realm) else {
            return self.refuse_as(
                request,
                7,
                codes::STS_KRB_0022,
                "this KDC has no krbtgt principal".to_string(),
            );
        };
        let Some(sent) = PaData::find(&request.padata, pa::PK_AS_REQ) else {
            let offers = pkinit.offers(request, realm).await?;
            return self.refuse_as_by(
                request,
                Refusal {
                    code: 25,
                    error_code: codes::STS_KRB_0013,
                    e_text: "NEEDED_PREAUTH".to_string(),
                    e_data: Some(method_data(&offers)),
                },
            );
        };
        let Some(etype) = body.etypes.iter().copied().find(|id| {
            ANONYMOUS_REPLY_ETYPES.contains(id) && self.mode.permits_etype(*id)
        }) else {
            return self.refuse_as(
                request,
                14,
                codes::STS_KRB_0198,
                "anonymous PKINIT derives an AES reply key, and the request \
                 offers none"
                    .to_string(),
            );
        };
        let proof = match pkinit
            .check(PkinitAsk {
                sent,
                request,
                bytes,
                realm,
                etype,
                anonymous: true,
            })
            .await
        {
            Ok(proof) => proof,
            Err(why) => return self.refuse_as_by(request, why),
        };
        let authtime = self.now();
        let cap = authtime + self.lifetime_ms();
        let endtime = Some(ms_of(body.till))
            .filter(|t| *t > authtime)
            .unwrap_or(cap)
            .min(cap);
        let session_etype = self.choose(&krbtgt, &body.etypes).unwrap_or(etype);
        let (key, exchange) =
            pkinit.anonymous_session(&proof, session_etype).await?;
        let session = EncryptionKey::new(session_etype, key);
        let cname = PrincipalName::new(WELLKNOWN, &["WELLKNOWN", "ANONYMOUS"]);
        let shape = Shape {
            flags: &[
                flag::INITIAL,
                flag::PRE_AUTHENT,
                flag::ANONYMOUS,
                flag::ENC_PA_REP,
            ],
            session: &session,
            crealm: ANONYMOUS_REALM,
            cname: &cname,
            transited: None,
            authtime,
            starttime: authtime,
            endtime,
            renew_till: None,
        }
        .build();
        let ticket_etype =
            self.supported(&krbtgt).first().copied().unwrap_or(etype);
        let ticket = shape.seal(
            &[],
            realm,
            sname,
            &self.key(&krbtgt, ticket_etype)?,
            Some(krbtgt.kvno),
        )?;
        let mut padata = proof.kdc_padata;
        padata.push(exchange);
        self.record_ticket(
            "TGT",
            (&cname, ANONYMOUS_REALM),
            (realm, sname),
            session_etype,
            endtime,
            None,
        );
        tracing::info!(
            "krb5: issued an ANONYMOUS TGT for {realm} by anonymous PKINIT \
             ({}), expiring {}; it is FAST armor and buys nothing",
            proof.method,
            krb_time(endtime).iso()
        );
        Ok(self
            .finish(Finish {
                msg_type: msg_type::AS_REP,
                request: &request.padata,
                bytes,
                nonce: body.nonce,
                shape: &shape.part,
                ticket,
                crealm: ANONYMOUS_REALM,
                cname: &cname,
                fast,
                reply_key: proof.reply_key,
                kvno: None,
                usage: key_usage::AS_REP_ENCPART,
                padata: padata.clone(),
                fast_padata: padata,
            })
            .await?)
    }
}

fn preauth_failed(error_code: ErrorCode) -> Refusal {
    Refusal {
        code: 24,
        error_code,
        e_text: "PREAUTH_FAILED".to_string(),
        e_data: None,
    }
}

/// PA-PAC-REQUEST, the last readable one: asked for, declined or not said.
fn pac_requested(padata: &[PaData]) -> Option<bool> {
    let mut out = None;
    for one in padata.iter().filter(|p| p.r#type == pa::PAC_REQUEST) {
        match read_pa_pac_request(&one.value) {
            Ok(asked) => out = asked.include_pac,
            Err(e) => tracing::info!(
                "krb5: could not read PA-PAC-REQUEST, ignoring it: {e}"
            ),
        }
    }
    out
}

/// The pre-authentication a request carries.
struct Sent<'a> {
    timestamp: Option<&'a PaData>,
    challenge: Option<(&'a PaData, &'a FastState)>,
    otp: Option<(&'a PaData, &'a FastState)>,
    certificate: Option<&'a PaData>,
}

impl Sent<'_> {
    fn password(&self) -> bool {
        self.timestamp.is_some()
            || self.challenge.is_some()
            || self.otp.is_some()
    }

    fn nothing(&self) -> bool {
        !self.password() && self.certificate.is_none()
    }
}

/// An AS-REQ that will be answered with a ticket.
struct AsIssue<'a> {
    request: &'a KdcReq,
    bytes: &'a [u8],
    fast: Option<&'a FastState>,
    client: &'a Principal,
    cname: &'a PrincipalName,
    realm: &'a str,
    service: &'a Principal,
    sname: &'a PrincipalName,
    krbtgt: &'a Principal,
    etype: i64,
    proof: Proof,
    include_pac: Option<bool>,
}
