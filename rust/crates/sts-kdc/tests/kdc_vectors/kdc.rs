// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The exchanges against Node's: the same bytes in, over the same answers
//! from everything the KDC asks, must be the same bytes out, the same
//! questions and the same events. A cipher has a random confounder, so what
//! Node sealed is compared with what this KDC's cipher opens to, under the
//! key and usage Node sealed it with.

use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

use serde_json::{json, Value as Json};
use sts_crypto::signer::InPlace;
use sts_kdc::claims::{ClaimInput, ClaimSpec};
use sts_kdc::delegation::{
    CertificateIdentity, Decision, Delegation, DelegationPolicy, PartyFacts,
    PolicyQuestion, ServiceEntry,
};
use sts_kdc::kdc::events::KdcEvent;
use sts_kdc::kdc::ports::{
    CarriedIndicators, ChallengeProof, Database, FastState, FinishReply,
    KdcFuture, KdcPolicy, KdcRandom, KdcRecords, Opened, OtpProof, PacClaims,
    Pause, Pkinit, PkinitAsk, PkinitProof, Preauth, PreauthFailures, Refusal,
    RoleQuestion, SecondFactor, SignInDetail, TgsArmor, Unusable,
};
use sts_kdc::kdc::ticket::TicketShape;
use sts_kdc::kdc::{
    asked_realm, realm_for, Kdc, MintClient, MintError, MintSpec,
};
use sts_kdc::pac::DelegationSpec;
use sts_kdc::ports::{KdcClock, KdcMode, Secret};
use sts_kdc::preauth::fast::Fast;
use sts_kdc::preauth::pkinit::credential::KdcCertificates;
use sts_kdc::preauth::pkinit::Certificates;
use sts_kdc::preauth::PreauthRealm;
use sts_kdc::principals::{
    long_term_key, KerberosRealm, NameKind, People, Principal, RetainedKeys,
    SignOut,
};
use sts_kdc::trusts::Trusts;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::{
    AuthorizationEntry, EncryptionKey, KdcRep, KdcReq, PaData, PrincipalName,
};
use sts_kerberos::{Krb5Error, Krb5Result};

use super::cards::Cards;
use super::delegation::{shown, Entries};
use super::rules::{principal, records, string, strings, Table};
use super::{bytes, js, list, to_hex, vectors, Tally};

/// The questions whose order is the KDC's own, and compared. The lookups
/// are answered by name instead: Node looks the same principal up again
/// where this KDC still holds it.
const ORDERED: [&str; 16] = [
    "gate",
    "roleChoice",
    "signIn",
    "decide",
    "passwordReset",
    "blocked",
    "failed",
    "succeeded",
    "personClaims",
    "applicationClaims",
    "openTgs",
    "ticketIndicators",
    "outdatedKey",
    "codeHeld",
    "code",
    "claim",
];

/// Everything a row's KDC asks, answered as Node was.
pub struct World<'a> {
    v: &'a Json,
    row: &'a Json,
    entries: Entries<'a>,
    answers: Mutex<HashMap<String, VecDeque<&'a Json>>>,
    draws: Mutex<VecDeque<Vec<u8>>>,
    asked: Mutex<Vec<Json>>,
    events: Mutex<Vec<Json>>,
    /// What was asked that Node never asked.
    unknown: Mutex<Vec<String>>,
}

static NOTHING: Json = Json::Null;

impl<'a> World<'a> {
    fn new(v: &'a Json, row: &'a Json) -> Self {
        let mut answers: HashMap<_, VecDeque<_>> = HashMap::new();
        for one in list(&row["asked"]) {
            let kind = one["kind"].as_str().unwrap();
            let key = if ORDERED.contains(&kind) {
                kind.to_string()
            } else {
                format!("{kind} {}", one["q"].as_str().unwrap())
            };
            answers.entry(key).or_default().push_back(&one["a"]);
        }
        World {
            v,
            row,
            entries: Entries {
                v,
                certificate: None,
            },
            answers: Mutex::new(answers),
            draws: Mutex::new(list(&row["random"]).iter().map(bytes).collect()),
            asked: Mutex::default(),
            events: Mutex::default(),
            unknown: Mutex::default(),
        }
    }

    fn is(&self, key: &str) -> bool {
        self.row[key] == true
    }

    /// The next answer recorded, the last one again after that.
    fn answer(&self, key: &str) -> &'a Json {
        let mut answers = self.answers.lock().unwrap();
        match answers.get_mut(key) {
            Some(left) if left.len() > 1 => left.pop_front().unwrap(),
            Some(left) => left[0],
            None => {
                self.unknown.lock().unwrap().push(key.to_string());
                &NOTHING
            }
        }
    }

    fn look(&self, kind: &str, name: &[String], realm: &str) -> &'a Json {
        self.answer(&format!("{kind} {}@{realm}", name.join("/")))
    }

    pub fn ask(&self, kind: &str, q: Json) -> &'a Json {
        self.asked
            .lock()
            .unwrap()
            .push(json!({ "kind": kind, "q": q }));
        self.answer(kind)
    }

    fn event(&self, event: Json) {
        self.events.lock().unwrap().push(event);
    }

    fn provider_key(&self, etype: i64, label: &str) -> EncryptionKey {
        EncryptionKey::new(
            etype,
            bytes(&self.v["keys"][format!("{label} {etype}")]),
        )
    }
}

fn keys_of(v: &Json) -> impl Iterator<Item = (i64, Secret<Vec<u8>>)> + '_ {
    list(v)
        .iter()
        .map(|pair| (pair[0].as_i64().unwrap(), Secret(bytes(&pair[1]))))
}

fn full_principal(v: &Json) -> Option<Principal> {
    v.as_object()?;
    let mut out = principal(v);
    let pac = &v["pac"];
    out.requires_pre_auth = v["requiresPreAuth"] == true;
    out.revoked = v["revoked"] == true;
    out.password_expired = v["passwordExpired"] == true;
    out.keys = keys_of(&v["storedKeys"]).collect();
    out.retained = list(&v["retained"])
        .iter()
        .map(|one| RetainedKeys {
            kvno: one["kvno"].as_i64().unwrap(),
            expires_at: one["expiresAt"].as_i64().unwrap(),
            keys: keys_of(&one["keys"]).collect(),
        })
        .collect();
    out.sign_out = SignOut {
        signed_out_at: v["signOut"]["at"].as_i64(),
        horizon: v["signOut"]["horizon"].as_i64(),
        cleared_at: v["signOut"]["cleared"].as_i64(),
    };
    out.pac.primary_group_rid = pac["primaryGroupRid"].as_u64().unwrap() as u32;
    out.pac.groups = list(&pac["groups"])
        .iter()
        .map(|g| g.as_u64().unwrap() as u32)
        .collect();
    out.pac.user_account_control =
        pac["userAccountControl"].as_u64().unwrap() as u32;
    out.pac.extra_sids = strings(&pac["extraSids"]);
    out.pac.full_name = pac["fullName"].as_str().map(str::to_string);
    out.pac.password_must_change = pac["passwordMustChange"].as_i64();
    Some(out)
}

fn unusable(v: &Json) -> Option<Unusable> {
    v.as_object()?;
    let code = v["errorCode"].as_str().unwrap();
    Some(Unusable {
        error_code: sts_core::errors::known(code).unwrap(),
        e_text: string(&v["eText"]),
    })
}

/// String-to-key once per key, or this file would run for an hour.
static DERIVED: LazyLock<Mutex<HashMap<String, Vec<u8>>>> =
    LazyLock::new(Mutex::default);

impl Database for World<'_> {
    fn find(&self, name: &[String], realm: &str) -> Option<Principal> {
        full_principal(self.look("find", name, realm))
    }
    fn lookup_user(
        &self,
        name: &[String],
        realm: &str,
    ) -> Result<Option<Principal>, Unusable> {
        let got = self.look("lookup", name, realm);
        match unusable(&got["refusal"]) {
            Some(why) => Err(why),
            None => Ok(full_principal(&got["principal"])),
        }
    }
    fn find_or_create_service(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        full_principal(self.look("findOrCreateService", name, realm))
    }
    fn certificate_person(
        &self,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        full_principal(self.look("certificatePerson", name, realm))
    }
    fn person_disabled(&self, name: &[String], realm: &str) -> bool {
        self.look("personDisabled", name, realm) == true
    }
    fn second_factor(&self, name: &[String], realm: &str) -> SecondFactor {
        let got = self.look("secondFactor", name, realm);
        SecondFactor {
            needed: got["needed"] == true,
            holds: got["holds"] == true,
            by_user: got["byUser"] == true,
            totp: got["totp"] == true,
        }
    }
    fn outdated_key(&self, client: &Principal, etype: i64) -> Option<Unusable> {
        unusable(self.ask(
            "outdatedKey",
            json!({ "client": client.key(), "etype": etype }),
        ))
    }
    fn password_reset_required(&self, username: &str) -> bool {
        self.ask("passwordReset", json!(username)) == true
    }
    fn long_term_key(
        &self,
        principal: &Principal,
        etype: i64,
        mode: &dyn KdcMode,
    ) -> Krb5Result<Vec<u8>> {
        let Some(Secret(password)) = &principal.password else {
            return long_term_key(principal, etype, mode);
        };
        let label = format!("{password}|{}|{etype}", principal.salt);
        if mode.permits_etype(etype) {
            if let Some(key) = DERIVED.lock().unwrap().get(&label) {
                return Ok(key.clone());
            }
        }
        let key = long_term_key(principal, etype, mode)?;
        DERIVED.lock().unwrap().insert(label, key.clone());
        Ok(key)
    }
}

impl People for World<'_> {
    fn named(
        &self,
        _kind: NameKind,
        _value: &str,
    ) -> Result<Option<Vec<String>>, String> {
        Ok(None)
    }
}

impl DelegationPolicy for World<'_> {
    fn service(&self, principal: &str) -> Result<Option<ServiceEntry>, String> {
        self.entries.service(principal)
    }
    fn application(&self, identifier: &str) -> Option<ServiceEntry> {
        self.entries.application(identifier)
    }
    fn party_facts(&self, name: &str) -> PartyFacts {
        self.entries.party_facts(name)
    }
    fn subject_protected(&self, name: &str) -> bool {
        strings(&self.v["guarded"]).iter().any(|one| one == name)
    }
    fn decide(&self, question: &PolicyQuestion) -> Decision {
        let got = self.ask("decide", shown(question));
        let text = |k: &str| got[k].as_str().unwrap_or("").to_string();
        Decision {
            allowed: got["allowed"] == true,
            refusal: text("refusal"),
            why: text("why"),
            authorized_by: text("authorizedBy"),
        }
    }
    fn certificate(&self, der: &[u8]) -> Option<CertificateIdentity> {
        Some(CertificateIdentity {
            accepted: der[0] == 48,
            kind: "person".to_string(),
            username: String::from_utf8(der[1..].to_vec()).unwrap(),
            realm: String::new(),
            why: "it is odd".to_string(),
        })
    }
}

impl KdcPolicy for World<'_> {
    fn may_issue(&self, q: &RoleQuestion) -> Result<(), String> {
        let got = self.ask(
            "gate",
            json!({ "application": q.application, "name": q.subject.name,
                    "crossRealm": q.subject.cross_realm,
                    "sids": q.subject.sids, "actor": q.actor }),
        );
        if got["allowed"] == true {
            return Ok(());
        }
        Err(string(&got["why"]))
    }
    fn role_choice_refusal(
        &self,
        username: &str,
        application: Option<&str>,
    ) -> Option<String> {
        let got = self.ask(
            "roleChoice",
            json!({ "username": username, "application": application }),
        );
        got["why"].as_str().map(str::to_string)
    }
    fn sign_in<'a>(
        &'a self,
        name: &'a [String],
        realm: &'a str,
        d: &'a SignInDetail,
    ) -> KdcFuture<'a, Option<Unusable>> {
        let got = self.ask(
            "signIn",
            json!({ "name": format!("{}@{realm}", name.join("/")),
                    "detail": { "indicators": d.indicators,
                        "pkinit": d.pkinit, "hardware": d.hardware,
                        "method": d.method } }),
        );
        Box::pin(async move { unusable(got) })
    }
}

impl PreauthFailures for World<'_> {
    fn blocked<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, bool> {
        let got = self.ask("blocked", json!(principal)) == true;
        Box::pin(async move { got })
    }
    fn failed<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, ()> {
        self.ask("failed", json!(principal));
        Box::pin(async {})
    }
    fn succeeded<'a>(&'a self, principal: &'a str) -> KdcFuture<'a, ()> {
        self.ask("succeeded", json!(principal));
        Box::pin(async {})
    }
}

fn claim_specs(v: &Json) -> Vec<ClaimSpec> {
    let value = |v: &Json| match v {
        Json::Bool(b) => ClaimInput::Bool(*b),
        v => ClaimInput::Text(string(v)),
    };
    list(v)
        .iter()
        .map(|c| ClaimSpec {
            id: string(&c["id"]),
            r#type: match c["type"].as_str().unwrap() {
                "int64" => 1,
                "uint64" => 2,
                "string" => 3,
                _ => 6,
            },
            values: list(&c["values"]).iter().map(value).collect(),
        })
        .collect()
}

impl PacClaims for World<'_> {
    fn person(&self, username: &str) -> Result<Vec<ClaimSpec>, String> {
        if self.is("claimsBroken") {
            return Err("the claims are away".to_string());
        }
        Ok(claim_specs(self.ask("personClaims", json!(username))))
    }
    fn application(
        &self,
        spn: &str,
        username: &str,
    ) -> Result<Vec<ClaimSpec>, String> {
        Ok(claim_specs(self.ask(
            "applicationClaims",
            json!({ "spn": spn, "username": username }),
        )))
    }
}

impl KdcRecords for World<'_> {
    fn record(&self, event: KdcEvent) {
        self.event(match event {
            KdcEvent::RefusedAuthentication {
                presented,
                error,
                error_code,
            } => json!({ "refused": presented, "error": error,
                         "code": error_code.as_str() }),
            KdcEvent::Ticket(ticket) => {
                let mut out = js(&ticket);
                out["ticket"] = json!(ticket.kind);
                out
            }
            KdcEvent::Authentication {
                presented,
                method,
                application,
                note,
            } => json!({ "authenticated": presented, "method": method,
                         "application": application, "note": note }),
            KdcEvent::Delegation(record) => {
                json!({ "delegation": js(&record) })
            }
            KdcEvent::ServiceSeen {
                application,
                spn,
                user,
            } => json!({ "seen": application, "user": user, "spn": spn }),
            KdcEvent::Activity { username } => json!({ "activity": username }),
            KdcEvent::SidFiltered { partner, filtered } => {
                json!({ "filtered": filtered.summary(&partner) })
            }
        });
    }
}

impl KdcRandom for World<'_> {
    fn bytes(&self, n: usize) -> Krb5Result<Vec<u8>> {
        match self.draws.lock().unwrap().pop_front() {
            Some(draw) if draw.len() == n => Ok(draw),
            other => Err(Krb5Error::new(format!(
                "drew {n} bytes where Node drew {:?}",
                other.map(|d| d.len())
            ))),
        }
    }
}

impl KdcClock for World<'_> {
    fn now_ms(&self) -> i64 {
        self.row["now"].as_i64().unwrap()
    }
}

impl Pause for World<'_> {
    fn pause(&self, _ms: u64) -> KdcFuture<'_, ()> {
        Box::pin(async {})
    }
}

impl KdcMode for World<'_> {
    fn seeds_demo_data(&self) -> bool {
        true
    }
    fn auto_creates(&self) -> bool {
        true
    }
    fn invents_claim_values(&self) -> bool {
        !self.is("product")
    }
    fn requires_sid_filtering_on_trusts(&self) -> bool {
        self.is("product")
    }
    fn permits_etype(&self, etype: i64) -> bool {
        !(self.is("product") && etype == 23)
    }
    fn allows_legacy_hashes(&self) -> bool {
        self.is("legacy")
    }
    fn clock_offset_seconds(&self) -> f64 {
        self.row["offset"].as_f64().unwrap()
    }
}

// ---- The two providers the tool's own do the same as ---------------------

fn pa(r#type: i64, value: impl Into<Vec<u8>>) -> PaData {
    PaData::new(r#type, value.into())
}

fn said(sent: &PaData) -> String {
    String::from_utf8(sent.value.clone()).unwrap()
}

fn refused(code: i64, e_text: String) -> Refusal {
    Refusal {
        code,
        error_code: sts_core::errors::codes::STS_KRB_0016,
        e_text,
        e_data: None,
    }
}

impl World<'_> {
    fn open(&self, armored: &PaData) -> Result<Opened, Refusal> {
        if armored.value.first().is_none_or(|first| *first == 0) {
            return Err(refused(24, "the armor does not open".to_string()));
        }
        let inner = KdcReq::read(&armored.value).map_err(|e| {
            refused(60, format!("the armor holds {}", e.message()))
        })?;
        Ok(Opened {
            fast: FastState {
                armor_key: self.provider_key(18, "armor"),
                nonce: inner.req_body.nonce,
                realm: inner.req_body.realm.clone(),
                fast_options: Vec::new(),
                cookie: None,
                armor_client: String::new(),
            },
            padata: inner.padata,
            req_body: inner.req_body,
        })
    }
}

impl Preauth for World<'_> {
    fn open_as<'a>(
        &'a self,
        _request: &'a KdcReq,
        _bytes: &'a [u8],
        armored: &'a PaData,
    ) -> KdcFuture<'a, Result<Opened, Refusal>> {
        Box::pin(async move { self.open(armored) })
    }
    fn open_tgs<'a>(
        &'a self,
        armored: &'a PaData,
        armor: TgsArmor<'a>,
    ) -> KdcFuture<'a, Result<Opened, Refusal>> {
        let shown = |k: &EncryptionKey| {
            let key = to_hex(&k.key);
            json!({ "etype": k.etype, "key": key })
        };
        self.ask(
            "openTgs",
            json!({ "apReq": to_hex(armor.ap_req),
                    "key": shown(armor.ticket_key),
                    "subkey": armor.subkey.map(shown),
                    "realm": armor.realm, "client": armor.client }),
        );
        Box::pin(async move { self.open(armored) })
    }
    fn offers<'a>(
        &'a self,
        client: &'a Principal,
        _fast: &'a FastState,
        otp: bool,
    ) -> KdcFuture<'a, Krb5Result<Vec<PaData>>> {
        let mut out = vec![pa(136, "fast")];
        if otp {
            out.push(pa(141, client.name.join("/")));
        }
        Box::pin(async move { Ok(out) })
    }
    fn advertisement(&self) -> PaData {
        pa(136, "")
    }
    fn check_otp<'a>(
        &'a self,
        _client: &'a Principal,
        etype: i64,
        sent: &'a PaData,
        _fast: &'a FastState,
    ) -> KdcFuture<'a, Result<OtpProof, Refusal>> {
        Box::pin(async move {
            match said(sent).as_str() {
                "good" => Ok(OtpProof {
                    reply_key: self.provider_key(etype, "otp"),
                    indicators: vec!["otp".into(), "x".into()],
                }),
                word => Err(refused(
                    if word == "late" { 37 } else { 24 },
                    format!("the code is {word}"),
                )),
            }
        })
    }
    fn check_challenge<'a>(
        &'a self,
        _client: &'a Principal,
        _etype: i64,
        sent: &'a PaData,
        _fast: &'a FastState,
    ) -> KdcFuture<'a, Result<ChallengeProof, Refusal>> {
        Box::pin(async move {
            match said(sent).as_str() {
                "good" => Ok(ChallengeProof {
                    etype: 17,
                    kdc_padata: vec![pa(138, "kdc")],
                }),
                word => Err(refused(
                    if word == "late" { 37 } else { 24 },
                    format!("the challenge is {word}"),
                )),
            }
        })
    }
    fn wrap_error<'a>(
        &'a self,
        reply: &'a [u8],
        _fast: &'a FastState,
    ) -> KdcFuture<'a, Krb5Result<Vec<u8>>> {
        Box::pin(async move {
            if self.is("wrapFails") {
                return Err(Krb5Error::new("no armor left"));
            }
            Ok([b"armored:", reply].concat())
        })
    }
    fn finish<'a>(
        &'a self,
        r: FinishReply<'a>,
    ) -> KdcFuture<'a, Krb5Result<(Vec<PaData>, EncryptionKey)>> {
        let mut padata = vec![pa(
            136,
            format!(
                "{}|{}|{}",
                r.crealm,
                r.cname.name.join("/"),
                r.ticket.realm
            ),
        )];
        padata.extend(r.padata);
        let key = r.reply_key.key.iter().map(|b| b ^ 0x5a).collect();
        let key = EncryptionKey::new(r.reply_key.etype, key);
        Box::pin(async move { Ok((padata, key)) })
    }
    fn outer_client(
        &self,
        _fast: &FastState,
        crealm: &str,
        cname: &PrincipalName,
    ) -> (String, PrincipalName) {
        let mut name = vec!["hidden".to_string()];
        name.extend(cname.name.iter().cloned());
        (
            format!("HIDDEN.{crealm}"),
            PrincipalName { r#type: 11, name },
        )
    }
    fn ticket_indicators<'a>(
        &'a self,
        carried: &'a [AuthorizationEntry],
        key: &'a EncryptionKey,
    ) -> KdcFuture<'a, Krb5Result<CarriedIndicators>> {
        self.ask(
            "ticketIndicators",
            json!({ "entries": carried.len(),
                    "key": { "etype": key.etype, "key": to_hex(&key.key) } }),
        );
        Box::pin(async move {
            Ok(CarriedIndicators {
                indicators: strings(&self.row["indicators"]),
                problem: self.row["indicatorProblem"]
                    .as_str()
                    .filter(|why| !why.is_empty())
                    .map(str::to_string),
            })
        })
    }
    fn indicator_data<'a>(
        &'a self,
        indicators: &'a [String],
        ticket: &'a TicketShape,
        kdc_key: &'a EncryptionKey,
        service_key: &'a EncryptionKey,
    ) -> KdcFuture<'a, Krb5Result<Vec<AuthorizationEntry>>> {
        Box::pin(async move {
            Ok(vec![AuthorizationEntry {
                r#type: 97,
                data: [
                    indicators.join(",").into_bytes(),
                    kdc_key.key.to_vec(),
                    service_key.key.to_vec(),
                    ticket.encode(&[])?,
                ]
                .concat(),
            }])
        })
    }
}

impl Pkinit for World<'_> {
    fn enabled(&self) -> bool {
        true
    }
    fn anonymous_enabled(&self) -> bool {
        self.is("anonymous")
    }
    fn offers<'a>(
        &'a self,
        _request: &'a KdcReq,
        realm: &'a str,
    ) -> KdcFuture<'a, Krb5Result<Vec<PaData>>> {
        Box::pin(async move { Ok(vec![pa(16, realm)]) })
    }
    fn check<'a>(
        &'a self,
        ask: PkinitAsk<'a>,
    ) -> KdcFuture<'a, Result<PkinitProof, Refusal>> {
        Box::pin(async move {
            let word = said(ask.sent);
            if !word.starts_with("good") {
                return Err(Refusal {
                    e_data: (word == "bad").then(|| b"td".to_vec()),
                    ..refused(65, format!("the certificate is {word}"))
                });
            }
            let card = word == "good card";
            Ok(PkinitProof {
                method: format!(
                    "a certificate{}",
                    if ask.anonymous { " of nobody" } else { "" }
                ),
                indicators: if word == "good" {
                    Vec::new()
                } else {
                    vec!["pkinit".to_string()]
                },
                reply_key: self.provider_key(ask.etype, "dh"),
                kdc_padata: vec![pa(17, "kdc")],
                hardware: card,
                not_after: (word == "good short")
                    .then_some(1_772_600_767_000 + 60_000),
                verified_cas: card.then(|| AuthorizationEntry {
                    r#type: 9,
                    data: b"cas".to_vec(),
                }),
            })
        })
    }
    fn anonymous_session<'a>(
        &'a self,
        _proof: &'a PkinitProof,
        etype: i64,
    ) -> KdcFuture<'a, Krb5Result<(Vec<u8>, PaData)>> {
        Box::pin(async move {
            Ok((self.provider_key(etype, "kx").key.to_vec(), pa(147, "kx")))
        })
    }
}

// ---- The comparison -------------------------------------------------------

/// The realm the rows were made in.
fn kerberos_realm(v: &Json) -> KerberosRealm {
    KerberosRealm {
        id: string(&v["realm"]["id"]),
        is_default: true,
        active: true,
        realm: string(&v["realm"]["realm"]),
        domain: string(&v["realm"]["domain"]),
        seeds_demo: true,
        etypes: list(&v["configured"])
            .iter()
            .map(|e| e.as_i64().unwrap())
            .collect(),
        kvno: 3,
        domain_sid: string(&v["realm"]["domainSid"]),
        service_domains: strings(&v["realm"]["serviceDomains"]),
    }
}

/// A row's own settings over what all of them share.
fn settings_of(v: &Json, row: &Json) -> Table {
    let mut all = v["settings"].clone();
    for (key, value) in row["settings"].as_object().unwrap() {
        all[key] = value.clone();
    }
    Table(all)
}

pub struct Seen {
    asked: Json,
    events: Json,
    unknown: Vec<String>,
    undrawn: usize,
}

/// Runs one KDC over a row's world.
pub fn over<T>(
    v: &Json,
    row: &Json,
    run: impl FnOnce(&Kdc<'_>, &World<'_>) -> T,
) -> (T, Seen) {
    let world = World::new(v, row);
    let realm = kerberos_realm(v);
    let settings = settings_of(v, row);
    let stored = records(&row["trusts"]);
    let trusts = Trusts::read(&realm.id, &stored, &settings, &world);
    let fast = Fast {
        realm: PreauthRealm {
            realm: &realm,
            settings: &settings,
            mode: &world,
            clock: &world,
            random: &world,
            database: &world,
            claims: &world,
            threads: &InPlace,
            krbtgt_unavailable: "",
        },
        codes: &world,
    };
    let preauth: Option<&dyn Preauth> = if world.is("realFast") {
        Some(&fast)
    } else if world.is("fast") {
        Some(&world)
    } else {
        None
    };
    let cards = Cards::of(&row["pkinitSaid"], &v["primes"]);
    let held = KdcCertificates::default();
    let certificates = Certificates {
        realm: fast.realm,
        trust: &cards,
        keys: &cards,
        authority: &cards,
        held: &held,
        slot: "test",
    };
    let pkinit: Option<&dyn Pkinit> = if world.is("realPkinit") {
        Some(&certificates)
    } else if world.is("pkinit") {
        Some(&world)
    } else {
        None
    };
    let kdc = Kdc {
        realm: &realm,
        default_realm: &realm.realm,
        own_domain: &realm.domain,
        settings: &settings,
        mode: &world,
        verifies_credentials: world.is("product"),
        password_alone: !world.is("product"),
        legacy_hashes: world.is("legacy"),
        clock: &world,
        random: &world,
        pause: &world,
        trusts: &trusts,
        delegation: Delegation {
            policy: &world,
            trusts: &trusts,
            our_realm: &realm.realm,
        },
        database: &world,
        people: &world,
        policy: &world,
        failures: &world,
        claims: &world,
        records: &world,
        preauth,
        pkinit,
    };
    let got = run(&kdc, &world);
    if world.is("realPkinit") {
        assert_eq!(cards.seen(), row["pkinitSaid"]["asked"]);
    }
    let seen = Seen {
        asked: Json::Array(world.asked.into_inner().unwrap()),
        events: Json::Array(world.events.into_inner().unwrap()),
        unknown: world.unknown.into_inner().unwrap(),
        undrawn: world.draws.into_inner().unwrap().len(),
    };
    (got, seen)
}

pub fn compare(t: &mut Tally, row: &Json, seen: Seen) {
    let name = row["name"].as_str().unwrap();
    let ordered: Vec<Json> = list(&row["asked"])
        .iter()
        .filter(|one| ORDERED.contains(&one["kind"].as_str().unwrap()))
        .map(|one| json!({ "kind": one["kind"], "q": one["q"] }))
        .collect();
    t.check(
        &format!("{name}: asked"),
        super::plain(seen.asked),
        &json!(ordered),
    );
    t.check(
        &format!("{name}: events"),
        super::plain(seen.events),
        &row["events"],
    );
    t.check(
        &format!("{name}: asked and never recorded, or not drawn"),
        super::plain(json!([seen.unknown, seen.undrawn])),
        &json!([[], 0]),
    );
}

/// A reply with its two ciphers opened under Node's keys and blanked.
fn opened(reply: &[u8], sealed: &Json) -> Result<Json, String> {
    let said = |e: Krb5Error| e.to_string();
    let mut rep = KdcRep::read(reply).map_err(said)?;
    let sealed = list(sealed);
    let mut plain = Vec::new();
    let parts = [&mut rep.ticket.enc_part, &mut rep.enc_part];
    for (part, node) in parts.into_iter().zip(&sealed[sealed.len() - 2..]) {
        let open = Enctype::by_id(part.etype).and_then(|e| {
            e.decrypt(
                &bytes(&node["key"]),
                node["usage"].as_u64().unwrap() as u32,
                &part.cipher,
            )
        });
        plain.push(match open {
            Ok(got) => to_hex(&got),
            Err(e) => format!("does not open: {e}"),
        });
        part.cipher = vec![0; part.cipher.len()];
    }
    rep.ticket.raw = None;
    Ok(json!({ "outer": to_hex(&rep.encode()), "plain": plain }))
}

pub fn is_reply(reply: &[u8]) -> bool {
    matches!(reply.first(), Some(0x6b | 0x6d))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_answered_as_node_answers_it() {
    let Some(v) = vectors("kdc") else { return };
    let mut t = Tally::default();
    let handle = tokio::runtime::Handle::current();
    for row in list(&v["rows"]) {
        let name = row["name"].as_str().unwrap();
        let request = bytes(&row["request"]);
        let (reply, seen) = over(&v, row, |kdc, _| {
            tokio::task::block_in_place(|| {
                handle.block_on(movable(
                    kdc.handle_message(&request, row["pinned"] == true),
                ))
            })
        });
        let node = bytes(&row["reply"]);
        if is_reply(&node) && is_reply(&reply.bytes) {
            let theirs = opened(&node, &row["sealed"]).unwrap();
            let ours = opened(&reply.bytes, &row["sealed"]);
            t.check(name, ours.unwrap_or_else(|e| json!(e)), &theirs);
        } else {
            t.check(
                name,
                json!([
                    String::from_utf8_lossy(&reply.bytes),
                    to_hex(&reply.bytes)
                ]),
                &json!([String::from_utf8_lossy(&node), row["reply"]]),
            );
        }
        t.check(
            &format!("{name}: refusal"),
            match &reply.refusal {
                Some(r) => json!({ "code": r.code.as_str(),
                    "krbError": r.krb_error, "actor": r.actor,
                    "target": r.target }),
                None => Json::Null,
            },
            &row["refusal"],
        );
        compare(&mut t, row, seen);
    }
    t.finish("KDC exchanges");
}

/// The exchange may be moved between a server's threads.
pub fn movable<F: std::future::Future + Send>(f: F) -> F {
    f
}

#[test]
fn a_ticket_is_minted_as_node_does() {
    let Some(v) = vectors("kdc") else { return };
    let mut t = Tally::default();
    for row in list(&v["minted"]) {
        let name = row["name"].as_str().unwrap();
        let s = &row["spec"];
        let ours = v["realm"]["realm"].as_str().unwrap();
        let client = if s["client"].is_null() {
            vec!["alice".to_string()]
        } else {
            strings(&s["client"])
        };
        let spec = MintSpec {
            client: MintClient {
                name: client,
                realm: s["realm"].as_str().unwrap_or(ours).to_string(),
            },
            service: strings(&s["service"]),
            etypes: s["etypes"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| e.as_i64().unwrap())
                .collect(),
            forwardable: s["forwardable"] == true,
            forwarded: s["forwarded"] == true,
            lifetime_seconds: s["lifetime"].as_f64(),
            authtime: s["authtime"].as_i64(),
            carried_pac: s["pac"].as_str().map(|_| bytes(&s["pac"])),
            delegation: s["delegation"].as_object().map(|d| DelegationSpec {
                s4u2proxy_target: d["s4u2proxyTarget"].as_str().map(Into::into),
                transited_services: strings(&d["transitedServices"])
                    .iter()
                    .map(|one| Some(one.as_str().into()))
                    .collect(),
            }),
        };
        let (got, seen) = over(&v, row, |kdc, _| kdc.mint_ticket(&spec));
        let got = match got {
            Ok(m) => {
                let mut ticket = m.ticket;
                let node = &list(&row["sealed"])[0];
                let plain = Enctype::by_id(ticket.enc_part.etype)
                    .and_then(|e| {
                        e.decrypt(
                            &bytes(&node["key"]),
                            node["usage"].as_u64().unwrap() as u32,
                            &ticket.enc_part.cipher,
                        )
                    })
                    .unwrap();
                t.check(
                    &format!("{name}: ticket"),
                    json!(to_hex(&plain)),
                    &node["plain"],
                );
                ticket.enc_part.cipher = vec![0; ticket.enc_part.cipher.len()];
                json!({ "ticket": to_hex(&ticket.encode()),
                    "session": { "etype": m.session_key.etype,
                                 "key": to_hex(&m.session_key.key) },
                    "flags": m.flags, "authtime": m.authtime,
                    "starttime": m.starttime, "endtime": m.endtime,
                    "crealm": m.crealm, "cname": js(&m.cname) })
            }
            Err(MintError::Refused { code, reason }) => {
                json!({ "code": code.as_str(), "reason": reason })
            }
            Err(MintError::Fault(e)) => json!({ "fault": e.message() }),
        };
        let mut node = row["got"].clone();
        if let Some(ticket) = node["ticket"].as_str().map(str::to_string) {
            let sealed = bytes(&json!(ticket));
            let mut read =
                sts_kerberos::messages::Ticket::read(&sealed).unwrap();
            read.enc_part.cipher = vec![0; read.enc_part.cipher.len()];
            read.raw = None;
            node["ticket"] = json!(to_hex(&read.encode()));
        }
        t.check(name, super::plain(got), &node);
        compare(&mut t, row, seen);
    }
    t.finish("minted tickets");
}

#[test]
fn a_message_goes_to_the_realm_it_names() {
    let Some(v) = vectors("kdc") else { return };
    let own = kerberos_realm(&v);
    let other = |id: &str, realm: &str, active| KerberosRealm {
        id: id.to_string(),
        is_default: false,
        active,
        realm: realm.to_string(),
        ..own.clone()
    };
    let realms = [
        other("off", "OFF.EXAMPLE", false),
        other("a", "TWICE.EXAMPLE", true),
        other("b", "TWICE.EXAMPLE", true),
        other("thief", &own.realm, true),
        own.clone(),
    ];
    let whose = |asked: &str| realm_for(asked, &realms).map(|r| r.id.as_str());
    assert_eq!(whose(&own.realm), Some("default"));
    assert_eq!(whose("PARTNER.COM"), Some("default"));
    assert_eq!(whose("TWICE.EXAMPLE"), Some("a"));
    assert_eq!(whose("OFF.EXAMPLE"), None);
    assert_eq!(whose(""), None);

    let asked = |name: &str| {
        let row = list(&v["rows"]).iter().find(|r| r["name"] == name);
        asked_realm(&bytes(&row.unwrap()["request"]))
    };
    assert_eq!(asked("AS: another realm").as_deref(), Some("ELSEWHERE"));
    // The armored body's realm may say anything; the TGT's is believed.
    assert_eq!(
        asked("armored TGS: a realm hidden outside"),
        Some(own.realm.clone())
    );
    assert_eq!(asked("no request: an AP-REQ"), None);
    assert_eq!(asked("no request: nothing"), None);
}
