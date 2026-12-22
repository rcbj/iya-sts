// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The acceptor and SPNEGO over HTTP against Node:
//! `kdc-acceptor-node.json`, which `tests/tools/kdc-acceptor-vectors.js`
//! writes from `kerberos/krb5_service.js` and `kerberos/spnego_exchange.js`
//! through `tests/tools/crypto-vectors.js`.
//!
//! An AP-REP has a random confounder, so it is compared opened. The
//! directory is `STS_CRYPTO_VECTORS`, never committed; unset, these tests
//! say so and pass.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_kdc::acceptor::{
    Acceptor, AcceptorAccount, AcceptorRecords, Answer, Asked, Outcome,
    Presented, ReplayCache, Router, Seen, ServiceTicket,
};
use sts_kdc::kdc::ports::{
    Database, KdcFuture, KdcRandom, SecondFactor, Unusable,
};
use sts_kdc::negotiate::{
    self, Accepts, Door, Names, Negotiator, Pending, PendingStore,
};
use sts_kdc::ports::{KdcClock, KdcMode, KdcSettings, Secret};
use sts_kdc::principals::{long_term_key, Principal, RetainedKeys};
use sts_kerberos::crypto::{key_usage, Enctype};
use sts_kerberos::gss::decode_initial_context_token;
use sts_kerberos::messages::{ApRep, EncryptionKey};
use sts_kerberos::primitives::{from_hex, to_hex};
use sts_kerberos::spnego::{decode_negotiation_token, NegotiationToken};
use sts_kerberos::{Krb5Error, Krb5Result};

fn vectors(section: &str) -> Option<Vec<Json>> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: {section} not compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join("kdc-acceptor-node.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("{} is not there: {section} not compared", path.display());
        return None;
    };
    let mut all: Json = serde_json::from_str(&text).unwrap();
    Some(serde_json::from_value(all[section].take()).unwrap())
}

fn bytes(v: &Json) -> Vec<u8> {
    from_hex(v.as_str().unwrap()).unwrap()
}

fn text(v: &Json) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn strings(v: &Json) -> Vec<String> {
    v.as_array().unwrap().iter().map(text).collect()
}

/// Every row is looked at before the test fails.
fn compared(section: &str, rows: Vec<(String, Json, Json)>) {
    assert!(!rows.is_empty(), "{section}: nothing was compared");
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(_, rust, node)| rust != node)
        .map(|(name, rust, node)| {
            let differing: Vec<String> = node
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(k, v)| rust[k.as_str()] != **v)
                .map(|(k, v)| format!("{k}: rust {} node {v}", rust[k]))
                .collect();
            format!("{name}\n  {}", differing.join("\n  "))
        })
        .collect();
    println!("{section}: {} compared", rows.len());
    assert!(
        wrong.is_empty(),
        "{section}: {} of {} disagree:\n{}",
        wrong.len(),
        rows.len(),
        wrong[..wrong.len().min(6)].join("\n")
    );
}

/// The service a row was made over, and what it was asked.
struct World {
    w: Json,
    random: Mutex<VecDeque<Vec<u8>>>,
    replays: Mutex<Vec<(String, i64)>>,
    pending: Mutex<Vec<(String, Pending)>>,
    claimed: Mutex<Vec<Json>>,
    accepted: Mutex<Vec<ServiceTicket>>,
}

impl World {
    fn of(row: &Json) -> World {
        let random = row["asked"]["random"].as_array().unwrap();
        let seen = row["world"]["seen"].as_array();
        World {
            w: row["world"].clone(),
            random: Mutex::new(random.iter().map(bytes).collect()),
            replays: Mutex::new(
                seen.into_iter()
                    .flatten()
                    .map(|one| (text(&one[0]), one[1].as_i64().unwrap()))
                    .collect(),
            ),
            pending: Mutex::new(
                serde_json::from_value(row["before"].clone())
                    .unwrap_or_default(),
            ),
            claimed: Mutex::default(),
            accepted: Mutex::default(),
        }
    }

    fn claims(&self) -> Json {
        json!(*self.claimed.lock().unwrap())
    }

    async fn accept(
        &self,
        token: &[u8],
        asked: &Asked<'_>,
    ) -> Krb5Result<Outcome> {
        let account = AcceptorAccount {
            spn: text(&self.w["spn"]),
            available: self.w["reason"] == "",
            reason: text(&self.w["reason"]),
        };
        let acceptor = Acceptor {
            id: self.w["id"].as_str().unwrap(),
            realm: self.w["realm"].as_str().unwrap(),
            serves: &strings(&self.w["serves"]),
            service_domains: &strings(&self.w["domains"]),
            account: &account,
            settings: self,
            mode: self,
            clock: self,
            random: self,
            database: self,
            router: self,
            replays: self,
            claims: self,
            records: self,
        };
        acceptor.accept(token, asked).await
    }
}

impl KdcSettings for World {
    fn number(&self, key: &str) -> f64 {
        let name = match key {
            "krb5.clockSkew" => "skew",
            "krb5.serviceMaxTokenBytes" => "maxToken",
            "krb5.replayCacheMaxEntries" => "maxReplays",
            "krb5.spnegoPendingTtlSeconds" => "pendingTtl",
            "krb5.spnegoMaxPending" => "maxPending",
            other => panic!("nobody set {other}"),
        };
        self.w[name].as_f64().unwrap()
    }
    fn flag(&self, key: &str) -> bool {
        panic!("nobody set {key}")
    }
    fn text(&self, key: &str) -> String {
        panic!("nobody set {key}")
    }
    fn list(&self, key: &str) -> Vec<String> {
        panic!("nobody set {key}")
    }
}

impl KdcMode for World {
    fn seeds_demo_data(&self) -> bool {
        self.auto_creates()
    }
    fn auto_creates(&self) -> bool {
        self.w["product"] != true
    }
    fn invents_claim_values(&self) -> bool {
        self.auto_creates()
    }
    fn requires_sid_filtering_on_trusts(&self) -> bool {
        !self.auto_creates()
    }
    fn permits_etype(&self, etype: i64) -> bool {
        self.auto_creates() || etype != 23
    }
    fn allows_legacy_hashes(&self) -> bool {
        self.auto_creates()
    }
    fn clock_offset_seconds(&self) -> f64 {
        0.0
    }
}

impl KdcClock for World {
    fn now_ms(&self) -> i64 {
        self.w["now"].as_i64().unwrap()
    }
}

impl KdcRandom for World {
    fn bytes(&self, n: usize) -> Krb5Result<Vec<u8>> {
        let drawn = self.random.lock().unwrap().pop_front();
        let drawn = drawn.ok_or(Krb5Error::new("Node drew no more"))?;
        assert_eq!(drawn.len(), n);
        Ok(drawn)
    }
}

impl Router for World {
    fn trust_realm_for(&self, name: &str) -> Option<String> {
        self.w["routes"][name].as_str().map(String::from)
    }
}

impl Claims for World {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        _realm: &str,
        ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        self.claimed.lock().unwrap().push(json!({
            "scope": scope, "value": value, "ttlMs": ttl_ms as i64,
        }));
        let said = match self.w["claim"].as_str().unwrap() {
            "" => Ok(Claim {
                claimed_at: 0.0,
                handle: Json::Null,
            }),
            "used" => Err(ClaimRefused::Held),
            why => Err(ClaimRefused::Store(why.to_string())),
        };
        Box::pin(async move { said })
    }
    fn release(&self, _handle: &Json) -> BoxFuture<'_, ()> {
        panic!("an accepted Authenticator is never given back")
    }
}

impl ReplayCache for World {
    fn present(&self, key: &str, seen: Seen) -> Presented {
        let mut held = self.replays.lock().unwrap();
        held.retain(|one| (seen.now_ms - one.1) as f64 <= seen.window_ms);
        if held.iter().any(|one| one.0 == key) {
            return Presented::Replayed;
        }
        if held.len() as f64 >= seen.most {
            return Presented::Full;
        }
        held.push((key.to_string(), seen.now_ms));
        Presented::Recorded(held.len())
    }
    fn forget(&self, key: &str) {
        self.replays.lock().unwrap().retain(|one| one.0 != key);
    }
}

impl PendingStore for World {
    fn prune(&self, now_ms: i64, ttl_ms: f64, most: f64) {
        let mut held = self.pending.lock().unwrap();
        held.retain(|one| (now_ms - one.1.at) as f64 <= ttl_ms);
        while held.len() as f64 > most {
            held.remove(0);
        }
    }
    fn put(&self, key: &str, pending: &Pending) {
        let mut held = self.pending.lock().unwrap();
        held.push((key.to_string(), pending.clone()));
    }
    fn take(&self, key: &str) -> Option<Pending> {
        let mut held = self.pending.lock().unwrap();
        let at = held.iter().position(|one| one.0 == key)?;
        Some(held.remove(at).1)
    }
    fn all(&self) -> Vec<(String, Pending)> {
        self.pending.lock().unwrap().clone()
    }
}

impl AcceptorRecords for World {
    fn accepted(&self, ticket: &ServiceTicket) {
        self.accepted.lock().unwrap().push(ticket.clone());
    }
}

impl Database for World {
    fn find(&self, _: &[String], _: &str) -> Option<Principal> {
        panic!("not asked")
    }
    fn lookup_user(
        &self,
        _: &[String],
        _: &str,
    ) -> Result<Option<Principal>, Unusable> {
        panic!("not asked")
    }
    fn find_or_create_service(
        &self,
        name: &[String],
        _realm: &str,
    ) -> Option<Principal> {
        let wanted = name.join("/");
        let account = self.w["accounts"].get(&wanted)?;
        let kvno = account["kvno"].as_i64().unwrap();
        let held = self.w["keys"].as_array().unwrap();
        let held = held.iter().find(|one| one["name"] == *wanted).unwrap();
        let keys = |kvno: i64, only: Option<&Json>| {
            let versions = held["versions"].as_array().unwrap();
            let of = versions.iter().find(|v| v["kvno"] == kvno).unwrap();
            let of = of["keys"].as_array().unwrap().iter();
            of.filter(|one| {
                only.is_none_or(|e| e.as_array().unwrap().contains(&one[0]))
            })
            .map(|one| (one[0].as_i64().unwrap(), Secret(bytes(&one[1]))))
            .collect::<BTreeMap<_, _>>()
        };
        let retained = account["retained"].as_array();
        Some(Principal {
            name: name.to_vec(),
            realm: "EXAMPLE.COM".to_string(),
            kvno,
            directory_keys: true,
            auto_created: account["autoCreated"] == true,
            keys: keys(kvno, None),
            retained: retained
                .into_iter()
                .flatten()
                .map(|one| RetainedKeys {
                    kvno: one["kvno"].as_i64().unwrap(),
                    expires_at: one["expiresAt"].as_i64().unwrap(),
                    keys: keys(
                        one["kvno"].as_i64().unwrap(),
                        Some(&one["etypes"]),
                    ),
                })
                .collect(),
            ..Principal::default()
        })
    }
    fn certificate_person(&self, _: &[String], _: &str) -> Option<Principal> {
        panic!("not asked")
    }
    fn person_disabled(&self, _: &[String], _: &str) -> bool {
        panic!("not asked")
    }
    fn second_factor(&self, _: &[String], _: &str) -> SecondFactor {
        panic!("not asked")
    }
    fn outdated_key(&self, _: &Principal, _: i64) -> Option<Unusable> {
        panic!("not asked")
    }
    fn password_reset_required(&self, _: &str) -> bool {
        panic!("not asked")
    }
    fn long_term_key(
        &self,
        principal: &Principal,
        etype: i64,
        mode: &dyn KdcMode,
    ) -> Krb5Result<Vec<u8>> {
        long_term_key(principal, etype, mode)
    }
}

fn opened(reply: &[u8], session: &Json) -> Json {
    let token = decode_initial_context_token(reply).unwrap();
    let rep = ApRep::read(&token.inner).unwrap();
    let profile = session["profile"].as_i64().unwrap();
    let part = Enctype::by_id(profile)
        .unwrap()
        .decrypt(
            &bytes(&session["key"]),
            key_usage::AP_REP_ENCPART,
            &rep.enc_part.cipher,
        )
        .unwrap();
    json!({ "etype": rep.enc_part.etype, "part": to_hex(&part) })
}

fn key(k: &EncryptionKey) -> Json {
    json!({ "etype": k.etype, "key": to_hex(&k.key) })
}

fn shown(answer: Answer, session: &Json) -> Json {
    let mut out = json!({
        "ok": answer.outcome.is_ok(), "checks": answer.checks,
        "errorCode": null, "error": null, "client": null,
        "ticketFlags": null, "indicators": null, "gss": null,
        "mutual": false, "acceptorSubkey": null, "initiatorSubkey": null,
        "sessionKey": null, "ticket": null, "rep": null,
    });
    match answer.outcome {
        Err(refused) => {
            out["errorCode"] = json!(refused.error_code.as_str());
            out["error"] = json!(to_hex(&refused.reply));
        }
        Ok(c) => {
            out["client"] = json!(c.client);
            out["ticketFlags"] = json!(c.ticket_flags);
            out["indicators"] = json!(c.auth_indicators);
            out["gss"] = json!(c.gss);
            out["mutual"] = json!(c.reply.is_some());
            out["acceptorSubkey"] = json!(c.acceptor_subkey.as_ref().map(key));
            out["initiatorSubkey"] =
                json!(c.initiator_subkey.as_ref().map(key));
            out["sessionKey"] = json!(to_hex(&c.session_key.key));
            out["ticket"] = json!(c.ticket);
            out["rep"] = json!(c.reply.map(|r| opened(&r, session)));
        }
    }
    out
}

#[tokio::test]
async fn every_token_is_accepted_or_refused_as_node_does() {
    let Some(rows) = vectors("accepts") else {
        return;
    };
    let mut all = Vec::new();
    for row in rows {
        let world = World::of(&row);
        let asked = Asked {
            via: row["opts"]["via"].as_str().unwrap(),
            record: row["opts"]["record"] == true,
            routed: row["opts"]["realmRouted"] == true,
        };
        let mut node = row["got"].clone();
        let answer = world.accept(&bytes(&row["token"]), &asked).await;
        let mut rust = match answer {
            Err(e) => json!({ "threw": e.message() }),
            Ok(Outcome::Elsewhere(id)) => json!({ "elsewhere": id }),
            Ok(Outcome::Answered(answer)) => shown(answer, &row["session"]),
        };
        // Which realm answered is stamped on a refusal too, there.
        if let Some(node) = node.as_object_mut() {
            node.remove("trustRealm");
        }
        rust["claims"] = world.claims();
        node["claims"] = row["asked"]["claims"].clone();
        rust["replays"] = json!(*world.replays.lock().unwrap());
        node["replays"] = row["replays"].clone();
        let tickets = world.accepted.lock().unwrap();
        rust["recorded"] = tickets
            .iter()
            .filter(|t| t.record)
            .map(|t| {
                json!({ "presented": t.client, "protocol": "Kerberos v5",
                    "method": t.via, "application": t.service,
                    "note": t.note })
            })
            .collect();
        node["recorded"] = row["asked"]["recorded"].clone();
        rust["seen"] = tickets
            .iter()
            .map(|t| json!([t.service, t.client]))
            .collect();
        node["seen"] = row["asked"]["seen"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| json!([s["identifier"], s["user"]]))
            .collect();
        all.push((text(&row["name"]), rust, node));
    }
    compared("accepts", all);
}

struct Behind<'a>(&'a World);

impl Accepts for Behind<'_> {
    fn accept<'a>(
        &'a self,
        token: &'a [u8],
        asked: Asked<'a>,
    ) -> KdcFuture<'a, Result<Answer, String>> {
        Box::pin(async move {
            match self.0.accept(token, &asked).await {
                Ok(Outcome::Answered(answer)) => Ok(answer),
                Ok(Outcome::Elsewhere(id)) => Err(format!("at {id}")),
                Err(e) => Err(e.message().to_string()),
            }
        })
    }
}

fn token_shown(verdict: &negotiate::Verdict, session: &Json) -> Json {
    use base64::Engine as _;
    let Some(sent) = verdict.www_authenticate.strip_prefix("Negotiate ") else {
        return Json::Null;
    };
    let sent = base64::engine::general_purpose::STANDARD
        .decode(sent)
        .unwrap();
    let NegotiationToken::Resp(resp) = decode_negotiation_token(&sent).unwrap()
    else {
        panic!("not a NegTokenResp")
    };
    let failed = !verdict.ok() && verdict.code != negotiate::Code::RequestMic;
    let reply = resp.response_token.as_ref();
    json!({
        "negState": resp.neg_state, "supportedMech": resp.supported_mech,
        "mic": resp.mech_list_mic.as_ref().map(|m| to_hex(m)),
        "error": reply.filter(|_| failed).map(|r| to_hex(r)),
        "rep": reply.filter(|_| !failed).map(|r| opened(r, session)),
    })
}

#[tokio::test]
async fn every_negotiation_goes_as_nodes_does() {
    let Some(rows) = vectors("negotiations") else {
        return;
    };
    let mut all = Vec::new();
    for row in rows {
        let world = World::of(&row);
        let names = Names {
            spn: text(&row["world"]["spn"]),
            realm: "EXAMPLE.COM".to_string(),
            hosts: strings(&row["world"]["hosts"]),
        };
        let behind = Behind(&world);
        let negotiator = Negotiator {
            id: "default",
            names: &names,
            settings: &world,
            clock: &world,
            random: &world,
            acceptor: &behind,
            pending: &world,
            claims: &world,
        };
        let supported = &row["door"]["supported"];
        let door = Door {
            name: text(&row["door"]["door"]),
            supported: supported.is_array().then(|| strings(supported)),
            want_mic: row["door"]["wantMic"] == true,
            mutual_off: row["door"]["mutualOff"] == true,
            via: text(&row["door"]["via"]),
            record: row["door"]["record"] == true,
        };
        let request = negotiate::Presented {
            authorization: text(&row["request"]["authorization"]),
            cookie: text(&row["request"]["cookie"]),
            address: text(&row["request"]["address"]),
        };
        let v = negotiator.negotiate(&request, &door).await.unwrap();
        let secure = row["request"]["secure"] == true;
        let headers: Vec<Json> = negotiator
            .headers(&v, secure)
            .into_iter()
            .filter(|(name, _)| *name != "WWW-Authenticate")
            .map(|(name, value)| json!([name, value]))
            .collect();
        let mut rust = json!({
            "code": v.code.as_str(), "status": v.status,
            "bare": v.www_authenticate == "Negotiate", "reason": v.reason,
            "errorCode": v.error_code.map(|c| c.as_str()),
            "checks": v.checks, "client": v.client,
            "ticketFlags": v.ticket_flags, "indicators": v.auth_indicators,
            "selected": v.selected, "micVerified": v.mic_verified,
            "rawKerberos": v.raw_kerberos, "requirement": v.requirement,
            "mutualOff": v.mutual_off, "continuation": v.continuation,
            "mutual": v.mutual, "pendingId": v.pending_id,
            "pendingSpent": v.pending_spent,
        });
        let mut node = row["got"].clone();
        rust["token"] = token_shown(&v, &row["session"]);
        node["token"] = row["token"].clone();
        rust["headers"] = json!(headers);
        node["headers"] = row["headers"].clone();
        rust["claims"] = world.claims();
        node["claims"] = row["asked"]["claims"].clone();
        rust["after"] = json!(*world.pending.lock().unwrap());
        node["after"] = row["after"].clone();
        all.push((text(&row["name"]), rust, node));
    }
    compared("negotiations", all);
}

#[test]
fn a_ticket_says_what_node_reads_in_it() {
    let Some(rows) = vectors("factors") else {
        return;
    };
    let all = rows.into_iter().map(|row| {
        let is = sts_kdc::factors::factors_for(
            &strings(&row["flags"]),
            &strings(&row["indicators"]),
            row["own"] == true,
            "It",
        );
        let rust = json!({
            "amr": is.amr, "acr": is.acr, "method": is.method,
            "password": is.password, "hardware": is.hardware,
            "otp": is.otp, "pkinit": is.pkinit,
        });
        (row["flags"].to_string(), rust, row["got"].clone())
    });
    compared("factors", all.collect());
}
