// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The rules about principals, enctypes, trusts and SIDs against Node's.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as Json};
use sts_cluster::schedule::BoxFuture;
use sts_cluster::scheduler::{Claim, ClaimRefused, Claims};
use sts_kdc::ports::{KdcClock, KdcMode, KdcSettings, Secret};
use sts_kdc::principals::{
    self as p, Direction, EnterpriseName, KerberosRealm, NameKind, People,
    PersonKeysState, Principal, RetainedKeys, RidHolder, SignOut,
};
use sts_kdc::s2k_grace::{self, GraceRealm, S2kGrace};
use sts_kdc::transited::{self, Path};
use sts_kdc::trusts::{PathCheck, StoredTrust, TrustRecords, Trusts};
use sts_kdc::{enctypes, sid_filter};
use sts_kerberos::messages::PrincipalName;

use super::{attempt_of, bytes, js, list, to_hex, vectors, Tally};

/// Settings read from a row's table.
pub struct Table(pub Json);

impl KdcSettings for Table {
    fn number(&self, key: &str) -> f64 {
        self.0[key].as_f64().unwrap_or(f64::NAN)
    }
    fn flag(&self, key: &str) -> bool {
        self.0[key].as_bool().unwrap_or(false)
    }
    fn text(&self, key: &str) -> String {
        self.0[key].as_str().unwrap_or("").to_string()
    }
    fn list(&self, key: &str) -> Vec<String> {
        strings(&self.0[key])
    }
}

/// A mode that is development's, or product's.
pub struct Product(pub bool);

impl KdcMode for Product {
    fn seeds_demo_data(&self) -> bool {
        !self.0
    }
    fn auto_creates(&self) -> bool {
        !self.0
    }
    fn invents_claim_values(&self) -> bool {
        !self.0
    }
    fn requires_sid_filtering_on_trusts(&self) -> bool {
        self.0
    }
    fn permits_etype(&self, etype: i64) -> bool {
        !(self.0 && etype == 23)
    }
    fn allows_legacy_hashes(&self) -> bool {
        !self.0
    }
    fn clock_offset_seconds(&self) -> f64 {
        0.0
    }
}

pub struct Records(Vec<StoredTrust>);

impl TrustRecords for Records {
    fn stored(&self) -> Vec<StoredTrust> {
        self.0.clone()
    }
    fn open(&self, sealed: &str) -> Option<String> {
        Some(sealed.to_string())
    }
}

pub fn records(v: &Json) -> Records {
    Records(
        list(v)
            .iter()
            .map(|r| StoredTrust {
                dn: string(&r["dn"]),
                data: string(&r["data"]),
                keys: string(&r["keys"]),
            })
            .collect(),
    )
}

pub fn string(v: &Json) -> String {
    v.as_str().unwrap().to_string()
}

pub fn strings(v: &Json) -> Vec<String> {
    v.as_array().into_iter().flatten().map(string).collect()
}

fn ints(v: &Json) -> Vec<i64> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|n| n.as_i64().unwrap())
        .collect()
}

pub fn principal(v: &Json) -> Principal {
    let mut out = Principal {
        name: strings(&v["name"]),
        r#type: v["type"].as_i64().unwrap(),
        realm: string(&v["realm"]),
        salt: string(&v["salt"]),
        password: v["password"].as_str().map(|p| Secret(p.to_string())),
        etypes: ints(&v["etypes"]),
        kvno: v["kvno"].as_i64().unwrap_or(0),
        directory_keys: v["directoryKeys"] == true,
        retired_rids: ints(&v["retiredRids"]),
        iterations: v["iterations"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, n)| (k.parse().unwrap(), n.as_i64().unwrap()))
            .collect(),
        ..Principal::default()
    };
    out.pac.rid = v["rid"].as_u64().unwrap() as u32;
    out
}

#[test]
fn enctypes_are_chosen_and_announced_as_node_does() {
    let Some(v) = vectors("principals") else {
        return;
    };
    let mut t = Tally::default();
    for row in list(&v["parsed"]) {
        let got = enctypes::parse_etypes(&strings(&row["list"]));
        t.check(
            &format!("parsed {}", row["list"]),
            json!({ "ids": js(&got.ids), "problems": got.problems }),
            &row["got"],
        );
        assert_eq!(
            enctypes::configured_problem(&got).is_some(),
            !got.problems.is_empty()
        );
    }
    let configured = ints(&v["configured"]);
    for row in list(&v["etypes"]) {
        let who = principal(&row["principal"]);
        let mode = Product(row["product"] == true);
        let settings = Table(json!({ "krb5.s2kparams": row["send"] }));
        let asked = row["asked"].as_array().map(|_| ints(&row["asked"]));
        let asked = asked.as_deref();
        let info: Vec<Json> =
            enctypes::etype_info2(&who, asked, &configured, &mode, &settings)
                .unwrap()
                .iter()
                .map(|e| {
                    json!({ "etype": e.etype as f64, "salt": e.salt,
                    "s2kparams": e.s2kparams.as_deref().map(to_hex) })
                })
                .collect();
        let requested = asked.unwrap_or(&[]);
        t.check(
            &format!("{} {} {}", who.key(), row["product"], row["asked"]),
            js(&json!({
                "supported": enctypes::supported(&who, &configured, &mode),
                "info": info,
                "chosen":
                    enctypes::choose(&who, requested, &configured, &mode),
                "withheld": enctypes::only_withheld(requested, &mode),
            })),
            &json!({ "supported": row["supported"], "info": row["info"],
                     "chosen": row["chosen"],
                     "withheld": row["withheld"] }),
        );
    }
    t.finish("enctypes");
}

#[test]
fn keys_rids_and_names_are_nodes() {
    let Some(v) = vectors("principals") else {
        return;
    };
    let mut t = Tally::default();
    for row in list(&v["keys"]) {
        let who = principal(&row["principal"]);
        let mode = Product(row["product"] == true);
        let etype = row["etype"].as_i64().unwrap();
        let got = p::long_term_key(&who, etype, &mode);
        t.check(
            &format!("key {} {etype}", who.key()),
            attempt_of(got.map(|k| json!(to_hex(&k)))),
            &row["got"],
        );
    }
    for row in list(&v["rids"]) {
        let holders: Vec<RidHolder> = list(&row["holders"])
            .iter()
            .map(|h| RidHolder {
                key: string(&h["key"]),
                rid: h["rid"].as_i64(),
                retired: ints(&h["retired"]),
            })
            .collect();
        let got = p::auto_rid(
            &strings(&row["name"]),
            row["realm"].as_str().unwrap(),
            &ints(&row["retired"]),
            &holders,
        );
        t.check(
            &format!("rid {} {}", row["name"], row["retired"]),
            js(&got.unwrap()),
            &row["got"],
        );
    }
    for row in list(&v["salts"]) {
        let s = |k: &str| string(&row[k]);
        t.check(
            "salt",
            json!([
                p::user_salt(&s("realm"), &s("name")),
                p::host_salt(&s("realm"), &s("name"), &s("domain"))
            ]),
            &json!([row["user"], row["host"]]),
        );
    }
    let ctx = realm(&v);
    t.check("served", json!(ctx.served()), &v["realm"]["served"]);
    for row in list(&v["sids"]) {
        t.check(
            "domain SID",
            json!(ctx.domain_sid_for(row["realm"].as_str().unwrap())),
            &row["sid"],
        );
    }
    let (rows, settings, mode) =
        (records(&v["trusts"]), Table(json!({})), Product(false));
    let trusts = Trusts::read("default", &rows, &settings, &mode);
    for row in list(&v["names"]) {
        t.check(
            &format!("realm of {}", row["name"]),
            json!(ctx.realm_for_service(&strings(&row["name"]), &trusts)),
            &row["realm"],
        );
    }
    t.finish("keys, RIDs and names");
}

fn realm(v: &Json) -> KerberosRealm {
    let r = &v["realm"];
    KerberosRealm {
        id: string(&r["id"]),
        is_default: true,
        active: true,
        realm: string(&r["realm"]),
        domain: string(&r["domain"]),
        seeds_demo: true,
        etypes: ints(&v["configured"]),
        kvno: 1,
        domain_sid: string(&r["domainSid"]),
        service_domains: strings(&r["serviceDomains"]),
    }
}

/// The directory of an enterprise-name row.
struct Named<'a> {
    how: &'a str,
    people: &'a Json,
    domain: String,
}

impl People for Named<'_> {
    fn named(
        &self,
        kind: NameKind,
        value: &str,
    ) -> Result<Option<Vec<String>>, String> {
        let kind = match kind {
            NameKind::Upn => "upn",
            NameKind::Username => "username",
            NameKind::Mail => "mail",
        };
        match self.how {
            "answers" => {
                let value = value.replacen(&self.domain, "@example.com", 1);
                Ok(Some(strings(&self.people[format!("{kind}:{value}")])))
            }
            "broken" => Err("the store is away".to_string()),
            _ => Ok(None),
        }
    }
}

#[test]
fn an_enterprise_name_is_resolved_as_node_does() {
    let Some(v) = vectors("principals") else {
        return;
    };
    let mut t = Tally::default();
    let ctx = realm(&v);
    let (rows, settings, mode) =
        (records(&v["trusts"]), Table(json!({})), Product(false));
    let trusts = Trusts::read("default", &rows, &settings, &mode);
    for row in list(&v["enterprise"]) {
        let people = Named {
            how: row["how"].as_str().unwrap(),
            people: &v["people"],
            domain: format!("@{}", ctx.domain),
        };
        let name = PrincipalName {
            r#type: row["type"].as_i64().unwrap(),
            name: strings(&row["name"]),
        };
        let got = p::resolve_enterprise(
            &ctx,
            &name,
            row["realm"].as_str().unwrap(),
            &ctx.domain,
            &people,
            &trusts,
        );
        let got = match got {
            None => Json::Null,
            Some(EnterpriseName::Person { username, how }) => json!({
                "outcome": "person", "realm": ctx.realm, "how": how,
                "name": { "type": 1, "name": [username] } }),
            Some(EnterpriseName::Referral { realm, suffix }) => json!({
                "outcome": "referral", "realm": realm, "suffix": suffix }),
            Some(EnterpriseName::Refused {
                code,
                error_code,
                e_text,
            }) => json!({
                "outcome": "refused", "code": code,
                "errorCode": error_code.to_string(), "eText": e_text }),
        };
        t.check(
            &format!("{} {} {}", row["how"], row["name"], row["realm"]),
            js(&got),
            &row["got"],
        );
    }
    t.finish("enterprise names");
}

#[test]
fn sign_outs_and_retained_keys_are_nodes() {
    let Some(v) = vectors("principals") else {
        return;
    };
    let mut t = Tally::default();
    for row in list(&v["signOut"]) {
        if let Some(ms) = row["boundaryOf"].as_i64() {
            t.check(
                "boundary",
                js(&p::sign_out_boundary(ms)),
                &row["boundary"],
            );
            continue;
        }
        let one = SignOut {
            signed_out_at: row["given"]["signedOutAt"].as_i64(),
            horizon: row["given"]["signOutHorizon"].as_i64(),
            cleared_at: row["given"]["signOutClearedAt"].as_i64(),
        };
        let other = row["other"].as_i64();
        let mut merged = one;
        merged.merge(&SignOut {
            signed_out_at: other,
            horizon: other,
            cleared_at: None,
        });
        t.check(
            "sign-out",
            js(&json!({
                "merged": { "signedOutAt": merged.signed_out_at,
                            "signOutHorizon": merged.horizon,
                            "signOutClearedAt": merged.cleared_at },
                "inForce": one.effective(row["now"].as_i64().unwrap()),
            })),
            &json!({ "merged": row["merged"], "inForce": row["inForce"] }),
        );
    }
    let at = v["horizon"]["at"].as_i64().unwrap();
    t.check(
        "horizon",
        js(&p::sign_out_horizon(at, &Table(v["lifetimes"].clone()))),
        &v["horizon"]["got"],
    );
    let who = Principal {
        directory_keys: true,
        retained: list(&v["versions"])
            .iter()
            .map(|one| RetainedKeys {
                kvno: one["kvno"].as_i64().unwrap(),
                expires_at: one["expiresAt"].as_i64().unwrap(),
                keys: list(&one["keys"])
                    .iter()
                    .map(|k| (k[0].as_i64().unwrap(), Secret(bytes(&k[1]))))
                    .collect(),
            })
            .collect(),
        ..Principal::default()
    };
    for row in list(&v["retained"]) {
        let got = p::retained_key(
            &who,
            row["etype"].as_i64().unwrap(),
            row["kvno"].as_i64(),
            row["now"].as_i64().unwrap(),
            &Product(row["product"] == true),
        );
        let node = &row["got"];
        t.check(
            &format!("retained {} {}", row["etype"], row["kvno"]),
            js(&got.map(|(key, kvno)| json!([to_hex(key), kvno]))),
            &if node.is_null() {
                Json::Null
            } else {
                json!([node["key"], node["kvno"]])
            },
        );
    }
    t.finish("sign-outs and retained keys");
}

#[test]
fn a_trust_routes_accepts_and_refuses_as_node_does() {
    let Some(v) = vectors("trusts") else { return };
    let mut t = Tally::default();
    for (i, set) in list(&v["sets"]).iter().enumerate() {
        let (rows, settings, mode) = (
            records(&set["records"]),
            Table(set["settings"].clone()),
            Product(set["product"] == true),
        );
        let trusts = Trusts::read("default", &rows, &settings, &mode);
        for row in list(&set["realms"]) {
            let name = row["name"].as_str().unwrap();
            let facts = trusts.policy_facts(name).map(|f| {
                json!({ "partner": f.partner, "type": f.r#type,
                        "direction": f.direction,
                        "attributes": f.attributes, "enabled": f.enabled })
            });
            // A record written without a type has none to tell.
            let mut node = row.clone();
            if node["facts"].is_object() && node["facts"]["type"].is_null() {
                node["facts"]["type"] = json!("");
            }
            t.check(
                &format!("set {i} realm {name}"),
                json!({ "name": name, "accepts": trusts.accepts_realm(name),
                        "next": trusts.next_hop(name).unwrap_or_default(),
                        "facts": facts,
                        "tgt": trusts.tgt_delegation_allowed(name) }),
                &node,
            );
        }
        for row in list(&set["hosts"]) {
            let host = row["host"].as_str().unwrap();
            let got: Vec<Json> =
                ["example.com", "example", "", "EU.corp.example"]
                    .iter()
                    .map(|own| match trusts.route_host(host, own) {
                        Some(r) => json!({ "partner": r.partner,
                                           "suffix": r.suffix }),
                        None => Json::Null,
                    })
                    .collect();
            t.check(&format!("set {i} host {host}"), json!(got), &row["got"]);
        }
        for row in list(&set["principals"]) {
            trust_principal(&mut t, &trusts, row);
        }
        for row in list(&set["paths"]) {
            let path = Path {
                realms: strings(&row["transited"]["realms"]),
                elided: row["transited"]["elided"] == true,
            };
            let got = trusts.path_problem(&PathCheck {
                crealm: row["crealm"].as_str().unwrap(),
                issuer: row["issuer"].as_str().unwrap(),
                our_realm: row["ourRealm"].as_str().unwrap(),
                transited: &path,
                onward: row["onward"] == true,
            });
            t.check(
                &format!("set {i} path {row}"),
                match got {
                    Ok(()) => Json::Null,
                    Err(p) => json!({ "code": p.code.to_string(),
                                      "message": p.message }),
                },
                &row["got"],
            );
        }
    }
    t.finish("trusts");
}

fn trust_principal(t: &mut Tally, trusts: &Trusts<'_>, row: &Json) {
    let name = strings(&row["name"]);
    let realm = row["realm"].as_str().unwrap();
    let now = 1_772_600_767_000; // 2026-03-04T05:06:07Z
    let made = trusts.principal(&name, realm, "EXAMPLE.COM");
    let mut previous = Vec::new();
    if let Some(made) = &made {
        for etype in [17, 18, 23] {
            for kvno in [1, 2] {
                let key = trusts.previous_key(made, etype, kvno, now).unwrap();
                previous.push(json!({ "etype": etype, "kvno": kvno,
                    "got": key.as_deref().map(to_hex) }));
            }
        }
    }
    let shown = made.as_ref().map(|m| {
        let trust = m.trust.as_ref().unwrap();
        let keys: Vec<Json> = m
            .keys
            .iter()
            .map(|(etype, key)| json!([etype, to_hex(&key.0)]))
            .collect();
        json!({ "name": m.name, "type": m.r#type, "realm": m.realm,
            "salt": m.salt, "etypes": m.etypes, "kvno": m.kvno,
            "password": m.password.as_ref().map(|p| &p.0),
            "iterations": {}, "directoryKeys": m.directory_keys,
            "rid": m.pac.rid, "retiredRids": m.retired_rids,
            "description": m.description, "keys": keys,
            "trustKey": { "partner": trust.partner,
                "direction": match trust.direction {
                    Direction::Incoming => "incoming",
                    Direction::Outgoing => "outgoing",
                },
                "attributes": trust.attributes, "type": trust.r#type } })
    });
    t.check(
        &format!("trust principal {name:?}@{realm}"),
        js(&json!({ "name": name, "realm": realm,
            "why": trusts.unavailable_reason(&name, realm, "EXAMPLE.COM"),
            "got": shown, "previous": previous })),
        &{
            let mut node = row.clone();
            if node["got"].is_object()
                && node["got"]["trustKey"]["type"].is_null()
            {
                node["got"]["trustKey"]["type"] = json!("");
            }
            node
        },
    );
}

#[test]
fn a_transited_path_is_written_and_read_as_node_does() {
    let Some(v) = vectors("trusts") else { return };
    let mut t = Tally::default();
    for row in list(&v["encoded"]) {
        let got = transited::encode(&strings(&row["list"]));
        t.check(
            &format!("encoded {}", row["list"]),
            json!(to_hex(&got)),
            &row["wire"],
        );
    }
    let last = list(&v["decoded"]).len() - 1;
    for (i, row) in list(&v["decoded"]).iter().enumerate() {
        let (c, s) = if i == last {
            ("C", "S")
        } else {
            ("CREALM", "SREALM")
        };
        t.check(
            &format!("decoded {}", row["wire"]),
            js(&transited::decode(&bytes(&row["wire"]), c, s)),
            &row["got"],
        );
    }
    t.finish("transited paths");
}

#[test]
fn a_pac_from_a_partner_is_filtered_as_node_does() {
    let Some(v) = vectors("trusts") else { return };
    let mut t = Tally::default();
    let pacs: Vec<Vec<u8>> = list(&v["pacs"]).iter().map(bytes).collect();
    for (i, set) in list(&v["filtered"]).iter().enumerate() {
        let (rows, settings, mode) =
            (records(&set["records"]), Table(json!({})), Product(false));
        let trusts = Trusts::read("default", &rows, &settings, &mode);
        for row in list(&set["got"]) {
            let partner = row["partner"].as_str().unwrap();
            let pac = row["pac"].as_u64().unwrap() as usize;
            let got = sid_filter::filter(
                &trusts,
                &pacs[pac],
                partner,
                super::DOMAIN,
                row["principal"].as_str(),
            );
            let summary = match &got {
                Ok(f) if f.changed() => json!(f.summary(partner)),
                _ => Json::Null,
            };
            let answer = attempt_of(got.map(|f| {
                js(&json!({ "boundary": f.boundary.as_str(),
                    "refused": f.refused, "removed": f.removed,
                    "added": f.added, "dropped": f.dropped_buffers,
                    "sids": f.sids, "bytes": to_hex(&f.bytes) }))
            }));
            t.check(
                &format!("boundary set {i} pac {pac}"),
                json!({ "answer": answer, "summary": summary }),
                &json!({ "answer": row["answer"],
                         "summary": row["summary"] }),
            );
        }
    }
    t.finish("SID filtering");
}

#[test]
fn a_persons_refusal_is_recorded_under_its_code() {
    for (state, code) in [
        ("no-source", "STS-KRB-0101"),
        ("off", "STS-KRB-0102"),
        ("unknown", "STS-KRB-0103"),
        ("none", "STS-KRB-0104"),
        ("stale", "STS-KRB-0104"),
        ("unreadable", "STS-KRB-0105"),
        ("anything else", "STS-KRB-0105"),
    ] {
        let state = PersonKeysState::parse(state);
        assert_eq!(state.code().to_string(), code);
        assert!(!state.e_text().is_empty());
    }
}

// ---- The grace for old-count keys ----------------------------------------

/// A realm whose record and outdated people a test holds.
#[derive(Default)]
struct Held {
    record: Mutex<Option<Json>>,
    writes: AtomicUsize,
    names: Vec<String>,
    development: bool,
    fleeting: bool,
    refuses: bool,
    unread: bool,
}

impl GraceRealm for Held {
    fn id(&self) -> String {
        "acme".to_string()
    }
    fn product_kdc(&self) -> bool {
        !self.development
    }
    fn durable(&self) -> bool {
        !self.fleeting
    }
    fn record(&self) -> Option<Json> {
        self.record.lock().unwrap().clone()
    }
    fn write(&self, record: Json) -> Result<(), String> {
        if self.refuses {
            return Err("the store is away".to_string());
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        *self.record.lock().unwrap() = Some(record);
        Ok(())
    }
    fn catch_up(&self) -> BoxFuture<'_, Result<(), String>> {
        let read = match self.unread {
            true => Err("the other nodes' writes are not read".to_string()),
            false => Ok(()),
        };
        Box::pin(async move { read })
    }
    fn outdated(&self) -> Result<Vec<String>, String> {
        Ok(self.names.clone())
    }
}

/// Claims decided by one lock, as the store decides them by one row.
#[derive(Default)]
struct OneEach(Mutex<BTreeMap<String, ()>>);

impl Claims for OneEach {
    fn claim(
        &self,
        scope: &str,
        value: &str,
        _realm: &str,
        _ttl_ms: f64,
    ) -> BoxFuture<'_, Result<Claim, ClaimRefused>> {
        let key = format!("{scope}|{value}");
        Box::pin(async move {
            match self.0.lock().unwrap().insert(key.clone(), ()) {
                Some(()) => Err(ClaimRefused::Held),
                None => Ok(Claim {
                    claimed_at: 0.0,
                    handle: json!(key),
                }),
            }
        })
    }
    fn release(&self, handle: &Json) -> BoxFuture<'_, ()> {
        let key = string(handle);
        Box::pin(async move {
            self.0.lock().unwrap().remove(&key);
        })
    }
}

struct At(i64);

impl KdcClock for At {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

fn thirty() -> Table {
    Table(json!({ "krb5.s2kIterationsGraceDays": 30 }))
}

#[test]
fn the_grace_ends_when_nodes_does() {
    let Some(v) = vectors("grace") else { return };
    let mut t = Tally::default();
    for row in list(&v) {
        let held = Held {
            record: Mutex::new(Some(row["record"].clone())),
            ..Held::default()
        };
        let settings =
            Table(json!({ "krb5.s2kIterationsGraceDays": row["days"] }));
        let now = row["now"].as_f64().unwrap().floor() as i64;
        let got = s2k_grace::state(&held, &settings, now);
        t.check(
            &format!("grace {} {}", row["days"], row["now"]),
            js(&json!({ "startedAt": got.started_at, "days": got.days,
                        "endsAt": got.ends_at, "passed": got.passed })),
            &row["got"],
        );
    }
    t.finish("grace");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_start_of_the_grace_is_recorded_once() {
    let held = Arc::new(Held::default());
    let claims = Arc::new(OneEach::default());
    let gate = Arc::new(tokio::sync::Barrier::new(16));
    let mut running = Vec::new();
    for i in 0..16 {
        let (held, claims, gate) = (held.clone(), claims.clone(), gate.clone());
        running.push(tokio::spawn(async move {
            // Each its own process: it shares the record and the claims.
            let job = S2kGrace::new();
            gate.wait().await;
            job.start_once(&*held, &*claims, &At(1000 + i), &thirty())
                .await
                .unwrap()
        }));
    }
    let mut now = 0;
    for one in running {
        if let s2k_grace::Started::Now(_) = one.await.unwrap() {
            now += 1;
        }
    }
    assert_eq!((now, held.writes.load(Ordering::SeqCst)), (1, 1));
}

#[tokio::test]
async fn the_grace_job_says_what_nodes_does() {
    let (claims, at) = (OneEach::default(), At(1_772_600_767_250));
    let run = async |held: &Held, job: &S2kGrace, at: &At| {
        job.run_once(held, &claims, at, &thirty()).await
    };
    let job = S2kGrace::new();
    let development = Held {
        development: true,
        ..Held::default()
    };
    assert_eq!(
        run(&development, &job, &at).await.unwrap(),
        "development KDC: nothing is refused"
    );
    let fleeting = Held {
        fleeting: true,
        ..Held::default()
    };
    assert_eq!(run(&fleeting, &job, &at).await.unwrap(), "not durable here");
    assert!(!s2k_grace::off_reason(&fleeting).is_empty());
    // A start that could not be written gives its claim back.
    let refuses = Held {
        refuses: true,
        ..Held::default()
    };
    assert!(run(&refuses, &job, &at).await.is_err());
    // Nor is one begun by a process that has not read what the others
    // stored: it may have begun there already.
    let unread = Held {
        unread: true,
        ..Held::default()
    };
    assert_eq!(
        run(&unread, &job, &at).await.unwrap(),
        "another process is recording the start"
    );
    assert_eq!(unread.writes.load(Ordering::SeqCst), 0);
    let held = Held {
        names: vec!["alice".to_string(), "bob".to_string()],
        ..Held::default()
    };
    assert_eq!(s2k_grace::off_reason(&held), "");
    assert_eq!(
        run(&held, &job, &at).await.unwrap(),
        "2 person(s) below the count; refused from 2026-04-03T05:06:07.250Z"
    );
    // Counted once a day in one process.
    assert_eq!(
        run(&held, &job, &at).await.unwrap(),
        "grace began 2026-03-04T05:06:07.250Z, ends \
         2026-04-03T05:06:07.250Z"
    );
    let later = At(at.0 + 31 * 86_400_000);
    assert_eq!(
        run(&held, &job, &later).await.unwrap(),
        "2 person(s) below the count; refused since 2026-04-03T05:06:07.250Z"
    );
    // The claim of a written start is kept: a process that has not seen the
    // row yet is told that another is recording it.
    let behind = Held::default();
    assert_eq!(
        run(&behind, &S2kGrace::new(), &at).await.unwrap(),
        "another process is recording the start"
    );
}
