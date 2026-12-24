// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A REALM AS A FEDERATION ENTITY AGAINST NODE'S
//! (`tests/tools/oidfed-entity-vectors.js`): Node's script of acts, requests,
//! views and registrations, each taken again from the state Node found, over
//! a host that answers what Node's service answered.
//!
//! `STS_CRYPTO_VECTORS` names the directory the recording is in. Unset, the
//! test says that it compared nothing; set, a missing recording fails.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{json, Map, Value as Json};
use sts_crypto::signer::{InPlace, SoftwareKey};
use sts_oidfed::acts::Audit;
use sts_oidfed::entity::{
    paths, BoundAnchors, Bounds, Documents, Entity, Host, RealmRow, Signed,
};
use sts_oidfed::entity_statement::{decode, Signer};
use sts_oidfed::extended_listing::Params;
use sts_oidfed::federation_keys::{opened, Table};
use sts_oidfed::refused::Denied;
use sts_oidfed::registration::{Proof, Registration, Unregistered};
use sts_oidfed::relying_party as rp;
use sts_oidfed::resolving::Resolution;
use sts_oidfed::store::{Change, Held, Snapshot, What};
use sts_oidfed::trust_chain::{Chain, Fetched, Step};

type Object = Map<String, Json>;
/// An entry's attributes, by lower-case name.
type Values<'a> = Box<dyn Fn(&str) -> Vec<String> + 'a>;

fn recorded() -> Option<Json> {
    let Some(dir) = std::env::var_os("STS_CRYPTO_VECTORS") else {
        eprintln!(
            "STS_CRYPTO_VECTORS is unset: nothing was compared with Node"
        );
        return None;
    };
    let path = PathBuf::from(dir).join("oidfed-entity-node.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Some(serde_json::from_str(&text).unwrap())
}

fn list(value: &Json) -> &[Json] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn text(value: &Json) -> &str {
    value.as_str().unwrap_or("")
}

fn texts(value: &Json) -> Vec<String> {
    match value {
        Json::Array(all) => all.iter().map(|s| text(s).to_string()).collect(),
        Json::String(one) => vec![one.clone()],
        _ => Vec::new(),
    }
}

fn object(value: &Json) -> Object {
    value.as_object().cloned().unwrap_or_default()
}

/// A value with every number a double, and every signed statement in it read:
/// two signatures over the same claims are the same answer.
fn plain(value: &Json) -> Json {
    match value {
        Json::Number(n) => json!(n.as_f64().unwrap()),
        Json::Array(all) => all.iter().map(plain).collect(),
        Json::Object(held) => {
            let sorted: BTreeMap<String, Json> =
                held.iter().map(|(k, v)| (k.clone(), plain(v))).collect();
            json!(sorted)
        }
        Json::String(one) if one.starts_with("eyJ") => match decode(one) {
            Ok(read) => {
                json!([plain(&Json::Object(read.header)), plain(&read.claims)])
            }
            Err(_) => value.clone(),
        },
        other => other.clone(),
    }
}

#[derive(Default)]
struct Differences {
    looked: usize,
    found: Vec<String>,
}

impl Differences {
    fn same(&mut self, what: &str, ours: &Json, node: &Json) {
        self.looked += 1;
        let (ours, node) = (plain(ours), plain(node));
        if ours != node {
            let mut at = Vec::new();
            apart(String::new(), &ours, &node, &mut at);
            self.found.push(format!("{what}\n{}", at.join("\n")));
        }
    }
}

/// Where two values part, so that a long answer is not printed whole.
fn apart(at: String, ours: &Json, node: &Json, out: &mut Vec<String>) {
    if ours == node || out.len() > 5 {
        return;
    }
    match (ours, node) {
        (Json::Object(a), Json::Object(b)) => {
            let names: std::collections::BTreeSet<&String> =
                a.keys().chain(b.keys()).collect();
            for name in names {
                let (x, y) = (a.get(name), b.get(name));
                let said = |v: Option<&Json>| v.cloned().unwrap_or(json!("∅"));
                apart(format!("{at}.{name}"), &said(x), &said(y), out);
            }
        }
        (Json::Array(a), Json::Array(b)) if a.len() == b.len() => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                apart(format!("{at}[{i}]"), x, y, out);
            }
        }
        _ => {
            let cut = |v: &Json| -> String {
                v.to_string().chars().take(300).collect()
            };
            out.push(format!("  {at}: ours {} node {}", cut(ours), cut(node)));
        }
    }
}

struct Kept {
    realm: String,
    key: String,
    resolution: Arc<Resolution>,
    expires_ms: f64,
    generation: String,
}

/// What Node's service was, at one step of the script.
#[derive(Default)]
struct Now {
    ms: f64,
    state: Json,
    /// The state whose keys are signed with: a request mints one where there
    /// was none.
    keys: Json,
    dialled: Vec<String>,
    kept: Vec<Kept>,
    generation: BTreeMap<String, usize>,
}

struct Node {
    v: Json,
    now: Mutex<Now>,
}

impl Node {
    fn registers(&self, realm: &str) -> Json {
        self.now.lock().unwrap().state["registers"][realm].clone()
    }

    fn snapshot(&self, realm: &str) -> Snapshot {
        let entries = self.registers(realm);
        let mut held: Vec<Json> = list(&entries).to_vec();
        if !held.iter().any(|one| one["cn"] == "keys") {
            let now = self.now.lock().unwrap();
            held.extend(
                list(&now.keys["registers"][realm])
                    .iter()
                    .filter(|one| one["cn"] == "keys")
                    .cloned(),
            );
        }
        let read: Vec<Values<'_>> = held
            .iter()
            .map(|one| {
                Box::new(move |name: &str| texts(&one["values"][name]))
                    as Values<'_>
            })
            .collect();
        Snapshot::of(held.iter().zip(&read).map(|(one, values)| Held {
            cn: text(&one["cn"]),
            values: values.as_ref(),
            created_ms: one["created"].as_f64().unwrap(),
            updated_ms: one["updated"].as_f64().unwrap(),
        }))
    }
}

impl Host for Node {
    fn realms(&self) -> Vec<RealmRow> {
        list(&self.now.lock().unwrap().state["realms"])
            .iter()
            .map(|one| RealmRow {
                id: text(&one["id"]).to_string(),
                created_ms: one["created"].as_f64().unwrap(),
            })
            .collect()
    }

    fn entity_id(&self, realm: &str) -> String {
        text(&self.v["ids"][realm]).to_string()
    }

    fn base_url(&self, realm: &str) -> String {
        self.entity_id(realm)
    }

    fn register(&self, realm: &str) -> Arc<Snapshot> {
        Arc::new(self.snapshot(realm))
    }

    fn setting(&self, realm: &str, key: &str) -> Json {
        let held =
            self.now.lock().unwrap().state["settings"][realm][key].clone();
        assert!(!held.is_null(), "Node recorded {key}");
        held
    }

    fn has_pinned_base(&self, _realm: &str) -> bool {
        false
    }

    fn now_ms(&self) -> f64 {
        self.now.lock().unwrap().ms
    }

    fn bound_anchors(&self, _realm: &str) -> BoundAnchors {
        BoundAnchors {
            registered: true,
            sets: Vec::new(),
        }
    }

    fn page_secrets(&self) -> Result<Vec<String>, String> {
        Ok(texts(&self.v["secrets"]))
    }

    fn signer<'a>(&'a self, realm: &'a str) -> Step<'a, Option<Signer>> {
        Box::pin(async move {
            let register = self.snapshot(realm);
            let table = Table::of(register.key_rows());
            let row = table.current()?;
            let key = opened(row, text(&row["privateKey"])).unwrap();
            Some(Signer {
                key: Arc::new(SoftwareKey::new(key, Arc::new(InPlace))),
                alg: text(&row["alg"]).to_string(),
                kid: text(&row["kid"]).to_string(),
            })
        })
    }

    fn documents<'a>(
        &'a self,
        realm: &'a str,
    ) -> Step<'a, Result<Documents, String>> {
        let mut oauth = object(&self.v["documents"][realm]);
        let relying_party = oauth.remove("openid_relying_party");
        let verifier = oauth.remove("openid_credential_verifier");
        Box::pin(async move {
            Ok(Documents {
                oauth,
                relying_party,
                verifier,
            })
        })
    }

    fn narrow(&self, _realm: &str, _metadata: &mut Object) {}

    fn fetch(
        &self,
        _realm: &str,
        url: String,
        _accept: &'static str,
        _bounds: Bounds,
    ) -> Step<'_, Fetched> {
        Box::pin(async move {
            let doc = &self.v["web"][url.as_str()];
            self.now.lock().unwrap().dialled.push(url);
            Fetched {
                ok: doc["ok"] == true,
                status: doc["status"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(0),
                body: text(&doc["body"]).to_string(),
                content_type: text(&doc["contentType"]).to_string(),
                why: if doc.is_null() {
                    "nobody answers".to_string()
                } else {
                    String::new()
                },
            }
        })
    }

    fn work(
        &self,
        job: Box<dyn FnOnce() + Send>,
    ) -> Step<'_, Result<(), String>> {
        Box::pin(async move {
            job();
            Ok(())
        })
    }

    fn generation(&self, realm: &str) -> String {
        let now = self.now.lock().unwrap();
        now.generation.get(realm).copied().unwrap_or(0).to_string()
    }

    fn remembered(&self, realm: &str, key: &str) -> Option<Arc<Resolution>> {
        let generation = self.generation(realm);
        let now = self.now.lock().unwrap();
        now.kept
            .iter()
            .find(|one| {
                one.realm == realm
                    && one.key == key
                    && one.expires_ms > now.ms
                    && one.generation == generation
            })
            .map(|one| one.resolution.clone())
    }

    fn remember(
        &self,
        realm: &str,
        key: &str,
        kept: Arc<Resolution>,
        expires_ms: f64,
        generation: &str,
    ) {
        let mut now = self.now.lock().unwrap();
        let kept = Kept {
            realm: realm.to_string(),
            key: key.to_string(),
            resolution: kept,
            expires_ms,
            generation: generation.to_string(),
        };
        // One that is set again keeps its place, as in Node's map.
        match now
            .kept
            .iter_mut()
            .find(|one| one.realm == realm && one.key == key)
        {
            Some(held) => *held = kept,
            None => now.kept.push(kept),
        }
    }

    fn forget(&self, realm: &str, entity_id: &str) {
        let start = format!("{entity_id} ");
        let mut now = self.now.lock().unwrap();
        *now.generation.entry(realm.to_string()).or_default() += 1;
        now.kept
            .retain(|one| one.realm != realm || !one.key.starts_with(&start));
    }
}

fn params(asked: &Json) -> Params {
    if asked["method"] == "POST" {
        return Params(
            url::form_urlencoded::parse(text(&asked["body"]).as_bytes())
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
    }
    Params(
        object(&asked["query"])
            .iter()
            .flat_map(|(name, held)| {
                texts(held).into_iter().map(move |v| (name.clone(), v))
            })
            .collect(),
    )
}

/// A response: status, content type, body and code.
fn answer(typ: &str, body: Json) -> Json {
    json!({"status": 200, "type": format!("application/{typ}"), "body": body,
        "code": ""})
}

fn denied(e: &Denied) -> Json {
    json!({"status": e.status, "type": "application/json", "code":
        e.code.to_string(), "body": {"error": e.error,
        "error_description": e.why}})
}

fn jwt(typ: &str, got: Result<Signed, Denied>) -> Json {
    match got {
        Ok(signed) => answer(typ, json!(signed.jwt)),
        Err(e) => denied(&e),
    }
}

fn body(got: Result<Json, Denied>) -> Json {
    match got {
        Ok(out) => answer("json", out),
        Err(e) => denied(&e),
    }
}

/// One request, as the endpoint of its path answers it.
async fn asked_of(
    entity: &Entity,
    step: &Json,
    d: &mut Differences,
    audits: &mut Vec<Json>,
) -> Json {
    let asked = &step["asked"];
    let q = params(asked);
    let (sub, kind) = (q.text("sub"), q.text("trust_mark_type"));
    match text(&asked["path"]) {
        paths::CONFIGURATION => {
            jwt("entity-statement+jwt", entity.configuration().await)
        }
        paths::FETCH => jwt(
            "entity-statement+jwt",
            entity.subordinate_statement(&sub).await,
        ),
        paths::LIST => body(entity.listing(&q).await),
        paths::EXTENDED_LIST => body(entity.extended_listing(&q).await),
        paths::RESOLVE => jwt(
            "resolve-response+jwt",
            entity
                .resolve_response(
                    &sub,
                    &q.some("trust_anchor"),
                    &q.some("entity_type"),
                )
                .await,
        ),
        paths::TRUST_MARK => match entity.trust_mark(&kind, &sub) {
            Ok(mark) => answer("trust-mark+jwt", json!(mark)),
            Err(e) => denied(&e),
        },
        paths::TRUST_MARK_STATUS => jwt(
            "trust-mark-status-response+jwt",
            entity.mark_status_response(&q.text("trust_mark")).await,
        ),
        paths::TRUST_MARK_LIST => body(entity.trust_mark_list(
            &kind,
            Some(sub.as_str()).filter(|s| !s.is_empty()),
        )),
        paths::HISTORICAL_KEYS => {
            jwt("jwk-set+jwt", entity.historical_keys().await)
        }
        paths::SUBORDINATE_EVENTS => jwt(
            "entity-events-statement+jwt",
            entity.events_response(&sub).await,
        ),
        paths::COLLECTION => body(
            entity
                .collection(&q, || async {
                    let local = entity.collect(false).await?;
                    Ok(entity.collection_now(&local))
                })
                .await,
        ),
        paths::REGISTER => {
            let got = entity
                .explicit(text(&asked["contentType"]), text(&asked["body"]))
                .await;
            match got {
                Err(e) => {
                    audits.extend(refusal_told(&e));
                    denied(&e.denied)
                }
                Ok(made) => {
                    let node = &step["registered"][0];
                    registered(d, step, &made.registration);
                    if step["out"]["code"] != "" {
                        // Refused by the register, which is another's.
                        audits.extend(list(&step["audit"]).iter().cloned());
                        let mut out = step["out"].clone();
                        out["type"] = json!("application/json");
                        out["body"] =
                            serde_json::from_str(text(&out["body"])).unwrap();
                        return out;
                    }
                    let mut record = object(&node["doc"]);
                    record.insert("client_id".into(), node["clientId"].clone());
                    record.insert("client_id_issued_at".into(), json!(1));
                    record.insert("nothing".into(), Json::Null);
                    audits.push(registered_told(&made.registration));
                    jwt(
                        "explicit-registration-response+jwt",
                        entity.explicit_response(&made, record).await,
                    )
                }
            }
        }
        other => panic!("nobody answers {other}"),
    }
}

fn registered(d: &mut Differences, step: &Json, made: &Registration) {
    let ours = json!({"clientId": made.client_id, "doc": made.document,
        "federation": {"type": made.manner.name(),
            "expiresAt": made.expires_s, "trustAnchor": made.trust_anchor},
        "secret": made.secret});
    d.same("what is registered", &ours, &step["registered"][0]);
}

fn registered_told(made: &Registration) -> Json {
    json!({"category": "application", "action": "oidfed.registered",
        "actor": made.client_id, "target": made.client_id,
        "outcome": "success", "errorCode": "", "summary": made.summary()})
}

fn refusal_told(e: &Unregistered) -> Option<Json> {
    let who = e.recorded_of.as_ref()?;
    let why = e.summary.map_or(e.denied.why.clone(), str::to_string);
    Some(json!({"category": "application",
        "action": "oidfed.registration-refused", "actor": who, "target": who,
        "outcome": "refused", "errorCode": e.denied.code.to_string(),
        "summary": why}))
}

fn act_told(audit: Option<&Audit>, realm: &str, code: &str) -> Option<Json> {
    let audit = audit?;
    Some(json!({"category": "admin", "action": audit.action,
        "actor": "admin", "target": audit.target,
        "outcome": if code.is_empty() { "success" } else { "refused" },
        "errorCode": code, "summary": format!(
            "{} (realm \"{realm}\", via console).", audit.summary)}))
}

/// A register's entries by name: what each says, an event without its id,
/// and what a mark is named by left out where the mark was signed again.
fn entries(
    register: &Json,
    marks: bool,
) -> BTreeMap<String, BTreeMap<String, Json>> {
    let mut out = BTreeMap::new();
    for one in list(register) {
        let mut held = BTreeMap::new();
        for (name, values) in object(&one["values"]) {
            if !(name.starts_with("stsoidfed") || name == "objectclass") {
                continue;
            }
            let values: Vec<Json> = texts(&values)
                .iter()
                .map(|value| {
                    let mut read: Json = serde_json::from_str(value)
                        .unwrap_or_else(|_| json!(value));
                    if name == "stsoidfedevent" {
                        assert!([24, 32].contains(&text(&read["id"]).len()));
                        read["id"] = json!("an id");
                    }
                    plain(&read)
                })
                .collect();
            held.insert(name, json!(values));
        }
        let mut cn = text(&one["cn"]).to_string();
        if marks && (cn.starts_with("im-") || cn.starts_with("hm-")) {
            cn = format!("{} {}", &cn[..3], held["stsoidfeddata"]);
        }
        out.insert(cn, held);
    }
    out
}

/// Puts an act's changes into registers as Node recorded them.
fn applied(registers: &Json, realm: &str, changes: &[Change]) -> Json {
    let mut out = registers.clone();
    for change in changes {
        let at = change.realm.as_deref().unwrap_or(realm);
        let entries = out[at].as_array_mut().unwrap();
        let mut put = |cn: &str, edit: &mut dyn FnMut(&mut Object)| {
            let found = entries.iter().position(|one| one["cn"] == cn);
            let at = found.unwrap_or_else(|| {
                entries.push(json!({"cn": cn, "values": {}}));
                entries.len() - 1
            });
            edit(entries[at]["values"].as_object_mut().unwrap());
        };
        match &change.what {
            What::Put(row) => put(&row.cn, &mut |values| {
                values.clear();
                for (name, held) in &row.attributes {
                    values.insert(name.to_lowercase(), json!(held));
                }
            }),
            What::Remove { cn } => {
                entries.retain(|one| one["cn"] != cn.as_str());
            }
            What::Event {
                key,
                entity_id,
                value,
            } => {
                let cn = sts_oidfed::store::Kind::Events.cn_of(key);
                let held = entries
                    .iter()
                    .find(|one| one["cn"] == cn.as_str())
                    .map(|one| texts(&one["values"]["stsoidfedevent"]))
                    .unwrap_or_default();
                let row = sts_oidfed::store::Row::events(
                    key, entity_id, &held, value,
                );
                let mut values = Object::new();
                for (name, held) in &row.attributes {
                    values.insert(name.to_lowercase(), json!(held));
                }
                entries.retain(|one| one["cn"] != cn.as_str());
                entries.push(json!({"cn": cn, "values": values}));
            }
        }
    }
    out
}

async fn acted(
    entity: &Entity,
    step: &Json,
    v: &Json,
    d: &mut Differences,
    what: &str,
    audits: &mut Vec<Json>,
) -> (Json, bool) {
    let states = list(&v["states"]);
    let at = |name: &str| {
        &states[usize::try_from(step[name].as_u64().unwrap()).unwrap()]
    };
    let realm = text(&step["realm"]);
    let asked = object(&step["asked"]);
    let decided = match entity.prepare(&asked).await {
        Ok(prepared) => entity.decide(&asked, &prepared),
        Err(e) => Err(e),
    };
    let registers = &at("before")["registers"];
    let marks = step["asked"]["action"] == "issue-trust-mark";
    match decided {
        Ok(done) => {
            audits.extend(act_told(done.audit.as_ref(), realm, ""));
            let after = applied(registers, realm, &done.changes);
            for (id, _) in object(registers) {
                d.same(
                    &format!("{what}: the register of {id}"),
                    &json!(entries(&after[&id], marks)),
                    &json!(entries(&at("after")["registers"][&id], marks)),
                );
            }
            let mut out = done.answer.clone();
            out.insert("ok".to_string(), json!(true));
            (Json::Object(out), done.forget)
        }
        Err(e) => {
            let code = e.code.to_string();
            audits.extend(act_told(e.audit.as_ref(), realm, &code));
            (
                json!({"ok": false, "errors": [e.message], "code": code}),
                false,
            )
        }
    }
}

/// The words a JSON reader has for what it could not read are its own.
fn unread(value: &Json) -> Json {
    let mut out = value.clone();
    let cut = |text: &mut Json| {
        if let Some(at) =
            text.as_str().and_then(|s| s.find("could not be read"))
        {
            *text = json!(text.as_str().unwrap()[..at + 17].to_string());
        }
    };
    if let Some(first) = out.pointer_mut("/errors/0") {
        cut(first);
    }
    if let Some(all) = out.as_array_mut() {
        for row in all {
            if let Some(summary) = row.get_mut("summary") {
                cut(summary);
            }
        }
    }
    out
}

#[tokio::test]
async fn a_realm_answers_as_nodes_does() {
    let Some(v) = recorded() else { return };
    let node = Arc::new(Node {
        v: v.clone(),
        now: Mutex::default(),
    });
    let states = list(&v["states"]);
    let mut d = Differences::default();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for (i, step) in list(&v["steps"]).iter().enumerate() {
        let at = |name: &str| {
            states[usize::try_from(step[name].as_u64().unwrap()).unwrap()]
                .clone()
        };
        let kind = text(&step["kind"]);
        {
            let mut now = node.now.lock().unwrap();
            now.ms = step["now"].as_f64().unwrap();
            now.state = at("before");
            now.keys = at("after");
            now.dialled.clear();
        }
        let realm = text(&step["realm"]);
        let entity = Entity::of(node.clone(), realm);
        let label = step["asked"].to_string();
        let label: String = label.chars().take(220).collect();
        let what = format!("{i} {kind} {realm} {label}");
        *kinds.entry(kind.to_string()).or_default() += 1;
        let mut audits = Vec::new();
        let mut forget = false;
        match kind {
            "ask" => {
                let ours = asked_of(&entity, step, &mut d, &mut audits).await;
                let out = &step["out"];
                let typ = text(&out["headers"]["content-type"]);
                assert_eq!(out["headers"]["cache-control"], "no-store");
                let mut theirs = json!({"status": out["status"], "type": typ,
                    "code": out["code"], "body": out["body"]});
                if typ == "application/json" {
                    theirs["body"] =
                        serde_json::from_str(text(&out["body"])).unwrap();
                }
                let mut ours = ours;
                ours.as_object_mut().unwrap().remove("headers");
                d.same(&what, &ours, &theirs);
            }
            "view" => {
                let kept: Vec<Arc<Resolution>> = {
                    let now = node.now.lock().unwrap();
                    now.kept
                        .iter()
                        .filter(|one| one.realm == realm)
                        .map(|one| one.resolution.clone())
                        .collect()
                };
                let alg = text(&step["out"]["signingAlg"]).to_string();
                let ours = entity.view(&kept, &alg).await;
                let mut theirs = object(&step["out"]);
                for (name, held) in &mut theirs {
                    let ours = ours.get(name).unwrap_or(&Json::Null);
                    d.same(&format!("{what}: {name}"), ours, held);
                }
                assert_eq!(ours.len(), theirs.len(), "{what}");
            }
            "act" => {
                let (mut ours, forgets) =
                    acted(&entity, step, &v, &mut d, &what, &mut audits).await;
                forget = forgets;
                let mut theirs = step["out"].clone();
                if step["code"] != "" {
                    theirs["code"] = step["code"].clone();
                }
                if step["asked"]["action"] == "issue-trust-mark"
                    && theirs["ok"] == true
                {
                    // The name of a mark is a digest of its signature.
                    assert_eq!(text(&ours["id"]).len(), 35);
                    ours["id"] = theirs["id"].clone();
                }
                d.same(&what, &unread(&ours), &unread(&theirs));
                // `resolve` lets go of one entity itself.
                let forgot = forget
                    || step["asked"]["action"] == "resolve"
                        && step["code"] != "STS-OIDFED-0045";
                d.same(
                    &format!("{what}: what was resolved is forgotten"),
                    &json!(forgot),
                    &step["forgot"],
                );
            }
            "automatic" => {
                let asked = &step["asked"];
                let id = text(&asked["clientId"]);
                let held = &asked["proof"];
                let proof = [
                    (Proof::Request, &held["request"]),
                    (Proof::Assertion, &held["clientAssertion"]),
                ]
                .into_iter()
                .find(|(_, jwt)| jwt.is_string())
                .map(|(proof, jwt)| (proof, text(jwt)));
                d.same(
                    &format!("{what}: wanted"),
                    &json!(entity.registers_automatically(id)),
                    &step["out"]["wanted"],
                );
                let theirs = &step["out"]["got"];
                match entity.automatic(id, proof).await {
                    Ok(made) => {
                        registered(&mut d, step, &made);
                        if theirs["ok"] == true {
                            audits.push(registered_told(&made));
                            d.same(
                                &what,
                                &json!({"ok": true, "expiresAt":
                                    made.expires_s, "anchor":
                                    made.trust_anchor}),
                                theirs,
                            );
                        } else {
                            // Refused by the register, which is another's.
                            assert_eq!(theirs["code"], "STS-REG-0070");
                            audits.extend(list(&step["audit"]).iter().cloned());
                        }
                    }
                    Err(e) => {
                        audits.extend(refusal_told(&e));
                        d.same(
                            &what,
                            &json!({"ok": false,
                                "code": e.denied.code.to_string(),
                                "error": e.denied.error,
                                "description": e.denied.why,
                                "status": e.denied.status}),
                            theirs,
                        );
                    }
                }
            }
            other => panic!("no such step: {other}"),
        }
        // A key is minted, and told of, by the host.
        let asked_for: Json = list(&step["audit"])
            .iter()
            .filter(|row| row["category"] != "service")
            .cloned()
            .collect();
        d.same(
            &format!("{what}: the audit"),
            &unread(&json!(audits)),
            &unread(&asked_for),
        );
        let mut now = node.now.lock().unwrap();
        d.same(
            &format!("{what}: what was dialled"),
            &json!(now.dialled),
            &step["dialled"],
        );
        if forget {
            *now.generation.entry(realm.to_string()).or_default() += 1;
            now.kept.retain(|one| one.realm != realm);
        }
    }
    eprintln!("{kinds:?}: {} compared with Node", d.looked);
    let shown: Vec<String> = d
        .found
        .iter()
        .take(40)
        .map(|one| one.chars().take(1500).collect())
        .collect();
    assert!(
        d.found.is_empty(),
        "{} of {} differ\n{}",
        d.found.len(),
        d.looked,
        shown.join("\n")
    );
}

#[tokio::test]
async fn this_service_is_the_relying_party_nodes_is() {
    let Some(v) = recorded() else { return };
    let node = Arc::new(Node {
        v: v.clone(),
        now: Mutex::default(),
    });
    let parties = &v["parties"];
    let ours = text(&parties["ours"]);
    let now_s = (parties["now"].as_f64().unwrap() / 1000.0).floor();
    {
        let mut now = node.now.lock().unwrap();
        now.state = list(&v["states"])[0].clone();
        now.ms = parties["now"].as_f64().unwrap();
    }
    let entity = Entity::of(node, "default");
    let mut d = Differences::default();
    for one in list(&parties["which"]) {
        d.same(
            &format!("federated {one}"),
            &json!(rp::is_federated(&one["record"])),
            &one["federated"],
        );
    }
    for one in list(&parties["lists"]) {
        let base = text(&one["base"]);
        let made = rp::metadata(
            list(&one["records"]),
            |r| format!("{base}/federation/acs/{}", text(&r["fedId"])),
            Some(&one["jwk"]),
        );
        d.same("metadata", &made.unwrap_or_default(), &one["out"]);
    }
    let relationship = object(&parties["relationship"]);
    for one in list(&parties["effective"]) {
        if one["metadata"].is_null() {
            continue; // Nothing resolved: `the script` has that refusal.
        }
        let chain = Chain {
            jwts: Vec::new(),
            claims: vec![json!({"jwks": parties["keys"]})],
            subject: String::new(),
            anchor: String::new(),
            exp: 0.0,
            metadata: object(&one["metadata"]),
            policy: Object::new(),
        };
        let what = format!("effective {}", one["metadata"]);
        let out = &one["out"];
        match entity.effective_through(&relationship, &chain).await {
            Err(e) => d.same(
                &what,
                &json!({"ok": false, "code": e.code.to_string(),
                    // Why nothing was answered is said here, and not there.
                    "why": e.why.trim_end_matches(" nobody answers")}),
                out,
            ),
            Ok(mut made) => {
                // The entity here is a realm of the recording.
                made.insert("fedClientId".to_string(), json!(ours));
                let mut both = [made.clone(), object(&out["record"])];
                for held in &mut both {
                    let keys = held.get("fedJwks").map(text).unwrap_or("");
                    let keys = serde_json::from_str(keys).unwrap_or(json!(""));
                    held.insert("fedJwks".to_string(), keys);
                }
                let [a, b] = both;
                d.same(&what, &Json::Object(a), &Json::Object(b));
                let given: Vec<(String, String)> = [
                    ("client_id", ours),
                    ("response_type", "code"),
                    ("scope", "openid"),
                    ("state", "a b"),
                ]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .to_vec();
                let without_jti = |mut claims: Object| {
                    assert_eq!(
                        claims.remove("jti").map(|j| text(&j).len()),
                        Some(36)
                    );
                    Json::Object(claims)
                };
                let node_url = url::Url::parse(text(&one["url"])).unwrap();
                let request = node_url
                    .query_pairs()
                    .find(|(k, _)| k == "request")
                    .unwrap()
                    .1
                    .to_string();
                let claims = rp::request_claims(&made, &given, now_s).unwrap();
                d.same(
                    &format!("{what}: the request object"),
                    &without_jti(claims),
                    &without_jti(object(
                        &serde_json::from_str(&request).unwrap(),
                    )),
                );
                d.same(
                    &format!("{what}: the URL"),
                    &json!(rp::authorization_url(&made, &given, &request)),
                    &one["url"],
                );
                d.same(
                    &format!("{what}: the assertion"),
                    &without_jti(rp::assertion_claims(&made, now_s).unwrap()),
                    &without_jti(object(&one["assertion"])),
                );
            }
        }
    }
    eprintln!("the relying party: {} compared with Node", d.looked);
    assert!(d.found.is_empty(), "{}", d.found.join("\n"));
}
