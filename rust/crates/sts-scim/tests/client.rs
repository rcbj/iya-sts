// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The outbound client held to Node's (`scim-node.json`'s `client`): each
//! request in its order, over the answers Node was given, and what is
//! remembered after. Then what Node cannot be asked: many senders at once.

mod support;

use std::collections::VecDeque;
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_scim::client::outbound::custom_value;
use sts_scim::client::pause::{merge, Pace, Pause, State as Merged};
use sts_scim::client::provider::Remembered;
use sts_scim::client::reconcile::{Change, Reconciled};
use sts_scim::client::rules::{eq_filter, error_of, problems};
use sts_scim::client::send::{Judgement, Provisioner};
use sts_scim::client::{
    Audit, Channel, Channels, Client, ClientStore, Event, Exchange, Failure,
    Host, Kept, NoReply, Owned, Queue, Remote, Reply, Roster, Row, Secrets,
    Settings, What,
};
use sts_scim::realm_schema::{Definition, RealmAttributes};
use sts_scim::store;
use support::{rows, s, vectors, State, World};

const PROVIDER: &str = "https://sp.example/scim/v2";

#[derive(Default)]
struct Held {
    links: IndexMap<String, Remote>,
    pause: Pause,
    kept: IndexMap<String, (Row, Kept)>,
    replies: VecDeque<Json>,
    requests: Vec<Json>,
    queued: Vec<Json>,
    audits: Vec<Json>,
}

// Everything the client is given, over one case.
#[derive(Default)]
struct Fake {
    all: Mutex<Held>,
    client: Client,
    now: i64,
    tls: String,
    refused: String,
    held_back: String,
    pending: Vec<String>,
    person_doubt: bool,
    group_doubt: bool,
    definitions: Vec<Definition>,
}

impl Fake {
    fn all(&self) -> MutexGuard<'_, Held> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn key(client: &str, what: What, uuid: &str) -> String {
    format!("{client}|{}|{uuid}", what.as_str())
}

impl ClientStore for Fake {
    fn client(&self, identifier: &str) -> Option<Client> {
        (self.client.identifier == identifier).then(|| self.client.clone())
    }
    fn clients(&self) -> Vec<Client> {
        vec![self.client.clone()]
    }
    fn link(&self, client: &str, what: What, uuid: &str) -> Option<Remote> {
        self.all().links.get(&key(client, what, uuid)).cloned()
    }
    fn set_link(
        &self,
        client: &str,
        what: What,
        uuid: &str,
        link: Option<Remote>,
    ) {
        let key = key(client, what, uuid);
        let links = &mut self.all().links;
        match link {
            Some(link) => links.insert(key, link),
            None => links.shift_remove(&key),
        };
    }
    fn links(&self, client: &str, what: What) -> Vec<(String, Remote)> {
        let prefix = key(client, what, "");
        let all = self.all();
        let of = all.links.iter();
        of.filter_map(|(k, link)| {
            Some((k.strip_prefix(&prefix)?.to_string(), link.clone()))
        })
        .collect()
    }
    fn pause(&self, _client: &str) -> Pause {
        self.all().pause.clone()
    }
    fn swap_pause(&self, _client: &str, read: &Pause, next: &Pause) -> bool {
        let mut all = self.all();
        if all.pause != *read {
            return false;
        }
        all.pause = next.clone();
        true
    }
    fn kept(
        &self,
        client: &str,
        what: What,
        uuid: &str,
    ) -> Option<(String, Kept)> {
        let all = self.all();
        let held = all.kept.get(&key(client, what, uuid));
        held.map(|(row, why)| (row.name.clone(), why.clone()))
    }
    fn set_kept(&self, row: &Row, kept: Option<Kept>) {
        let held = &mut self.all().kept;
        match kept {
            Some(kept) => held.insert(row.id(), (row.clone(), kept)),
            None => held.shift_remove(&row.id()),
        };
    }
    fn all_kept(&self, _client: &str) -> Vec<Row> {
        self.all().kept.values().map(|k| k.0.clone()).collect()
    }
    fn reconciled(&self, _client: &str, _at: i64, _how: &Reconciled) {}
    fn reconciled_at(&self, _client: &str) -> i64 {
        0
    }
}

impl Queue for Fake {
    fn enqueue(&self, row: Row) {
        let what = row.what.as_str();
        let row = json!([row.client, what, row.uuid, row.name]);
        self.all().queued.push(row);
    }
    fn is_pending(&self, row_id: &str) -> bool {
        self.pending.iter().any(|one| one == row_id)
    }
}

impl Roster for Fake {
    fn administers(&self, user_name: &str) -> Result<Vec<String>, String> {
        let held: &[&str] = match user_name {
            "doubt" if self.person_doubt => return Err("away".to_string()),
            "boss" => &["SECURITY_ADMIN", "ADMIN_READ"],
            "root" => &["bootstrap", "ADMIN_WRITE"],
            _ => &[],
        };
        Ok(held.iter().map(|r| r.to_string()).collect())
    }
    fn role_group_of(&self, group: &str) -> Result<Option<String>, String> {
        if group.contains("odd") && self.group_doubt {
            return Err("away".to_string());
        }
        let name = group.strip_prefix("cn=").unwrap_or(group);
        let admins = name == "admins" || name.starts_with("admins,");
        Ok(admins.then(|| "ADMIN_WRITE".to_string()))
    }
}

impl Secrets for Fake {
    fn password(&self, _client: &str) -> String {
        "pä:ss".to_string()
    }
    fn oauth_client_secret(&self, _client: &str) -> String {
        "s&cret +%".to_string()
    }
}

struct Line(Arc<Fake>);

struct Lines(Arc<Fake>);

impl Channels for Lines {
    fn open(&self, _client: &Client) -> Result<Box<dyn Channel>, String> {
        if !self.0.tls.is_empty() {
            return Err(self.0.tls.clone());
        }
        Ok(Box::new(Line(self.0.clone())))
    }
    fn held_back(&self, _what: &str) -> Option<String> {
        Some(self.0.held_back.clone()).filter(|why| !why.is_empty())
    }
}

impl Channel for Line {
    fn send(&self, request: &Exchange<'_>) -> Result<Reply, NoReply> {
        if !self.0.refused.is_empty() {
            return Err(NoReply {
                how: Failure::Url,
                code: Some(codes::STS_SCIMC_0036),
                why: format!("the host cannot be dialled: {}", self.0.refused),
            });
        }
        let headers: serde_json::Map<String, Json> = request
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        let mut all = self.0.all();
        all.requests.push(json!({
            "method": request.method,
            "url": request.url,
            "headers": headers,
            "body": request.body,
        }));
        let lost = |how, why: &str| NoReply {
            how,
            code: None,
            why: why.to_string(),
        };
        let Some(reply) = all.replies.pop_front() else {
            return Err(lost(Failure::Build, "one request too many"));
        };
        match s(&reply["kind"]) {
            "timeout" => Err(lost(Failure::Timeout, s(&reply["why"]))),
            "network" => Err(lost(Failure::Network, s(&reply["why"]))),
            _ => Ok(Reply {
                status: reply["status"]
                    .as_u64()
                    .and_then(|n| n.try_into().ok())
                    .unwrap_or_default(),
                headers: reply["headers"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| (k.clone(), s(v).to_string()))
                    .collect(),
                text: s(&reply["text"]).to_string(),
            }),
        }
    }
}

impl Host for Fake {
    fn now_ms(&self) -> i64 {
        self.now
    }
    fn random(&self) -> f64 {
        0.5
    }
}

impl Audit for Fake {
    fn happened(&self, event: &Event) {
        let row = json!({
            "action": event.action,
            "outcome": event.outcome,
            "code": event.code.map(|c| c.as_str()),
            "target": event.target,
            "summary": event.summary,
        });
        self.all().audits.push(row);
    }
}

impl RealmAttributes for Fake {
    fn definitions(&self) -> Vec<Definition> {
        self.definitions.clone()
    }
    fn required(&self) -> Option<Vec<String>> {
        None
    }
    fn check_values(
        &self,
        _name: &str,
        values: &[String],
    ) -> Result<Vec<String>, String> {
        Ok(values.to_vec())
    }
}

fn client_of(v: &Json) -> Client {
    let t = |name: &str| s(&v[name]).to_string();
    let list = |name: &str| -> Vec<String> {
        rows(&v[name])
            .iter()
            .map(|one| s(one).to_string())
            .collect()
    };
    let yes = |name: &str| v[name] == json!(true);
    Client {
        identifier: t("identifier"),
        enabled: yes("enabled"),
        base_url: t("baseUrl"),
        auth_method: t("authMethod"),
        username: t("username"),
        password_set: yes("passwordSet"),
        token_endpoint: t("tokenEndpoint"),
        oauth_client_id: t("oauthClientId"),
        oauth_client_secret_set: yes("oauthClientSecretSet"),
        oauth_client_auth: t("oauthClientAuth"),
        oauth_scope: t("oauthScope"),
        oauth_resource: t("oauthResource"),
        tls_source: t("tlsSource"),
        tls_certificate: t("tlsCertificate"),
        tls_private_key_set: yes("tlsPrivateKeySet"),
        scope_mode: t("scopeMode"),
        scope_groups: list("scopeGroups"),
        scope_filter: t("scopeFilter"),
        group_mode: t("groupMode"),
        groups: list("groups"),
        deprovision: t("deprovision"),
        reconcile_minutes: t("reconcileMinutes"),
        max_requests_per_second: t("maxRequestsPerSecond"),
    }
}

fn what_of(v: &Json) -> What {
    if v == "Group" {
        What::Group
    } else {
        What::User
    }
}

fn remote_of(v: &Json) -> Remote {
    let t = |name: &str| s(&v[name]).to_string();
    let owned = v["owned"].as_object().into_iter().flatten();
    Remote {
        remote_id: t("remoteId"),
        etag: t("etag"),
        inactive: v["inactive"] == json!(true),
        dn: t("dn"),
        name: t("name"),
        owned: owned
            .map(|(k, v)| {
                let many = v == "many";
                (k.clone(), if many { Owned::Many } else { Owned::One })
            })
            .collect(),
        members: rows(&v["members"])
            .iter()
            .map(|one| s(one).to_string())
            .collect(),
    }
}

fn pause_of(v: &Json) -> Pause {
    let n = |name: &str| v[name].as_i64().unwrap_or_default();
    Pause {
        failures: n("failures"),
        paused_until: n("pausedUntil"),
        probe: s(&v["probe"]).to_string(),
        probe_at: n("probeAt"),
        run: n("run"),
    }
}

fn kept_of(v: &Json) -> Kept {
    let roles: Vec<String> =
        rows(&v["roles"]).iter().map(|r| s(r).to_string()).collect();
    match s(&v["reason"]) {
        "bootstrap-administrator" => Kept::Bootstrap(roles),
        "console-role" => Kept::ConsoleRole(roles),
        "role-group" => Kept::RoleGroup(roles.concat()),
        _ => Kept::NotKnown,
    }
}

fn settings_of(one: &Json) -> Settings {
    let n = |name: &str| one["settings"][name].as_i64().unwrap_or_default();
    Settings {
        http_allowed: one["http"] == json!(true),
        backoff_ms: n("backoffMs"),
        max_backoff_ms: n("maxBackoffMs"),
        etag_retries: u32::try_from(n("etagRetries")).unwrap_or_default(),
        page_size: n("pageSize"),
    }
}

fn directory(entries: &Json) -> World {
    let mut state = State::default();
    for (dn, held) in entries.as_object().into_iter().flatten() {
        let held = held.as_object().into_iter().flatten();
        let held = held
            .map(|(k, v)| {
                let v = rows(v).iter().map(|one| s(one).to_string());
                (k.clone(), v.collect())
            })
            .collect();
        state.entries.insert(dn.clone(), held);
    }
    World {
        state: Arc::new(Mutex::new(state)),
        settings: store::Settings {
            enabled: true,
            invent_on_create: false,
            max_results: 5,
            bulk_max_operations: 5,
            bulk_max_payload_size: 5,
            protect_administrators: true,
            security_group: String::new(),
        },
    }
}

fn provisioner(fake: &Arc<Fake>, entries: &Json) -> Provisioner {
    Provisioner {
        directory: Arc::new(directory(entries)),
        attributes: fake.clone(),
        roster: fake.clone(),
        store: fake.clone(),
        queue: fake.clone(),
        channels: Arc::new(Lines(fake.clone())),
        secrets: fake.clone(),
        host: fake.clone(),
        audit: fake.clone(),
        remembered: Remembered::default(),
    }
}

fn fake_of(one: &Json, all: &Json) -> Fake {
    let mut held = Held {
        pause: pause_of(&one["pause"]),
        replies: rows(&one["replies"]).iter().cloned().collect(),
        ..Held::default()
    };
    for (k, v) in one["links"].as_object().into_iter().flatten() {
        held.links.insert(k.clone(), remote_of(v));
    }
    let client = client_of(&one["client"]);
    for (k, v) in one["kept"].as_object().into_iter().flatten() {
        let row = Row {
            client: client.identifier.clone(),
            what: what_of(&v["type"]),
            uuid: s(&v["uuid"]).to_string(),
            name: s(&v["name"]).to_string(),
        };
        held.kept.insert(k.clone(), (row, kept_of(v)));
    }
    let t = |name: &str| s(&one[name]).to_string();
    Fake {
        all: Mutex::new(held),
        client,
        now: all["now"].as_i64().unwrap_or_default(),
        tls: t("tls"),
        refused: t("refused"),
        held_back: String::new(),
        pending: rows(&one["pending"])
            .iter()
            .map(|p| s(p).to_string())
            .collect(),
        person_doubt: one["doubt"]["person"] == json!(true),
        group_doubt: one["doubt"]["group"] == json!(true),
        definitions: rows(&all["definitions"])
            .iter()
            .map(|d| Definition {
                name: s(&d["name"]).to_string(),
                label: s(&d["label"]).to_string(),
                syntax: s(&d["syntax"]).to_string(),
                multi: d["multi"] == json!(true),
                description: s(&d["description"]).to_string(),
            })
            .collect(),
    }
}

// What one act came to, in the vectors' words.
fn act(
    provisioner: &Provisioner,
    fake: &Fake,
    settings: &Settings,
    one: &Json,
) -> (Json, Json) {
    match s(&one["act"]) {
        "reconcile" => {
            let r = provisioner.reconcile(&fake.client, settings);
            let mine = json!({
                "ok": r.ok, "users": r.users, "groups": r.groups,
                "deprovisioned": r.deprovisioned, "why": r.why,
            });
            (mine, one["answer"].clone())
        }
        "observe" => {
            let event = &one["event"];
            let membership = event["kind"] == "membership";
            provisioner.observe(&Change {
                dn: s(&event["dn"]).to_string(),
                uuid: s(&one["uuid"]).to_string(),
                deleted: event["kind"] == "deleted",
                user_name: s(&event["username"]).to_string(),
                group: event["group"]
                    .as_str()
                    .filter(|_| membership)
                    .map(str::to_string),
            });
            (json!(null), json!(null))
        }
        _ => {
            let row = Row {
                client: fake.client.identifier.clone(),
                what: what_of(&one["row"]["type"]),
                uuid: s(&one["row"]["uuid"]).to_string(),
                name: s(&one["row"]["name"]).to_string(),
            };
            let pauses = provisioner.pauses(settings);
            let hold = pauses.hold_until(&row, fake.now).unwrap_or(0);
            let mine = match provisioner.deliver(&row, settings) {
                Judgement::Done(status) => {
                    json!({ "ok": true, "hold": hold, "status": status })
                }
                Judgement::NotDone {
                    retry,
                    status,
                    code,
                    why,
                    retry_after_ms,
                } => {
                    let tries = one["tries"].as_i64().unwrap_or_default();
                    json!({
                        "ok": false, "hold": hold, "status": status,
                        "retry": retry, "code": code.as_str(), "why": why,
                        "after": retry_after_ms,
                        "delay": pauses.retry_delay(tries, retry_after_ms),
                    })
                }
            };
            let judged = &one["judgement"];
            let theirs = if judged["ok"] == json!(true) {
                json!({
                    "ok": true, "hold": one["hold"], "status": one["status"],
                })
            } else {
                // Not a number, and before now, are both no wait.
                let after = judged["patch"]["retryAfterMs"].as_i64();
                json!({
                    "ok": false, "hold": one["hold"],
                    "status": one["status"], "retry": judged["retry"],
                    "code": judged["code"], "why": judged["why"],
                    "after": after.unwrap_or(0).max(0),
                    "delay": one["delay"],
                })
            };
            (mine, theirs)
        }
    }
}

#[test]
fn every_delivery_asks_what_nodes_asks() {
    let Some(all) = vectors("client") else {
        eprintln!("no vectors: skipped");
        return;
    };
    let (mut asked, mut wrong) = (0, Vec::new());
    for (at, one) in rows(&all["cases"]).iter().enumerate() {
        let fake = Arc::new(fake_of(one, &all));
        let provisioner = provisioner(&fake, &one["entries"]);
        let settings = settings_of(one);
        let mut same = |what: &str, mine: Json, theirs: Json| {
            asked += 1;
            if mine != theirs {
                wrong.push(format!(
                    "case {at} {what}\n  node {theirs}\n  rust {mine}"
                ));
            }
        };
        for one in rows(&one["acts"]) {
            let (mine, theirs) = act(&provisioner, &fake, &settings, one);
            same("answer", mine, theirs);
        }
        let held = fake.all();
        same("queued", json!(held.queued), one["queued"].clone());
        same("audits", json!(held.audits), one["audits"].clone());
        let theirs = rows(&one["requests"]);
        same("requests", json!(held.requests.len()), json!(theirs.len()));
        for (mine, theirs) in held.requests.iter().zip(theirs) {
            same("request", mine.clone(), theirs.clone());
        }
        let after = &one["after"];
        let mut links = IndexMap::new();
        for (k, v) in after["links"].as_object().into_iter().flatten() {
            links.insert(k.clone(), remote_of(v));
        }
        let text = |links: &IndexMap<String, Remote>| {
            let mut all: Vec<String> = links
                .iter()
                .map(|(k, v)| {
                    let mut owned: Vec<_> = v.owned.iter().collect();
                    owned.sort_by_key(|(k, _)| k.to_string());
                    let plain = Remote {
                        owned: IndexMap::new(),
                        ..v.clone()
                    };
                    format!("{k} {plain:?} {owned:?}")
                })
                .collect();
            all.sort();
            json!(all)
        };
        let (mine, theirs) = (text(&held.links), text(&links));
        for (mine, theirs) in rows(&mine).iter().zip(rows(&theirs)) {
            same("link", mine.clone(), theirs.clone());
        }
        same("links", json!(held.links.len()), json!(links.len()));
        let pause = format!("{:?}", pause_of(&after["pause"]));
        same("pause", json!(format!("{:?}", held.pause)), json!(pause));
        let mut kept: Vec<String> = Vec::new();
        for (k, v) in after["kept"].as_object().into_iter().flatten() {
            kept.push(format!("{k} {:?}", kept_of(v)));
        }
        let ours = held.kept.iter().map(|(k, v)| format!("{k} {:?}", v.1));
        let mut ours: Vec<String> = ours.collect();
        kept.sort();
        ours.sort();
        same("kept out", json!(ours), json!(kept));
    }
    eprintln!("client: {asked} compared");
    assert!(
        wrong.is_empty(),
        "{} of {asked} differ\n{}",
        wrong.len(),
        wrong[..wrong.len().min(14)].join("\n")
    );
}

// A sentence without the filter library's own words.
fn settled(problem: &str) -> &str {
    let cut = "(RFC 4515): ";
    problem
        .find(cut)
        .map_or(problem, |at| &problem[..at + cut.len()])
}

#[test]
fn the_rules_are_nodes() {
    let Some(all) = vectors("client") else {
        eprintln!("no vectors: skipped");
        return;
    };
    let rules = &all["rules"];
    let mut asked = 0;
    let mut same = |what: &Json, mine: Json, theirs: &Json| {
        asked += 1;
        assert_eq!(&mine, theirs, "{what}");
    };
    for one in rows(&rules["problems"]) {
        let c = client_of(&one["client"]);
        for (http, theirs) in [true, false].iter().zip(rows(&one["answers"])) {
            let mine = problems(&c, *http);
            let mine: Vec<&str> = mine.iter().map(|p| settled(p)).collect();
            let theirs: Vec<&str> =
                rows(theirs).iter().map(|p| settled(s(p))).collect();
            same(&one["client"], json!(mine), &json!(theirs));
        }
    }
    for one in rows(&rules["errors"]) {
        let (status, kind) = error_of(Some(&one["body"]));
        let mine = json!({ "status": status, "scimType": kind });
        same(&one["body"], mine, &one["answer"]);
    }
    for one in rows(&rules["values"]) {
        let mine = custom_value(s(&one["kind"]), &one["value"]);
        same(one, json!(mine), &one["answer"]);
    }
    for one in rows(&rules["filters"]) {
        let mine = eq_filter("userName", s(&one["value"]));
        same(one, json!(mine), &one["answer"]);
    }
    let state = |v: &Json| Merged {
        pause: pause_of(v),
        last_reconcile_at: v["lastReconcileAt"].as_i64().unwrap_or_default(),
        last_reconcile: v["lastReconcile"].clone(),
    };
    for one in rows(&rules["merges"]) {
        let (mine, theirs) = (state(&one["mine"]), state(&one["theirs"]));
        let merged = state(&one["merged"]);
        assert_eq!(merge(&mine, &theirs), merged, "{one}");
        assert_eq!(merge(&theirs, &mine), merged, "{one}, the other way");
        asked += 1;
    }
    eprintln!("client rules: {asked} compared");
}

fn plain() -> Client {
    Client {
        identifier: "app".to_string(),
        enabled: true,
        base_url: PROVIDER.to_string(),
        auth_method: "basic".to_string(),
        username: "u".to_string(),
        password_set: true,
        tls_source: "none".to_string(),
        scope_mode: "all".to_string(),
        group_mode: "none".to_string(),
        deprovision: "deactivate".to_string(),
        reconcile_minutes: "0".to_string(),
        ..Client::default()
    }
}

const SETTINGS: Settings = Settings {
    http_allowed: false,
    backoff_ms: 1000,
    max_backoff_ms: 60_000,
    etag_retries: 1,
    page_size: 100,
};

const ANN: &str = "00000000-0000-4000-8000-000000000001";

fn one_person(name: &str) -> Json {
    let dn = format!("uid={name},ou=users,dc=x");
    json!({ dn: { "entryuuid": [ANN], "uid": [name], "sn": ["S"] } })
}

fn row(uuid: &str) -> Row {
    Row {
        client: "app".to_string(),
        what: What::User,
        uuid: uuid.to_string(),
        name: String::new(),
    }
}

fn reply(status: u16, body: &Json) -> Json {
    json!({ "status": status, "headers": {}, "text": body.to_string() })
}

// Nobody who administers the realm, and nobody it is not known of, is in
// any request, whatever the definition says.
#[test]
fn an_administrator_is_never_sent() {
    for (name, doubt) in [("boss", false), ("root", false), ("doubt", true)] {
        for scope in ["all", "groups", "filter"] {
            let fake = Arc::new(Fake {
                client: Client {
                    scope_mode: scope.to_string(),
                    scope_groups: vec!["g".to_string()],
                    scope_filter: "(uid=*)".to_string(),
                    ..plain()
                },
                person_doubt: doubt,
                ..Fake::default()
            });
            let provisioner = provisioner(&fake, &one_person(name));
            let done = provisioner.deliver(&row(ANN), &SETTINGS);
            let retried =
                matches!(done, Judgement::NotDone { retry: true, .. });
            assert_eq!(retried, doubt && scope != "groups", "{done:?}");
            let posted = |r: &Json| r["method"] != "GET";
            assert!(!fake.all().requests.iter().any(posted));
        }
    }
}

// A service provider without PATCH that answers a read with no resource has
// deactivated nobody, and it is not written down that it did.
#[test]
fn nobody_is_taken_to_be_deactivated_who_was_not() {
    let config = json!({ "patch": { "supported": false } });
    let replies = [
        reply(200, &config),
        reply(200, &json!({ "Resources": [] })),
        json!({ "status": 200, "headers": {}, "text": "" }),
    ];
    let fake = Arc::new(Fake {
        client: plain(),
        ..Fake::default()
    });
    let link = Remote {
        remote_id: "r1".to_string(),
        ..Remote::default()
    };
    fake.set_link("app", What::User, ANN, Some(link.clone()));
    fake.all().replies.extend(replies);
    let provisioner = provisioner(&fake, &json!({}));
    let done = provisioner.deliver(&row(ANN), &SETTINGS);
    assert!(matches!(done, Judgement::NotDone { .. }), "{done:?}");
    assert_eq!(fake.link("app", What::User, ANN), Some(link));
}

// Nothing is changed at the service provider while a unit of work is open.
#[test]
fn an_open_unit_of_work_sends_no_change() {
    let fake = Arc::new(Fake {
        client: plain(),
        held_back: "a unit of work is open".to_string(),
        ..Fake::default()
    });
    let config = json!({ "filter": { "supported": false } });
    fake.all().replies.push_back(reply(200, &config));
    fake.all().replies.push_back(reply(200, &json!([])));
    let provisioner = provisioner(&fake, &one_person("ann"));
    let done = provisioner.deliver(&row(ANN), &SETTINGS);
    let Judgement::NotDone { code, retry, .. } = done else {
        panic!("{done:?}");
    };
    assert_eq!((code, retry), (codes::STS_STORE_0212, true));
    assert_eq!(fake.all().requests.len(), 2);
}

// Sixteen senders find the pause over at one moment: one is the probe, and
// the others wait for it.
#[test]
fn one_sender_tries_for_the_others() {
    for _ in 0..100 {
        let ids: Vec<Row> = (0..16).map(|n| row(&format!("u{n}"))).collect();
        let fake = Arc::new(Fake {
            client: plain(),
            now: 50,
            pending: ids.iter().map(Row::id).collect(),
            ..Fake::default()
        });
        fake.all().pause = Pause {
            failures: 3,
            paused_until: 10,
            run: 1,
            ..Pause::default()
        };
        let provisioner = provisioner(&fake, &json!({}));
        let start = Barrier::new(ids.len());
        let free: usize = std::thread::scope(|scope| {
            let all: Vec<_> = ids
                .iter()
                .map(|row| {
                    let (provisioner, start) = (&provisioner, &start);
                    scope.spawn(move || {
                        start.wait();
                        let pauses = provisioner.pauses(&SETTINGS);
                        usize::from(pauses.hold_until(row, 50).is_none())
                    })
                })
                .collect();
            all.into_iter().filter_map(|t| t.join().ok()).sum()
        });
        assert_eq!(free, 1);
    }
}

// Every failure counted at once is counted.
#[test]
fn no_failure_is_lost() {
    let fake = Arc::new(Fake {
        client: plain(),
        ..Fake::default()
    });
    let provisioner = provisioner(&fake, &json!({}));
    let start = Barrier::new(16);
    std::thread::scope(|scope| {
        for n in 0..16 {
            let (provisioner, start) = (&provisioner, &start);
            scope.spawn(move || {
                start.wait();
                let pauses = provisioner.pauses(&SETTINGS);
                pauses.struggled(&row(&format!("u{n}")), 0);
            });
        }
    });
    assert_eq!(fake.all().pause.failures, 16);
}

// Requests made at once are spaced out: no two get one place.
#[test]
fn no_two_requests_get_one_place() {
    let pace = Pace::default();
    let client = Client {
        max_requests_per_second: "100".to_string(),
        ..plain()
    };
    let start = Barrier::new(16);
    let mut waits: Vec<f64> = std::thread::scope(|scope| {
        let all: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    pace.take("default", &client, 5000)
                })
            })
            .collect();
        all.into_iter().filter_map(|t| t.join().ok()).collect()
    });
    waits.sort_by(f64::total_cmp);
    let wanted: Vec<f64> = (0..16).map(|n| f64::from(n) * 10.0).collect();
    assert_eq!(waits, wanted);
    assert_eq!(pace.take("default", &plain(), 5000), 0.0);
}

// A request prints without what it carries.
#[test]
fn an_exchange_prints_without_its_credential() {
    let headers = [("Authorization".to_string(), "Basic hidden".to_string())];
    let text = format!(
        "{:?}",
        Exchange {
            url: PROVIDER,
            method: "POST",
            headers: &headers,
            body: Some("client_secret=hidden"),
            paced: false,
        }
    );
    assert!(!text.contains("hidden"), "{text}");
}
