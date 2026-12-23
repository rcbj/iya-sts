// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/scim/v2` whole: every route over one small directory, held to what
//! Node answered (`scim-node.json`'s `service`), and many changes to one
//! entry at once.

mod support;

use std::sync::{Arc, Barrier, Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_scim::auth::Presented;
use sts_scim::endpoint::{Answer, Call, Endpoint, BASE};
use sts_scim::service::{Method, Request};
use sts_scim::store::Settings;
use support::{
    auth_settings, endpoint, rows, s, seed, vectors, Plain, State, World,
};

fn method(name: &str) -> Method {
    match name {
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "PATCH" => Method::Patch,
        "DELETE" => Method::Delete,
        _ => Method::Get,
    }
}

fn is_app(name: &str) -> bool {
    name.ends_with("app")
}

// One request, as this name: `x:` over Basic, or an application's token.
fn ask(
    service: &Endpoint,
    name: &str,
    verb: &str,
    url: &str,
    query: Vec<(String, String)>,
    body: &str,
    more: (Option<&str>, bool),
) -> Answer {
    use base64::Engine;
    let pair =
        base64::engine::general_purpose::STANDARD.encode(format!("{name}:x"));
    let authorization = if is_app(name) {
        format!("Bearer {name}")
    } else {
        format!("Basic {pair}")
    };
    let sent = Presented {
        method: verb,
        target: url,
        base: "https://sts.example",
        authorization: Some(&authorization),
        cookie: None,
        dpop: None,
        address: None,
        connection: &Plain,
    };
    let mut settings = auth_settings();
    settings.enabled = more.1;
    let segments: Vec<&str> =
        url.split('/').skip(1).filter(|p| !p.is_empty()).collect();
    let verb = method(verb);
    let request = Request {
        method: verb,
        base: "https://sts.example".to_string(),
        query,
        body: body.to_string(),
    };
    let call = Call::of(verb, &segments);
    service.answer(&settings, &sent, more.0, &call, &request)
}

fn world(asked: &Json) -> (Endpoint, Arc<Mutex<State>>) {
    let is = |name: &str| asked[name] != json!(false);
    let limit = |name: &str, or: u64| {
        let said = asked["limits"][name].as_u64().unwrap_or(or);
        usize::try_from(said).unwrap_or_default()
    };
    let state = State {
        windowed: asked["windowed"] == json!(true),
        ..seed()
    };
    let state = Arc::new(Mutex::new(state));
    let world = World {
        state: state.clone(),
        settings: Settings {
            enabled: is("enabled"),
            invent_on_create: is("invent"),
            max_results: 5,
            bulk_max_operations: limit("operations", 5),
            bulk_max_payload_size: limit("payload", 100_000),
            protect_administrators: is("protect"),
            security_group: "secadmins".to_string(),
        },
    };
    (endpoint(world), state)
}

// A body whose sentence is the engine's own, without it: the status, the
// keyword and the code are compared all the same.
fn settled(body: &Json) -> Json {
    const ENGINES: [&str; 3] = [
        "The request body is not JSON: ",
        "tokens[0]?.value.split is not a function",
        "The filter expression could not be read",
    ];
    let text = s(body);
    let at = ENGINES.iter().filter_map(|e| text.find(e)).min();
    json!(at.map_or(text, |at| &text[..at]))
}

// Two values as text, from a little before where they part.
fn parted(a: &Json, b: &Json) -> (String, String) {
    let text = |v: &Json| -> Vec<char> {
        let words: Vec<String> = v
            .to_string()
            .replace("\\n", " ")
            .split_whitespace()
            .map(str::to_string)
            .collect();
        words.join(" ").chars().collect()
    };
    let (a, b) = (text(a), text(b));
    let same = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let from = |t: &[char]| -> String {
        t.iter().skip(same.saturating_sub(60)).take(220).collect()
    };
    (from(&a), from(&b))
}

#[test]
fn every_route_answers_as_nodes() {
    let Some(all) = vectors("service") else {
        eprintln!("no vectors: skipped");
        return;
    };
    let mut differences = 0;
    for one in rows(&all["cases"]) {
        let (asked, answer) = (&one["asked"], &one["answer"]);
        let (service, state) = world(asked);
        let query = rows(&asked["query"])
            .iter()
            .map(|p| (s(&p[0]).to_string(), s(&p[1]).to_string()))
            .collect();
        let got = ask(
            &service,
            s(&asked["as"]),
            s(&asked["method"]),
            s(&asked["where"]),
            query,
            s(&asked["body"]),
            (asked["ifMatch"].as_str(), asked["enabled"] != json!(false)),
        );
        let state = state.lock().unwrap_or_else(PoisonError::into_inner);
        let location = got.headers.iter().find(|(k, _)| k == "Location");
        let mine = json!({
            "status": got.status,
            "body": settled(&json!(got.body)),
            "location": location.map(|(_, v)| v),
            "code": got.code.map(|c| c.as_str()),
            "settled": state.settled,
            "entries": state.entries,
            "audits": state.audits,
        });
        let audits: Vec<Json> = rows(&one["audits"])
            .iter()
            .map(|a| {
                let mut a = a.clone();
                if let Some(a) = a.as_object_mut() {
                    a.shift_remove("summary");
                }
                a
            })
            .collect();
        let theirs = json!({
            "status": answer["status"],
            "body": settled(&answer["body"]),
            "location": answer["location"],
            "code": answer["code"],
            "settled": one["settled"],
            "entries": one["entries"],
            "audits": audits,
        });
        let differs: Vec<&str> = mine
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.as_str())
            .filter(|k| mine[*k] != theirs[*k])
            .collect();
        if !differs.is_empty() {
            differences += 1;
            if differences <= 25 {
                eprintln!(
                    "{} {} as {} {:.300}",
                    s(&asked["method"]),
                    s(&asked["url"]),
                    s(&asked["as"]),
                    s(&asked["body"])
                );
                for k in differs {
                    let (node, rust) = parted(&theirs[k], &mine[k]);
                    eprintln!("  {k}\n   node {node}\n   rust {rust}");
                }
            }
        }
    }
    eprintln!("service: {} cases", rows(&all["cases"]).len());
    assert_eq!(differences, 0);
}

// Every one of many changes made at once to one group is in it at the end:
// each is written over the entry it was worked out from, or worked out
// again.
#[test]
fn changes_made_at_once_are_all_made() {
    let (service, state) = world(&json!({}));
    let ids = ["id-2", "id-3", "id-4", "id-5", "id-6", "id-7"];
    let start = Barrier::new(ids.len());
    std::thread::scope(|scope| {
        for id in ids {
            let (service, start) = (&service, &start);
            scope.spawn(move || {
                let body = json!({
                    "schemas":
                        ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [{
                        "op": "add", "path": "members",
                        "value": [{ "value": id }],
                    }],
                });
                start.wait();
                let got = ask(
                    service,
                    "admin",
                    "PATCH",
                    "/Groups/id-11",
                    Vec::new(),
                    &body.to_string(),
                    (None, true),
                );
                assert_eq!(got.status, 200, "{}", got.body);
            });
        }
    });
    let state = state.lock().unwrap_or_else(PoisonError::into_inner);
    let held = &state.entries["cn=staff,ou=groups,dc=x"]["member"];
    assert_eq!(held.len(), 2 + ids.len(), "{held:?}");
}

// Nobody is answered without a credential, whatever is asked, except by the
// documents that say which one to send.
#[test]
fn nothing_is_answered_without_a_credential() {
    let (service, _) = world(&json!({}));
    let paths = [
        "/Users",
        "/Users/id-1",
        "/Groups",
        "/Groups/id-11",
        "/Me",
        "/.search",
        "/Users/.search",
        "/Groups/.search",
        "/Bulk",
    ];
    for path in paths {
        for verb in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            let segments: Vec<&str> = path.split('/').skip(1).collect();
            let call = Call::of(method(verb), &segments);
            if matches!(call, Call::Unknown(_)) {
                continue;
            }
            let sent = Presented {
                method: verb,
                target: path,
                base: "https://sts.example",
                authorization: None,
                cookie: None,
                dpop: None,
                address: None,
                connection: &Plain,
            };
            let request = Request {
                method: method(verb),
                base: "https://sts.example".to_string(),
                query: Vec::new(),
                body: String::new(),
            };
            let got =
                service.answer(&auth_settings(), &sent, None, &call, &request);
            assert_eq!(got.status, 401, "{verb} {BASE}{path}");
            assert!(got.caller.is_none());
            assert!(got.headers.iter().any(|(k, _)| k == "WWW-Authenticate"));
        }
    }
}

/// A new `userName` is held as a created one is, and only a new one; a
/// rename to a name another node is making is refused and writes nothing.
#[test]
fn a_rename_holds_the_name() {
    let (service, state) = world(&json!({}));
    let put = |name: &str| {
        let body = json!({ "userName": name, "name": { "familyName": "F" },
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"] });
        let body = body.to_string();
        let more = (None, true);
        ask(&service, "admin", "PUT", "/Users/id-1", vec![], &body, more).status
    };
    let state = || state.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(put("alice"), 200);
    assert!(state().renames.is_empty(), "the name they have already");
    assert_eq!(put("zoe"), 200);
    assert_eq!(state().renames, ["zoe true"]);
    state().renames_taken = true;
    let before = state().entries.clone();
    assert_eq!(put("yan"), 409);
    assert_eq!(state().entries, before);
    assert_eq!(state().renames, ["zoe true"]);
}

/// A caller who loses the role between the service's look and the write is
/// refused as one who never had it, and nothing is written.
#[test]
fn a_role_lost_before_the_write_does_not_allow_it() {
    let (service, state) = world(&json!({ "protect": false }));
    let state = || state.lock().unwrap_or_else(PoisonError::into_inner);
    let sec = "uid=sec,ou=users,dc=x";
    let group = "cn=secadmins,ou=groups,dc=x";
    for (dn, id, name) in
        [(sec, "id-sec", "uid"), (group, "id-secadmins", "cn")]
    {
        let own = dn.split(['=', ',']).nth(1).unwrap_or_default();
        let mut held = sts_directory::Attributes::new();
        held.insert("entryuuid".to_string(), vec![id.to_string()]);
        held.insert(name.to_string(), vec![own.to_string()]);
        held.insert("sn".to_string(), vec!["S".to_string()]);
        state().entries.insert(dn.to_string(), held);
    }
    state().loses_role = true;
    let before = state().entries.clone();
    let user = json!({ "userName": "sec", "name": { "familyName": "T" },
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"] });
    let staff = json!({ "displayName": "secadmins", "externalId": "x",
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"] });
    let asks = [
        ("PUT", "/Users/id-sec", user.to_string()),
        ("DELETE", "/Users/id-sec", String::new()),
        ("PUT", "/Groups/id-secadmins", staff.to_string()),
        ("DELETE", "/Groups/id-secadmins", String::new()),
    ];
    for (verb, url, body) in asks {
        state().lost_role = false;
        let got =
            ask(&service, "secapp", verb, url, vec![], &body, (None, true));
        assert_eq!(got.status, 403, "{verb} {url}: {}", got.body);
        assert!(state().lost_role, "{verb} {url}: the write was reached");
        assert!(got.body.contains("Only a Security Administrator may"));
        assert_eq!(state().entries, before, "{verb} {url}");
    }
    state().loses_role = false;
    state().lost_role = false;
    let (verb, url, body) = ("DELETE", "/Users/id-sec", "");
    let got = ask(&service, "secapp", verb, url, vec![], body, (None, true));
    assert_eq!(got.status, 204, "{}", got.body);
}

/// Nor is anything written for somebody whose account was disabled after
/// their credential was checked, whatever they write.
#[test]
fn a_caller_disabled_before_the_write_writes_nothing() {
    let (service, state) = world(&json!({}));
    let state = || state.lock().unwrap_or_else(PoisonError::into_inner);
    let before = state().entries.clone();
    let user = |name: &str| {
        json!({ "userName": name, "name": { "familyName": "T" },
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"] })
        .to_string()
    };
    let group = |name: &str| {
        json!({ "displayName": name,
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"] })
        .to_string()
    };
    let asks = [
        ("POST", "/Users", user("new")),
        ("PUT", "/Users/id-1", user("alice")),
        ("DELETE", "/Users/id-1", String::new()),
        ("POST", "/Groups", group("new")),
        ("PUT", "/Groups/id-11", group("staff")),
        ("DELETE", "/Groups/id-11", String::new()),
    ];
    for (verb, url, body) in asks {
        state().is_locked_out = true;
        state().disabled = false;
        let more = (None, true);
        let got = ask(&service, "admin", verb, url, vec![], &body, more);
        assert_eq!(got.status, 403, "{verb} {url}: {}", got.body);
        assert!(got.body.contains("was disabled while"), "{}", got.body);
        assert_eq!(state().entries, before, "{verb} {url}");
    }
}
