// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! User-Managed Access without a socket, against Node as it is now:
//! `uma-node.json`, which `tests/tools/uma-vectors.js` writes over Node's
//! own modules. Held to it: how a resource description and a permission
//! request are read, the claims gathered, what a client's scope adds, the
//! share a form asks for and its refusals, and the owner's document, byte
//! for byte, as shares, an approval and a withdrawal change it. The
//! directory is `STS_CRYPTO_VECTORS`, never committed; with it unset this
//! test says so and passes.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::path::Path;

use serde_json::{json, Value as Json};
use sts_uma::owner_policy::{self, Names, Recipient, Share};
use sts_uma::permissions::{self, Permission};
use sts_uma::refusal::Refusal;
use sts_uma::{claims, description};
use sts_xacml::policy::{Policy, PolicyNode};

fn vectors() -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        assert!(
            std::env::var("STS_TEST_REQUIRE_VECTORS").is_err(),
            "STS_CRYPTO_VECTORS is not set"
        );
        eprintln!("STS_CRYPTO_VECTORS is not set: not run");
        return None;
    };
    let file = Path::new(&dir).join("uma-node.json");
    let text = std::fs::read_to_string(&file)
        .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    Some(serde_json::from_str(&text).unwrap())
}

fn rows<'a>(all: &'a Json, name: &str) -> &'a Vec<Json> {
    let rows = all[name].as_array().unwrap();
    assert!(!rows.is_empty(), "{name}");
    rows
}

fn sent(value: &Json) -> Option<&Json> {
    Some(value).filter(|value| !value.is_null())
}

fn refused(refusal: &Refusal) -> Json {
    json!({ "code": refusal.code.to_string(), "why": refusal.why })
}

#[test]
fn a_description_is_read_as_node_reads_it() {
    let Some(all) = vectors() else { return };
    let most = all["mostScopes"].as_u64().unwrap() as usize;
    for row in rows(&all, "descriptions") {
        let of = &row["body"];
        match description::read(sent(of), most) {
            Err(no) => assert_eq!(
                refused(&no),
                json!({ "code": row["refusal"]["code"],
                        "why": row["refusal"]["why"] }),
                "{of}"
            ),
            Ok(mut kept) => {
                assert_eq!(row["read"]["description"], json!(kept), "{of}");
                kept.insert("_id".to_string(), json!("r1"));
                let read = description::describe(&Json::Object(kept));
                assert_eq!(row["described"], read, "{of}");
            }
        }
    }
}

#[test]
fn a_permission_request_is_read_as_node_reads_it() {
    let Some(all) = vectors() else { return };
    let registered = |id: &str| {
        let row = &all["resources"][id];
        (row["owner"] == all["owner"] && !row.is_null())
            .then(|| sts_uma::js::list(row.get("resource_scopes")))
    };
    for row in rows(&all, "permissions") {
        let read = permissions::read(sent(&row["body"]), registered);
        let said = match &read {
            Err(no) => json!({ "refusal": {
                "status": no.status, "error": no.error,
                "code": no.code.to_string(), "why": no.why },
                "permissions": null }),
            Ok(all) => json!({ "refusal": null, "permissions":
                all.iter().map(Permission::to_json).collect::<Vec<_>>() }),
        };
        assert_eq!(row["refusal"], said["refusal"], "{}", row["body"]);
        assert_eq!(row["permissions"], said["permissions"], "{}", row["body"]);
    }
}

#[test]
fn the_claims_gathered_are_nodes() {
    let Some(all) = vectors() else { return };
    for row in rows(&all, "claims") {
        let got = claims::claims_from(&row["token"]);
        assert_eq!(row["claims"], json!(got), "{}", row["token"]);
    }
}

#[test]
fn a_clients_scope_adds_what_node_adds() {
    let Some(all) = vectors() else { return };
    for row in rows(&all, "clientScopes") {
        let held = Permission::of(row.get("held"));
        let scope = row["scope"].as_str().unwrap();
        let read = permissions::with_client_scopes(&held, scope, |id| {
            sts_uma::js::list(all["resources"][id].get("resource_scopes"))
        });
        let is_stray = !row["stray"].as_array().unwrap().is_empty();
        assert_eq!(read.is_err(), is_stray, "{scope}");
        if let Ok(read) = read {
            let read: Vec<Json> =
                read.iter().map(Permission::to_json).collect();
            assert_eq!(row["permissions"], json!(read), "{scope}");
        }
    }
}

struct Directory<'a>(&'a Json);

impl Names for Directory<'_> {
    fn person(&self, name: &str) -> String {
        self.0["people"][name].as_str().unwrap_or("").to_string()
    }
    fn group(&self, name: &str) -> String {
        self.0["groups"][name].as_str().unwrap_or("").to_string()
    }
}

struct Owner<'a> {
    all: &'a Json,
    name: &'a str,
}

impl Owner<'_> {
    fn read(
        &self,
        given: &Json,
        id: &str,
    ) -> Result<Share, owner_policy::Refused> {
        let resource = given["resource"].as_str().unwrap_or("");
        let row = &self.all["resources"][resource];
        let registered = (row["owner"] == json!(self.name))
            .then(|| sts_uma::js::list(row.get("resource_scopes")));
        Share::read(
            given,
            self.name,
            registered,
            &Directory(self.all),
            (id.to_string(), self.all["now"].as_i64().unwrap()),
        )
    }

    fn label(&self, share: &Share) -> Json {
        share.to_json(|subject| {
            let people = self.all["people"].as_object().unwrap();
            let one = people.iter().find(|(_, sub)| *sub == subject);
            one.map(|(name, _)| name.clone()).unwrap_or_default()
        })
    }
}

fn starting(owner: &str) -> Policy {
    match owner_policy::starting(owner).unwrap() {
        PolicyNode::Policy(policy) => policy,
        _ => panic!("the starting document is no policy"),
    }
}

#[test]
fn a_form_asks_for_the_share_node_reads() {
    let Some(all) = vectors() else { return };
    let name = all["owner"].as_str().unwrap();
    let owner = Owner { all: &all, name };
    let first = PolicyNode::Policy(starting(name));
    assert_eq!(
        all["starting"],
        json!(sts_xacml::xml::write_policy(&first)),
        "the starting document"
    );
    for row in rows(&all, "shares") {
        let of = &row["given"];
        let share = match owner.read(of, row["id"].as_str().unwrap()) {
            Ok(share) => share,
            Err(no) => {
                let said = json!({ "code": no.code.to_string(),
                                   "why": no.why });
                assert_eq!(row["refusal"], said, "{of}");
                continue;
            }
        };
        assert_eq!(row["refusal"], Json::Null, "{of}");
        assert_eq!(row["description"], json!(share.describe()), "{of}");
        let mut policy = starting(name);
        policy.rules.push(share.rule().unwrap());
        let (read_back, custom) = owner_policy::sorted(&policy);
        assert_eq!((&read_back, custom.len()), (&vec![share], 0), "{of}");
        assert_eq!(
            row["readBack"],
            json!(read_back.iter().map(|s| owner.label(s)).collect::<Vec<_>>()),
            "{of}"
        );
        let kept =
            owner_policy::written(name, PolicyNode::Policy(policy), "1.0")
                .unwrap();
        assert_eq!(row["document"], json!(kept.document), "{of}");
        assert_eq!(row["version"], json!(kept.version), "{of}");
        assert_eq!(row["rules"], json!(kept.rules), "{of}");
    }
}

#[test]
fn a_document_grows_and_shrinks_as_nodes_does() {
    let Some(all) = vectors() else { return };
    let name = all["owner"].as_str().unwrap();
    let owner = Owner { all: &all, name };
    let mut policy = starting(name);
    let mut version = "1.0".to_string();
    for (at, step) in rows(&all, "documents").iter().enumerate() {
        match step["act"].as_str().unwrap() {
            "share" => {
                let id = step["id"].as_str().unwrap();
                let share = owner.read(&step["given"], id).unwrap();
                policy.rules.push(share.rule().unwrap());
            }
            "approve" => {
                let pending = &step["pending"];
                let who = pending["requestingParty"].as_str().unwrap();
                let asked = Permission::of(pending.get("permissions"));
                let ids = sts_uma::js::list(step.get("ids"));
                let rules = asked.into_iter().zip(ids).map(|(one, id)| {
                    let share = Share {
                        id,
                        resource: one.resource,
                        scopes: one.scopes,
                        recipient: Recipient::Person(who.to_string()),
                        expires: step["until"].as_str().unwrap().into(),
                        acr: String::new(),
                        ask_me: false,
                    };
                    share.rule().unwrap()
                });
                let place = owner_policy::approval_place(&policy);
                let rules: Vec<_> = rules.collect();
                policy.rules.splice(place..place, rules);
            }
            _ => {
                let id = step["id"].as_str().unwrap();
                owner_policy::withdrawn(&mut policy, id).unwrap();
            }
        }
        let node = PolicyNode::Policy(policy.clone());
        let kept = owner_policy::written(name, node, &version).unwrap();
        assert_eq!(step["document"], json!(kept.document), "step {at}");
        assert_eq!(step["version"], json!(kept.version), "step {at}");
        assert_eq!(step["rules"], json!(kept.rules), "step {at}");
        version = kept.version;
    }
}
