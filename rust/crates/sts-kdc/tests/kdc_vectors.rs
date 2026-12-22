// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The KDC against Node: `kdc-node.json`, which `tests/tools/kdc-vectors.js`
//! writes from `kerberos/`'s service modules through
//! `tests/tools/crypto-vectors.js`. Every answer must be Node's bytes,
//! Node's JSON and Node's sentence.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; unset, these
//! tests say so and pass.

#![allow(clippy::unwrap_used)] // a test file

use serde::Serialize;
use serde_json::{json, Value as Json};
use sts_kdc::claims::{
    self, ClaimInput, ClaimSpec, ClaimsArraySpec, ClaimsSpec,
};
use sts_kdc::ndr::{FileTimeSpec, Sid, WideString};
use sts_kdc::pac::{
    self, ClaimsChange, ClientInfoSpec, DelegationSpec, ExtraSidSpec,
    GroupSpec, LogonInfoSpec, Pac, PacSpec, Signing, UpnDnsSpec, VerifyKeys,
};
use sts_kerberos::messages::{AuthorizationEntry, EncryptionKey};
use sts_kerberos::primitives::{from_hex, to_hex};
use sts_kerberos::Krb5Result;

#[path = "kdc_preauth_vectors/cards.rs"]
mod cards;
#[path = "kdc_vectors/delegation.rs"]
mod delegation;
#[path = "kdc_vectors/exchanges.rs"]
mod exchanges;
#[path = "kdc_vectors/kdc.rs"]
mod kdc;
#[path = "kdc_vectors/rules.rs"]
mod rules;

fn vectors(section: &str) -> Option<Json> {
    vectors_of("kdc-node.json", section)
}

fn vectors_of(file: &str, section: &str) -> Option<Json> {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set: {section} not compared");
        return None;
    };
    let path = std::path::Path::new(&dir).join(file);
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("{} is not there: {section} not compared", path.display());
        return None;
    };
    let mut all: Json = serde_json::from_str(&text).unwrap();
    Some(all[section].take())
}

/// Every number as a double, which is all JavaScript has.
fn plain(v: Json) -> Json {
    match v {
        Json::Number(n) => json!(n.as_f64().unwrap()),
        Json::Array(a) => Json::Array(a.into_iter().map(plain).collect()),
        Json::Object(o) => {
            Json::Object(o.into_iter().map(|(k, v)| (k, plain(v))).collect())
        }
        v => v,
    }
}

fn js<T: Serialize>(v: &T) -> Json {
    plain(serde_json::to_value(v).unwrap())
}

/// `{ ok }` or `{ error }`, as the tool writes an attempt.
fn got<T: Serialize>(r: Krb5Result<T>) -> Json {
    match r {
        Ok(v) => json!({ "ok": js(&v) }),
        Err(e) => json!({ "error": e.message() }),
    }
}

/// The same, of a value that is JSON already.
fn attempt_of(r: Krb5Result<Json>) -> Json {
    got(r)
}

fn got_bytes(r: Krb5Result<Vec<u8>>) -> Json {
    got(r.map(|b| to_hex(&b)))
}

/// What was compared, and what disagreed: every row is looked at before the
/// test fails, so one run shows the whole of a defect.
#[derive(Default)]
struct Tally {
    compared: usize,
    wrong: Vec<String>,
}

impl Tally {
    fn check(&mut self, what: &str, rust: Json, node: &Json) {
        self.compared += 1;
        let node = plain(node.clone());
        if rust != node {
            self.wrong
                .push(format!("{what}\n  rust {rust}\n  node {node}"));
        }
    }

    fn finish(self, section: &str) {
        println!("{section}: {} compared", self.compared);
        let shown: Vec<String> = self
            .wrong
            .iter()
            .take(5)
            .map(|w| w.chars().take(3000).collect())
            .collect();
        assert!(
            self.wrong.is_empty(),
            "{section}: {} of {} disagree:\n{}",
            self.wrong.len(),
            self.compared,
            shown.join("\n")
        );
    }
}

fn list(v: &Json) -> &Vec<Json> {
    v.as_array().unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    from_hex(v.as_str().unwrap()).unwrap()
}

fn text(v: &Json) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn wide(v: &Json) -> Option<WideString> {
    match v {
        Json::String(s) => Some(WideString::from(s.as_str())),
        Json::Array(units) => Some(WideString(
            units.iter().map(|u| u.as_u64().unwrap() as u16).collect(),
        )),
        _ => None,
    }
}

fn key(v: &Json) -> EncryptionKey {
    EncryptionKey::new(v["etype"].as_i64().unwrap(), bytes(&v["key"]))
}

/// A FILETIME field: absent is the default, null unset.
fn time(v: Option<&Json>, default: FileTimeSpec) -> FileTimeSpec {
    match v {
        None => default,
        Some(Json::Null) => FileTimeSpec::Unset,
        Some(Json::String(_)) => FileTimeSpec::Never,
        Some(ms) => FileTimeSpec::At(ms.as_i64().unwrap()),
    }
}

fn groups(v: &Json) -> Vec<GroupSpec> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|g| GroupSpec {
            relative_id: g["relativeId"].as_u64().unwrap() as u32,
            attributes: g["attributes"].as_u64().map(|a| a as u32),
        })
        .collect()
}

fn logon_spec(v: &Json) -> LogonInfoSpec {
    let d = LogonInfoSpec::default();
    let n = |k: &str| v[k].as_u64().unwrap_or(0) as u32;
    let mut session = [0u8; 16];
    if let Some(k) = v["userSessionKey"].as_str() {
        session.copy_from_slice(&from_hex(k).unwrap());
    }
    LogonInfoSpec {
        logon_time: time(v.get("logonTime"), d.logon_time),
        logoff_time: time(v.get("logoffTime"), d.logoff_time),
        kick_off_time: time(v.get("kickOffTime"), d.kick_off_time),
        password_last_set: time(v.get("passwordLastSet"), d.password_last_set),
        password_can_change: time(
            v.get("passwordCanChange"),
            d.password_can_change,
        ),
        password_must_change: time(
            v.get("passwordMustChange"),
            d.password_must_change,
        ),
        effective_name: wide(&v["effectiveName"]),
        full_name: wide(&v["fullName"]),
        logon_script: wide(&v["logonScript"]),
        profile_path: wide(&v["profilePath"]),
        home_directory: wide(&v["homeDirectory"]),
        home_directory_drive: wide(&v["homeDirectoryDrive"]),
        logon_count: n("logonCount") as u16,
        bad_password_count: n("badPasswordCount") as u16,
        user_id: n("userId"),
        primary_group_id: n("primaryGroupId"),
        groups: groups(&v["groups"]),
        user_flags: v["userFlags"].as_u64().map(|f| f as u32),
        user_session_key: session,
        logon_server: wide(&v["logonServer"]),
        logon_domain_name: wide(&v["logonDomainName"]),
        logon_domain_id: text(&v["logonDomainId"]),
        user_account_control: v["userAccountControl"]
            .as_u64()
            .map(|f| f as u32)
            .unwrap_or(d.user_account_control),
        sub_auth_status: n("subAuthStatus"),
        last_successful_ilogon: time(
            v.get("lastSuccessfulILogon"),
            d.last_successful_ilogon,
        ),
        last_failed_ilogon: time(
            v.get("lastFailedILogon"),
            d.last_failed_ilogon,
        ),
        failed_ilogon_count: n("failedILogonCount"),
        extra_sids: v["extraSids"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|e| ExtraSidSpec {
                sid: text(&e["sid"]).unwrap(),
                attributes: e["attributes"].as_u64().map(|a| a as u32),
            })
            .collect(),
        resource_group_domain_sid: text(&v["resourceGroupDomainSid"]),
        resource_groups: groups(&v["resourceGroups"]),
    }
}

fn claims_spec(v: &Json) -> ClaimsSpec {
    let value = |v: &Json| match v {
        Json::Null => ClaimInput::Null,
        Json::Bool(b) => ClaimInput::Bool(*b),
        Json::String(s) => ClaimInput::Text(s.clone()),
        v => ClaimInput::Number(v.as_f64().unwrap()),
    };
    let claim = |c: &Json| ClaimSpec {
        id: text(&c["id"]).unwrap(),
        r#type: c["type"].as_u64().unwrap() as u16,
        values: list(&c["values"]).iter().map(value).collect(),
    };
    ClaimsSpec {
        arrays: list(&v["arrays"])
            .iter()
            .map(|a| ClaimsArraySpec {
                source_type: a["sourceType"].as_u64().unwrap_or(1) as u16,
                claims: list(&a["claims"]).iter().map(claim).collect(),
            })
            .collect(),
    }
}

fn named<'a>(rows: &'a Json, name: &str) -> &'a Json {
    &list(rows).iter().find(|r| r["name"] == name).unwrap()["spec"]
}

const DOMAIN: &str = "S-1-5-21-1004336348-1177238915-682003330";

#[test]
fn a_pac_is_written_signed_and_re_signed_as_node_does() {
    let Some(v) = vectors("pac") else { return };
    let mut t = Tally::default();
    for row in list(&v["logon"]) {
        t.check(
            &format!("logon {}", row["name"]),
            got_bytes(pac::encode_logon_info(&logon_spec(&row["spec"]))),
            &row["got"],
        );
    }
    for row in list(&v["claims"]) {
        let spec = claims_spec(&row["spec"]);
        let what = format!("claims {}", row["name"]);
        t.check(
            &what,
            got_bytes(claims::encode_claims_set(&spec)),
            &row["set"],
        );
        t.check(
            &what,
            got_bytes(claims::encode_claims_set_metadata(&spec)),
            &row["metadata"],
        );
    }
    for row in list(&v["sids"]) {
        let sid = row["text"].as_str().unwrap();
        t.check(sid, got(Sid::parse(sid)), &row["parsed"]);
        t.check(
            sid,
            got_bytes(pac::encode_requestor_sid(sid)),
            &row["requestor"],
        );
    }
    let mixed = claims_spec(named(&v["claims"], "mixed"));
    let contents = PacSpec {
        logon_info: logon_spec(named(&v["logon"], "alice")),
        client_info: ClientInfoSpec {
            // 2026-03-04T05:06:07Z, the tool's clock.
            client_id: FileTimeSpec::At(1_772_600_767_000),
            name: "alice".into(),
        },
        upn_dns: Some(UpnDnsSpec {
            upn: Some("alice@example.com".into()),
            dns_domain_name: Some("EXAMPLE.COM".into()),
            sam_name: Some("alice".into()),
            sid: Some(format!("{DOMAIN}-1105")),
            constructed_upn: false,
        }),
        client_claims: Some(mixed.clone()),
        attributes: Some(1),
        requestor_sid: Some(format!("{DOMAIN}-1105")),
        delegation_info: Some(DelegationSpec {
            s4u2proxy_target: Some("HTTP/a.example.com".into()),
            transited_services: vec![
                Some("HTTP/b@EXAMPLE.COM".into()),
                Some("HTTP/c@EXAMPLE.COM".into()),
            ],
        }),
    };
    for row in list(&v["signed"]) {
        let mode = row["mode"].as_u64().unwrap();
        let signing = Signing {
            server_key: EncryptionKey::new(
                row["serverEtype"].as_i64().unwrap(),
                bytes(&row["serverKey"]),
            ),
            kdc_key: EncryptionKey::new(
                row["kdcEtype"].as_i64().unwrap(),
                bytes(&row["kdcKey"]),
            ),
            ticket_bytes: row["ticket"].as_str().map(|h| from_hex(h).unwrap()),
            include_ticket_signature: mode & 1 != 0,
            include_extended_kdc_signature: mode & 2 != 0,
            rodc_identifier: row["rodc"].as_u64().map(|r| r as u16),
        };
        t.check(
            &format!(
                "signed {}/{} {mode}",
                row["serverEtype"], row["kdcEtype"]
            ),
            got_bytes(pac::build_pac(&contents, &signing)),
            &row["got"],
        );
    }
    let again = &v["again"];
    let signing = Signing {
        server_key: key(&again["serverKey"]),
        kdc_key: key(&again["kdcKey"]),
        ticket_bytes: Some(bytes(&again["ticketBytes"])),
        include_ticket_signature: true,
        include_extended_kdc_signature: true,
        rodc_identifier: None,
    };
    let bad = claims_spec(named(&v["claims"], "badType"));
    for row in list(&v["resigned"]) {
        let change = match row["claims"].as_str().unwrap() {
            "keep" => ClaimsChange::Keep,
            "remove" => ClaimsChange::Remove,
            "replace" => ClaimsChange::Replace(mixed.clone()),
            _ => ClaimsChange::Replace(bad.clone()),
        };
        let empty = DelegationSpec::default();
        let delegation = row["delegation"].as_bool().unwrap();
        t.check(
            &format!("resigned {} {delegation}", row["claims"]),
            got_bytes(pac::resign_pac(
                &bytes(&row["source"]),
                &change,
                delegation.then_some(&empty),
                &signing,
            )),
            &row["got"],
        );
    }
    t.finish("PAC written");
}

#[test]
fn a_pac_is_read_and_judged_as_node_does() {
    let Some(v) = vectors("pac") else { return };
    let mut t = Tally::default();
    for row in list(&v["parsed"]) {
        let raw = bytes(&row["bytes"]);
        let read = Pac::parse(&raw);
        if let (Ok(read), Some(keys)) = (&read, row.get("keys")) {
            let server = keys.get("serverKey").map(key);
            let kdc = keys.get("kdcKey").map(key);
            let ticket = keys.get("ticketBytes").map(bytes);
            let verdicts = pac::verify_signatures(
                read,
                &VerifyKeys {
                    server_key: server.as_ref(),
                    kdc_key: kdc.as_ref(),
                    ticket_bytes: ticket.as_deref(),
                },
            );
            t.check("verdicts", js(&verdicts), &row["verdicts"]);
        }
        t.check(&format!("read {}", row["bytes"]), got(read), &row["got"]);
    }
    for row in list(&v["claimsInfo"]) {
        t.check(
            &format!("claims {}", row["bytes"]),
            got(claims::parse_claims_set(&bytes(&row["bytes"]))),
            &row["got"],
        );
    }
    for row in list(&v["inflated"]) {
        t.check(
            &format!("inflated {} {}", row["bytes"], row["size"]),
            got_bytes(claims::decompress_xpress_huffman(
                &bytes(&row["bytes"]),
                row["size"].as_u64().unwrap() as u32,
            )),
            &row["got"],
        );
    }
    for row in list(&v["found"]) {
        let entries: Vec<AuthorizationEntry> = list(&row["list"])
            .iter()
            .map(|a| AuthorizationEntry {
                r#type: a["type"].as_i64().unwrap(),
                data: bytes(&a["data"]),
            })
            .collect();
        t.check("found", js(&pac::find_pacs(&entries)), &row["got"]);
    }
    t.finish("PAC read");
}
