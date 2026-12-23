// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A FEDERATED SIGN-IN WRITES ONTO A PERSON'S ENTRY
//! (`ldap_server.js`' `applyFederatedAttributes()`, `writeFederationLink()`
//! and `federationIdleCandidates()`): where they came from, the link to the
//! partner's subject, and what the partner said of them.
//!
//! Each function changes the entry it is handed and writes nothing; whoever
//! read the entry puts it back.

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_directory::funnel::add_values;
use sts_directory::{DirectoryModel, Entry, EntryExt};
use sts_registers::js;

use crate::surface;

/// What was done to an entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    pub changed: bool,
    /// The partner's word made the entry's address a verified one.
    pub mail_verified: bool,
    /// The attributes that came from the partner.
    pub written: Vec<String>,
}

fn text(of: &Json, name: &str) -> String {
    js::or_empty(of.get(name))
}

/// `applyFederatedAttributes(stored, info, how)`. `federation` is the
/// sign-in's own account of itself (`sign_in::session_detail()`), and `now`
/// the generalized time. `created` is whether this sign-in made the entry.
#[tracing::instrument(level = "debug", skip_all, fields(created))]
pub fn apply(
    entry: &mut Entry,
    federation: &Json,
    created: bool,
    now: &str,
) -> Applied {
    let mut out = Applied::default();
    let id = text(federation, "id");
    let updates =
        created || federation.get("updateAttributes") != Some(&false.into());
    let before = entry.first("mail").unwrap_or("").trim().to_lowercase();
    for (name, value) in [
        ("federationRelationship", id.clone()),
        ("federationIssuer", text(federation, "peer")),
        ("federationLink", text(federation, "link")),
    ] {
        if !value.is_empty() && add_values(entry, name, &[value]) {
            out.changed = true;
        }
    }
    let sent = federation.get("attributes").and_then(Json::as_object);
    let sent = sent.filter(|_| updates).into_iter().flatten();
    for (name, value) in sent {
        let values: Vec<String> = match value {
            Json::Array(all) => all.iter().map(js::string).collect(),
            one => vec![js::string(one)],
        };
        let values: Vec<String> =
            values.into_iter().filter(|v| !v.is_empty()).collect();
        if values.is_empty() {
            continue;
        }
        if let Some(why) = surface::sourced_refusal(name) {
            tracing::warn!(
                "{}federation: not writing \"{name}\" onto {}: {why}.",
                tag(codes::STS_FED_0153),
                entry.dn
            );
            continue;
        }
        let key = js::trim(name).to_lowercase();
        // A photo the person set here is theirs.
        if key == "pictureurl" && !entry.values("stsprofilephoto").is_empty() {
            continue;
        }
        if entry.values(&key) != values.as_slice() {
            entry.attributes.insert(key.clone(), values);
            out.changed = true;
        }
        out.written.push(DirectoryModel::get().canonical_name(&key));
    }
    for name in &out.written {
        if add_values(entry, "federationAttribute", std::slice::from_ref(name))
        {
            out.changed = true;
        }
    }
    let wrote_mail = out.written.iter().any(|n| n == "mail");
    if wrote_mail && federation.get("mailVerified") != Some(&false.into()) {
        let mail = entry.first("mail").unwrap_or("").trim().to_string();
        if !mail.is_empty() && mail.to_lowercase() != before {
            entry
                .attributes
                .insert("stsmailverified".into(), vec![mail]);
            out.changed = true;
            out.mail_verified = true;
        }
    }
    if entry.first("federationlastseen") != Some(now) {
        entry
            .attributes
            .insert("federationlastseen".into(), vec![now.to_string()]);
        out.changed = true;
    }
    tracing::debug!(
        "federation: {} records a sign-in through {id}; {} attribute(s) came \
         from the partner.",
        entry.dn,
        out.written.len()
    );
    out
}

/// `writeFederationLink()`, of the entry alone: whether it changed. That
/// nobody else carries the link is the caller's to have looked up, in the
/// act this is part of.
#[tracing::instrument(level = "debug", skip_all, fields(add))]
pub fn relink(
    entry: &mut Entry,
    value: &str,
    add: bool,
    now: &str,
) -> Result<bool, (ErrorCode, String)> {
    let have = entry.values("federationlink").to_vec();
    let held = have.iter().any(|one| one == value);
    if !add && !held {
        return Err((
            codes::STS_FED_0108,
            format!(
                "{} carries no link \"{value}\".",
                sts_directory::Directory::person_name_of(entry)
            ),
        ));
    }
    if add && held {
        return Ok(false);
    }
    let after: Vec<String> = if add {
        have.into_iter().chain([value.to_string()]).collect()
    } else {
        have.into_iter().filter(|one| one != value).collect()
    };
    if after.is_empty() {
        entry.attributes.shift_remove("federationlink");
    } else {
        entry.attributes.insert("federationlink".into(), after);
    }
    entry
        .attributes
        .insert("modifytimestamp".into(), vec![now.to_string()]);
    Ok(true)
}

/// Whether a person is here through this one relationship and nothing else:
/// every link is through it, and they have no password and no lock. With
/// it, when they were last seen, as it is stored; '' where it is not said.
#[tracing::instrument(level = "debug", skip_all)]
pub fn idle_candidate(entry: &Entry, id: &str) -> Option<String> {
    let prefix = format!("{id} ");
    let links = entry.values("federationlink");
    let theirs = !id.is_empty()
        && !links.is_empty()
        && links.iter().all(|one| one.starts_with(&prefix));
    let password = entry.values("userpassword").iter().any(|p| !p.is_empty());
    let locked = !entry.values("pwdaccountlockedtime").is_empty();
    (theirs && !password && !locked)
        .then(|| entry.first("federationlastseen").unwrap_or("").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ann(of: &[(&str, &str)]) -> Entry {
        let attributes = of
            .iter()
            .map(|(n, v)| (n.to_string(), vec![v.to_string()]))
            .collect();
        Entry {
            dn: "uid=ann,ou=users,dc=x".into(),
            attributes,
            origin: None,
            created_at: None,
            modified_at: None,
        }
    }

    fn told(more: Json) -> Json {
        let mut out = json!({ "id": "p", "peer": "https://p",
                              "link": "p https://p s",
                              "attributes": { "mail": ["a@p"] } });
        for (k, v) in more.as_object().unwrap() {
            out[k] = v.clone();
        }
        out
    }

    #[test]
    fn a_sign_in_leaves_where_it_came_from_and_a_verified_address() {
        let mut e = ann(&[]);
        let done = apply(&mut e, &told(json!({})), true, "20260101000000Z");
        assert!(done.changed && done.mail_verified);
        assert_eq!(e.first("federationlink"), Some("p https://p s"));
        assert_eq!(e.first("stsmailverified"), Some("a@p"));
        assert_eq!(e.first("federationattribute"), Some("mail"));
        let again = apply(&mut e, &told(json!({})), false, "20260101000000Z");
        assert!(!again.changed);
    }

    #[test]
    fn an_address_the_partner_disowns_is_not_verified() {
        let mut e = ann(&[]);
        let said = told(json!({ "mailVerified": false }));
        apply(&mut e, &said, true, "1");
        assert_eq!(e.first("mail"), Some("a@p"));
        assert_eq!(e.first("stsmailverified"), None);
    }

    #[test]
    fn a_partner_writes_none_of_what_this_service_keeps() {
        let mut e = ann(&[("uid", "ann"), ("stsprofilephoto", "x")]);
        let said = told(json!({ "attributes": {
            "uid": "root", "userPassword": "p", "stsMailVerified": "z",
            "federationLink": "q q q", "pictureUrl": "https://p/x",
            "entryUUID": "1", "memberOf": "cn=admins" } }));
        let done = apply(&mut e, &said, true, "1");
        assert!(done.written.is_empty(), "{:?}", done.written);
        assert_eq!(e.values("uid"), ["ann"]);
        assert_eq!(e.values("federationlink"), ["p https://p s"]);
    }

    #[test]
    fn an_entry_that_was_there_keeps_its_own_where_updates_are_off() {
        let mut e = ann(&[("mail", "own@x")]);
        let said = told(json!({ "updateAttributes": false }));
        apply(&mut e, &said, false, "1");
        assert_eq!(e.first("mail"), Some("own@x"));
        assert_eq!(e.first("federationlastseen"), Some("1"));
    }

    #[test]
    fn a_link_is_put_on_and_taken_off_once() {
        let mut e = ann(&[]);
        assert_eq!(relink(&mut e, "p i s", true, "1"), Ok(true));
        assert_eq!(relink(&mut e, "p i s", true, "1"), Ok(false));
        assert_eq!(relink(&mut e, "p i s", false, "1"), Ok(true));
        assert!(e.values("federationlink").is_empty());
        let no = relink(&mut e, "p i s", false, "1").unwrap_err();
        assert_eq!(no.0, codes::STS_FED_0108);
    }

    #[test]
    fn only_whoever_has_nothing_else_here_can_go_idle() {
        let mut e = ann(&[("federationlink", "p i s")]);
        assert_eq!(idle_candidate(&e, "p"), Some(String::new()));
        assert_eq!(idle_candidate(&e, "q"), None);
        assert_eq!(idle_candidate(&e, ""), None);
        e.attributes
            .insert("userpassword".into(), vec!["{x}y".into()]);
        assert_eq!(idle_candidate(&e, "p"), None);
    }
}
