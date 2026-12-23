// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a partner sent, in this directory's own words
//! (`federation/federation_map.ts`): the relationship's mappings first, the
//! default table under them, and everything else named and left out.

use std::collections::HashMap;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_registers::js;

use crate::links;
use crate::record::Record;
use crate::surface::{self, Mapping, DEFAULT_MAP};

/// The names a partner sent and their values, in the order they came.
pub type Flat = Vec<(String, Vec<String>)>;

/// A name nothing maps, or whose mapping is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmapped {
    pub incoming: String,
    pub values: Vec<String>,
    /// Why its mapping was refused; '' where there is none.
    pub refused: String,
}

/// A name that was mapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapped {
    pub incoming: String,
    pub ldap: String,
    pub origin: String,
    pub values: Vec<String>,
}

/// `usernameFor()`'s answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Username {
    pub username: String,
    pub raw: String,
    pub from: String,
    pub prefixed: bool,
}

/// `mapIncoming()`'s answer.
#[derive(Debug, Clone, Default)]
pub struct Incoming {
    pub who: Username,
    /// What goes to the directory.
    pub attributes: Vec<(String, Vec<String>)>,
    pub mapped: Vec<Mapped>,
    pub unmapped: Vec<Unmapped>,
    pub flat: Flat,
}

/// `relationshipMap(record)`.
fn relationship_map(record: &Record) -> HashMap<String, Mapping> {
    let mut out = HashMap::new();
    for text in record.list("fedAttributeMap") {
        let pair = text.split_once('=').filter(|(name, _)| !name.is_empty());
        let Some((incoming, ldap)) = pair else {
            tracing::warn!(
                "federation: \"{text}\" is not a mapping on {}. A mapping is \
                 <incoming name>=<LDAP attribute>, split at the FIRST equals \
                 sign. It was ignored.",
                record.id()
            );
            continue;
        };
        let (incoming, ldap) = (js::trim(incoming), js::trim(ldap));
        if !incoming.is_empty() && !ldap.is_empty() {
            out.insert(
                incoming.to_lowercase(),
                Mapping {
                    incoming: incoming.to_string(),
                    ldap: ldap.to_string(),
                    origin: "this relationship".to_string(),
                },
            );
        }
    }
    out
}

/// `flatten(bag)`: `address` as its members, `place_of_birth` under dotted
/// names, any other object as its JSON.
#[tracing::instrument(level = "debug", skip_all)]
pub fn flatten(bag: &Map<String, Json>) -> Flat {
    let mut out = Flat::new();
    for (name, value) in bag {
        match value {
            Json::Object(members) if name == "address" => {
                for (member, value) in members {
                    put(&mut out, member, value);
                }
            }
            Json::Object(members) if name == "place_of_birth" => {
                for (member, value) in members {
                    put(&mut out, &format!("{name}.{member}"), value);
                }
            }
            _ => put(&mut out, name, value),
        }
    }
    out
}

fn put(out: &mut Flat, name: &str, value: &Json) {
    let one = std::slice::from_ref(value);
    let all = value.as_array().map(Vec::as_slice).unwrap_or(one);
    let values: Vec<String> = all
        .iter()
        .filter(|one| !one.is_null())
        .map(|one| match one {
            Json::Object(_) | Json::Array(_) => one.to_string(),
            other => js::string(other),
        })
        .filter(|text| !text.is_empty())
        .collect();
    if values.is_empty() {
        return;
    }
    match out.iter_mut().find(|(held, _)| held == name) {
        Some((_, held)) => held.extend(values),
        None => out.push((name.to_string(), values)),
    }
}

/// `usernameFor(record, flat, subject)`. `identity_key` is
/// `stats.identityKeyOf()`, the one normalisation every family goes through,
/// and `prefix` the realm's `federation.usernamePrefix`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn username_for(
    record: &Record,
    flat: &Flat,
    subject: &str,
    prefix: &str,
    identity_key: &dyn Fn(&str) -> String,
) -> Username {
    let source = record.trimmed("fedUsernameSource");
    let (raw, from) = if source.is_empty() {
        (subject.to_string(), "the subject".to_string())
    } else {
        let folded = source.to_lowercase();
        let found = flat
            .iter()
            .find(|(name, _)| name == source)
            .or_else(|| {
                flat.iter().find(|(name, _)| name.to_lowercase() == folded)
            })
            .and_then(|(_, values)| values.first());
        match found {
            Some(value) => (value.clone(), source.to_string()),
            None => {
                tracing::warn!(
                    "federation: {} is configured to take the username from \
                     \"{source}\", which this assertion did not carry. \
                     Falling back to the subject, which means this sign-in \
                     may land on a different entry from the last one.",
                    record.id()
                );
                (
                    subject.to_string(),
                    format!("the subject ({source} was not sent)"),
                )
            }
        }
    };
    let raw = js::trim(&raw).to_string();
    let name =
        links::uuid_name(&raw).unwrap_or_else(|| identity_key(raw.as_str()));
    let prefixed = !prefix.is_empty() && !name.is_empty();
    Username {
        username: if prefixed {
            format!("{prefix}{name}")
        } else {
            name
        },
        raw,
        from,
        prefixed,
    }
}

/// `mapIncoming(record, bag, subject)`. An attribute this service keeps is
/// never written from outside, whatever maps onto it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn map_incoming(
    record: &Record,
    bag: &Map<String, Json>,
    subject: &str,
    prefix: &str,
    identity_key: &dyn Fn(&str) -> String,
) -> Incoming {
    let flat = flatten(bag);
    let own = relationship_map(record);
    let mut out = Incoming::default();
    for (name, values) in &flat {
        let key = name.to_lowercase();
        let Some(row) = own.get(&key).or_else(|| DEFAULT_MAP.get(&key)) else {
            out.unmapped.push(Unmapped {
                incoming: name.clone(),
                values: values.clone(),
                refused: String::new(),
            });
            continue;
        };
        if let Some(refused) = surface::sourced_refusal(&row.ldap) {
            tracing::warn!(
                "{}federation: {} maps \"{name}\" onto {}, and it was NOT \
                 written: {refused}.",
                tag(codes::STS_FED_0153),
                record.id(),
                row.ldap
            );
            out.unmapped.push(Unmapped {
                incoming: name.clone(),
                values: values.clone(),
                refused,
            });
            continue;
        }
        let at = out
            .attributes
            .iter()
            .position(|(held, _)| *held == row.ldap);
        let at = at.unwrap_or_else(|| {
            out.attributes.push((row.ldap.clone(), Vec::new()));
            out.attributes.len() - 1
        });
        for value in values {
            let kept = &mut out.attributes[at].1;
            if !kept.contains(value) {
                kept.push(value.clone());
            }
        }
        out.mapped.push(Mapped {
            incoming: name.clone(),
            ldap: row.ldap.clone(),
            origin: row.origin.clone(),
            values: values.clone(),
        });
    }
    out.who = username_for(record, &flat, subject, prefix, identity_key);
    out.flat = flat;
    out
}

impl Incoming {
    /// `sentMail(mapped)`: the address the partner sent, or the name where
    /// that is one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sent_mail(&self) -> String {
        self.attributes
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("mail"))
            .and_then(|(_, values)| values.first().cloned())
            .filter(|mail| !mail.is_empty())
            .or_else(|| {
                let name = &self.who.username;
                name.find('@')
                    .is_some_and(|at| at > 0)
                    .then(|| name.clone())
            })
            .unwrap_or_default()
    }

    /// `groupNamesOf(mapped)`: `claim` is the realm's `groups.claimName`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn group_names(&self, claim: &str) -> Vec<String> {
        let wanted = [
            js::trim(claim).to_lowercase(),
            "groups".to_string(),
            "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
                .to_string(),
            "http://schemas.xmlsoap.org/claims/group".to_string(),
        ];
        let mut seen: Vec<String> = Vec::new();
        let mut out = Vec::new();
        for (name, values) in &self.flat {
            let key = name.to_lowercase();
            if key.is_empty() || !wanted.contains(&key) {
                continue;
            }
            for value in values {
                let one = js::trim(value);
                let fold = one.to_lowercase();
                if !one.is_empty() && !seen.contains(&fold) {
                    seen.push(fold);
                    out.push(one.to_string());
                }
            }
        }
        out
    }

    /// The whole answer as Node's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn json(&self) -> Json {
        let object = |all: &[(String, Vec<String>)]| {
            all.iter()
                .map(|(name, values)| (name.clone(), json!(values)))
                .collect::<Map<String, Json>>()
        };
        json!({
            "username": self.who.username,
            "usernameRaw": self.who.raw,
            "usernameFrom": self.who.from,
            "usernamePrefixed": self.who.prefixed,
            "attributes": object(&self.attributes),
            "mapped": self.mapped.iter().map(|one| json!({
                "incoming": one.incoming, "ldap": one.ldap,
                "where": one.origin, "values": one.values,
            })).collect::<Vec<_>>(),
            "unmapped": self.unmapped.iter().map(|one| {
                let mut row = json!({
                    "incoming": one.incoming, "values": one.values,
                });
                if !one.refused.is_empty() {
                    row["refused"] = json!(one.refused);
                }
                row
            }).collect::<Vec<_>>(),
            "flat": object(&self.flat),
        })
    }
}
