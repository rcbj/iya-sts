// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What federation knows of itself: the relationship's schema, the roles,
//! the protocols, the mechanisms, the subject policies, the algorithms, the
//! providers and the default attribute map. They are Node's own, exported by
//! `tests/tools/export-federation-surface.js` into `generated/surface.json`,
//! so that no table and no sentence is written twice.
//!
//! Every reader here is a look-up in a table held for the process, on the
//! path of every check, and carries no span.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde_json::Value as Json;

static TEXT: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("generated/surface.json")).unwrap_or_else(
        |e| {
            tracing::error!("federation: surface.json cannot be read: {e}");
            Json::Null
        },
    )
});

fn text(row: &Json, name: &str) -> String {
    row[name].as_str().unwrap_or("").to_string()
}

fn texts(value: &Json) -> Vec<String> {
    value
        .as_array()
        .map(|all| {
            all.iter()
                .filter_map(|one| one.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn rows(table: &str) -> &'static [Json] {
    TEXT[table].as_array().map(Vec::as_slice).unwrap_or(&[])
}

/// How an attribute may be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Editable {
    No,
    Set,
    Multi,
}

/// One attribute of a relationship.
#[derive(Debug, Clone)]
pub struct Attribute {
    pub name: String,
    pub multi: bool,
    pub editable: Editable,
    /// `both`, `service-provider` or `identity-provider`.
    pub role: String,
    /// What it may hold, where that is a list.
    pub values: Option<Vec<String>>,
    /// A credential: withheld from every view.
    pub sensitive: bool,
}

/// `SCHEMA.attributes`.
pub static ATTRIBUTES: LazyLock<Vec<Attribute>> = LazyLock::new(|| {
    TEXT["schema"]["attributes"]
        .as_array()
        .map(|all| {
            all.iter()
                .map(|row| Attribute {
                    name: text(row, "name"),
                    multi: row["kind"] == "multi",
                    editable: match row["editable"].as_str() {
                        Some("set") => Editable::Set,
                        Some("multi") => Editable::Multi,
                        _ => Editable::No,
                    },
                    role: text(row, "role"),
                    values: row["enum"].is_array().then(|| texts(&row["enum"])),
                    sensitive: row["sensitive"] == true,
                })
                .collect()
        })
        .unwrap_or_default()
});

static BY_NAME: LazyLock<HashMap<&'static str, &'static Attribute>> =
    LazyLock::new(|| {
        ATTRIBUTES
            .iter()
            .map(|row| (row.name.as_str(), row))
            .collect()
    });

/// `ATTRIBUTE_BY_NAME[name]`.
// A hot path: no span.
pub fn attribute(name: &str) -> Option<&'static Attribute> {
    BY_NAME.get(name).copied()
}

/// The whole schema, as `GET /admin-api/ldap/federations` publishes it.
// A hot path: no span.
pub fn schema() -> &'static Json {
    &TEXT["schema"]
}

/// `ROLES`.
// A hot path: no span.
pub fn roles() -> &'static [Json] {
    rows("roles")
}

/// `PROTOCOLS`.
// A hot path: no span.
pub fn protocols() -> &'static [Json] {
    rows("protocols")
}

/// `MECHANISMS`.
// A hot path: no span.
pub fn mechanisms() -> &'static [Json] {
    rows("mechanisms")
}

/// `SUBJECT_POLICIES`.
// A hot path: no span.
pub fn subject_policies() -> &'static [Json] {
    rows("subjectPolicies")
}

/// The provider profiles, as the catalogue holds them.
// A hot path: no span.
pub(crate) fn provider_rows() -> &'static [Json] {
    rows("providers")
}

/// The ids of one of the tables, in its order.
// A hot path: no span.
pub fn ids(table: &[Json], member: &str) -> Vec<String> {
    table.iter().map(|row| text(row, member)).collect()
}

/// The row of a table one of whose members is `id`.
// A hot path: no span.
pub fn row(
    table: &'static [Json],
    member: &str,
    id: &str,
) -> Option<&'static Json> {
    table.iter().find(|row| row[member] == id)
}

/// `protocolRow(protocol).label`, or what was named.
// A hot path: no span.
pub fn protocol_label(protocol: &str) -> String {
    row(protocols(), "protocol", protocol)
        .map(|found| text(found, "label"))
        .unwrap_or_else(|| protocol.to_string())
}

/// `familyOf(protocol)`: the family an audit row is filed under.
// A hot path: no span.
pub fn family_of(protocol: &str) -> String {
    match row(protocols(), "protocol", protocol) {
        Some(found) => text(found, "family"),
        None if protocol.is_empty() => "unstated".to_string(),
        None => protocol.to_string(),
    }
}

/// One of the encryption lists (`encryption.*`).
fn encryption(list: &str) -> Vec<String> {
    texts(&TEXT["encryption"][list])
}

/// The algorithms a relationship may encrypt with.
#[derive(Debug, Clone, Default)]
pub struct Algorithms {
    pub protocols: Vec<String>,
    pub key_types: Vec<String>,
    pub jose_only_key_types: Vec<String>,
    pub xml_key_management: Vec<String>,
    pub jose_key_management: Vec<String>,
    pub xml_content: Vec<String>,
    pub jose_content: Vec<String>,
    pub refused: Vec<String>,
    management_for_key: HashMap<String, Vec<String>>,
}

impl Algorithms {
    /// `MANAGEMENT_FOR_KEY[key_type]`; none for a type there is not.
    // A hot path: no span.
    pub fn management_for(&self, key_type: &str) -> &[String] {
        self.management_for_key
            .get(key_type)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

pub static ALGORITHMS: LazyLock<Algorithms> = LazyLock::new(|| Algorithms {
    protocols: encryption("protocols"),
    key_types: encryption("keyTypes"),
    jose_only_key_types: encryption("joseOnlyKeyTypes"),
    xml_key_management: encryption("xmlKeyManagement"),
    jose_key_management: encryption("joseKeyManagement"),
    xml_content: encryption("xmlContent"),
    jose_content: encryption("joseContent"),
    refused: encryption("refused"),
    management_for_key: TEXT["encryption"]["managementForKey"]
        .as_object()
        .map(|all| all.iter().map(|(k, v)| (k.clone(), texts(v))).collect())
        .unwrap_or_default(),
});

/// `SIGNAL_FIELDS`: what an `ssf` relationship has of the relying side's.
pub static SIGNAL_FIELDS: LazyLock<Vec<String>> =
    LazyLock::new(|| texts(&TEXT["signalFields"]));

/// `DISCOVERED_FIELDS`: what a discovery document answers.
pub static DISCOVERED_FIELDS: LazyLock<Vec<String>> =
    LazyLock::new(|| texts(&TEXT["discoveredFields"]));

/// `RESERVED_AUTHORIZE_PARAMS`.
pub static RESERVED_AUTHORIZE_PARAMS: LazyLock<Vec<String>> =
    LazyLock::new(|| texts(&TEXT["reservedAuthorizeParams"]));

/// `PATHS`.
// A hot path: no span.
pub fn paths() -> &'static Json {
    &TEXT["paths"]
}

/// `PATHS[name]`.
// A hot path: no span.
pub fn path(name: &str) -> &'static str {
    TEXT["paths"][name].as_str().unwrap_or("")
}

/// `FederationProperties[name]`.
// A hot path: no span.
pub fn number(name: &str) -> f64 {
    TEXT["numbers"][name].as_f64().unwrap_or(0.0)
}

/// The key beside the picture of the relationships (`federationMapKey()`),
/// drawn by Node's own renderer (`export-federation-map-key.js`).
#[tracing::instrument(level = "debug")]
pub fn map_key(verifies_credentials: bool) -> &'static str {
    static KEYS: LazyLock<Json> = LazyLock::new(|| {
        serde_json::from_str(include_str!("generated/map_key.json"))
            .unwrap_or_else(|e| {
                tracing::error!("generated/map_key.json: {e}");
                Json::Null
            })
    });
    let which = if verifies_credentials {
        "verifies"
    } else {
        "believes"
    };
    KEYS[which].as_str().unwrap_or("")
}

/// A name a partner may send, and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub incoming: String,
    pub ldap: String,
    /// What says so.
    pub origin: String,
}

/// `DEFAULT_MAP`, by the incoming name in lower case.
pub static DEFAULT_MAP: LazyLock<HashMap<String, Mapping>> =
    LazyLock::new(|| {
        default_map_rows()
            .iter()
            .map(|row| {
                let one = Mapping {
                    incoming: text(row, "incoming"),
                    ldap: text(row, "ldap"),
                    origin: text(row, "where"),
                };
                (one.incoming.to_lowercase(), one)
            })
            .collect()
    });

/// `DEFAULT_MAP`, in its order.
// A hot path: no span.
pub fn default_map_rows() -> &'static [Json] {
    rows("defaultMap")
}

static SOURCED: LazyLock<(Vec<String>, Vec<String>)> = LazyLock::new(|| {
    let rule = &TEXT["sourced"];
    (texts(&rule["prefixes"]), texts(&rule["names"]))
});

/// `SourcedAttributes.rule()`: the prefixes and the names no outside source
/// writes, in lower case.
// A hot path: no span.
pub fn sourced_rule() -> &'static (Vec<String>, Vec<String>) {
    &SOURCED
}

/// `SourcedAttributes.refusal(name)`: why an outside source may not write
/// an attribute, or nothing where it may.
// A hot path: no span.
pub fn sourced_refusal(name: &str) -> Option<String> {
    let key = sts_registers::js::trim(name).to_lowercase();
    if key.is_empty() {
        return Some("no attribute is named".to_string());
    }
    let (prefixes, names) = &*SOURCED;
    if names.contains(&key) {
        return Some(format!(
            "\"{name}\" is the entry's own identity, structure or \
             authorization, which no outside source writes"
        ));
    }
    prefixes
        .iter()
        .find(|p| key.starts_with(p.as_str()))
        .map(|p| {
            format!(
            "\"{name}\" is one of the attributes this service keeps ({p}*): \
             credentials, account state, links and provenance, which no \
             outside source writes"
        )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_are_there() {
        assert!(ATTRIBUTES.len() > 80);
        assert_eq!(protocols().len(), 6);
        assert_eq!(path("acs"), "/federation/acs");
        assert!(ALGORITHMS
            .management_for("rsa-3072")
            .contains(&"rsa-oaep".to_string()));
        assert_eq!(number("LINK_MAX"), 2048.0);
        assert!(sourced_refusal("stsAnything").is_some());
        assert!(sourced_refusal("mail").is_none());
    }
}
