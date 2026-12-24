// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLAIMS OF A KERBEROS TICKET (`common/admin_stats.js`'s
//! `kerberosPacClaims()`, `kerberosApplicationPacClaims()` and
//! `kerberosPacAttributeValues()`): the realm's `kerberos-pac` set for a
//! person, and the rows of the application a service ticket is for.
//!
//! **THREE LAYERS, AND NONE IS INVENTED**: the ticked directory attributes,
//! over them the realm-wide roles, over them the rows, a claim id once. A
//! value that is not its row's type leaves out that row and never the
//! ticket. Unlike a token's claims, what the entry does not hold is absent:
//! a relying party cannot tell a persona's value in a PAC from a real one.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_registers::claim_rows as rows;
use sts_registers::js;

use super::{Entry, Resolver};

/// `CLAIM_SETS`' id of it.
const SET: &str = "kerberos-pac";

/// One claim of a ticket.
#[derive(Clone, Debug, PartialEq)]
pub struct PacClaim {
    pub name: String,
    pub id: String,
    /// `string`, `int64`, `uint64` or `boolean`.
    pub kind: String,
    /// Strings, decimal strings for the integers, or booleans.
    pub values: Vec<Json>,
    /// `roles`, `attribute`, `value` or `catalogue`.
    pub from: &'static str,
}

impl PacClaim {
    /// As the console's preview draws it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn shown(&self) -> Json {
        json!({ "name": self.name, "id": self.id, "type": self.kind,
                "values": self.values, "from": self.from })
    }
}

// `attributeValuesOf()`.
fn held(entry: Option<&Entry>, attribute: &str) -> Vec<String> {
    let found = entry.and_then(|e| e.get(&attribute.to_lowercase()));
    let mut all = found.cloned().unwrap_or_default();
    all.retain(|one| !one.is_empty());
    all
}

/// `pacCatalogueClaim()`: a ticked attribute, or `None` for one the entry
/// does not have; `Err` for a value no PAC string can hold.
fn catalogue_claim(
    entry: Option<&Entry>,
    attribute: &str,
) -> Result<Option<PacClaim>, ()> {
    let raw = held(entry, attribute);
    if raw.is_empty() || !rows::is_pac_claim_name(attribute) {
        return Ok(None);
    }
    let values: Option<Vec<Json>> = raw
        .iter()
        .map(|one| rows::pac_claim_value(one, "string"))
        .collect();
    Ok(Some(PacClaim {
        name: attribute.to_string(),
        id: rows::pac_claim_id(attribute),
        kind: "string".to_string(),
        values: values.ok_or(())?,
        from: "catalogue",
    }))
}

/// A claim takes the place of the one of its name.
fn put(out: &mut Vec<PacClaim>, claim: PacClaim) {
    match out.iter_mut().find(|one| one.name == claim.name) {
        Some(one) => *one = claim,
        None => out.push(claim),
    }
}

impl Resolver {
    /// What a person's TGT carries.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pac_claims(&self, username: &str) -> Vec<PacClaim> {
        let context = json!({ "username": username, "subject": username });
        let mut roles = Vec::new();
        for (name, held) in self.role_claims(&context) {
            let mut values = js::strings(Some(&held));
            values.retain(|one| !one.is_empty());
            if !values.is_empty()
                && (rows::is_pac_claim_name(&name)
                    || rows::is_pac_claim_id(&name))
            {
                roles.push(PacClaim {
                    id: rows::pac_claim_id(&name),
                    name,
                    kind: "string".to_string(),
                    values: values.into_iter().map(Json::String).collect(),
                    from: "roles",
                });
            }
        }
        let ticked = self.selected_names(SET);
        self.pac_rows(&self.sets.typed(SET), &context, roles, &ticked)
    }

    /// What the application of a service principal name adds for a person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn application_pac_claims(
        &self,
        spn: &str,
        username: &str,
    ) -> Vec<PacClaim> {
        let Some(view) = self.application(spn) else {
            return Vec::new();
        };
        let own = self.own_claims(SET, &view);
        if own.is_empty() {
            return Vec::new();
        }
        let context = json!({ "username": username, "subject": username });
        self.pac_rows(&own, &context, Vec::new(), &[])
    }

    /// `pacClaimsFromRows()`, over the claims of the roles.
    fn pac_rows(
        &self,
        typed: &[Json],
        context: &Json,
        mut out: Vec<PacClaim>,
        ticked: &[String],
    ) -> Vec<PacClaim> {
        let username = js::or_empty(context.get("username"));
        let carried = |row: &Json| js::or_empty(row.get("attribute"));
        let reads =
            !ticked.is_empty() || typed.iter().any(|r| !carried(r).is_empty());
        let entry = reads.then(|| self.entry(&username)).flatten();
        let now = chrono::Utc::now().timestamp_millis();
        let mut dropped = Vec::new();
        for row in typed {
            let name = js::unless_null(row.get("name"));
            let kind = Some(js::or_empty(row.get("type")))
                .filter(|kind| !kind.is_empty())
                .unwrap_or_else(|| "string".to_string());
            let attribute = carried(row);
            let raw = if attribute.is_empty() {
                let said = js::unless_null(row.get("value"));
                vec![rows::expand_value(&said, context, now)]
            } else {
                let mut raw = held(entry.as_ref(), &attribute);
                if !row.get("multi").is_some_and(js::truthy) {
                    raw.truncate(1);
                }
                if raw.is_empty() {
                    // A lower layer may still answer under the name.
                    continue;
                }
                raw
            };
            let values: Option<Vec<Json>> = raw
                .iter()
                .map(|one| rows::pac_claim_value(one, &kind))
                .collect();
            let Some(values) = values else {
                dropped.push(name);
                continue;
            };
            let from = if attribute.is_empty() {
                "value"
            } else {
                "attribute"
            };
            let id = rows::pac_claim_id(&name);
            put(
                &mut out,
                PacClaim {
                    name,
                    id,
                    kind,
                    values,
                    from,
                },
            );
        }
        // Under everything above: a claim id that is taken stays theirs.
        for attribute in ticked {
            match catalogue_claim(entry.as_ref(), attribute) {
                Ok(Some(claim)) if out.iter().all(|c| c.id != claim.id) => {
                    put(&mut out, claim);
                }
                Ok(_) => {}
                Err(()) => dropped.push(attribute.clone()),
            }
        }
        if !dropped.is_empty() {
            tracing::warn!(
                "{}krb5: the PAC claim(s) {} for \"{username}\" have a value \
                 that is not their type, and are left out of the ticket. The \
                 ticket is issued with the rest.",
                tag(codes::STS_KRB_0200),
                dropped.join(", ")
            );
        }
        out
    }

    /// `kerberosPacAttributeValues()`: what every attribute of the catalogue
    /// would be for a person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pac_attribute_values(&self, username: &str) -> Json {
        let entry = self.entry(username);
        let mut by = Map::new();
        for row in self.rows() {
            let Ok(Some(claim)) = catalogue_claim(entry.as_ref(), &row.ldap)
            else {
                continue;
            };
            let value = claim.values.iter().map(js::string);
            let value = value.collect::<Vec<_>>().join(", ");
            by.insert(
                row.ldap.to_lowercase(),
                json!({ "claimId": claim.id, "values": claim.values,
                        "value": value, "source": "directory" }),
            );
        }
        json!({ "entryFound": entry.is_some(), "byLdap": by })
    }
}
