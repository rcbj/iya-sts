// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Permissions: those a resource server asks a ticket for (Federated
//! Authorization section 4.1), and those a client asks for with the ticket
//! (the Grant, section 3.3.4).

use serde_json::{json, Value as Json};
use sts_core::errors::codes;

use crate::js;
use crate::properties::MAX_PERMISSIONS;
use crate::refusal::Refusal;

/// One resource and the scopes asked for on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permission {
    pub resource: String,
    pub scopes: Vec<String>,
}

impl Permission {
    /// As a row, a ticket and an RPT carry it. A hot path, one object: no
    /// span.
    pub fn to_json(&self) -> Json {
        json!({ "resource_id": self.resource,
                "resource_scopes": self.scopes })
    }

    /// Those a row holds. A hot path (every ticket read): no span.
    pub fn of(rows: Option<&Json>) -> Vec<Permission> {
        let rows = rows.and_then(Json::as_array).into_iter().flatten();
        rows.map(|row| Permission {
            resource: js::member(row, "resource_id"),
            scopes: js::list(row.get("resource_scopes")),
        })
        .collect()
    }

    fn add(&mut self, scope: &str) {
        if !self.scopes.iter().any(|held| held == scope) {
            self.scopes.push(scope.to_string());
        }
    }
}

/// Each resource once, with its scopes in the order they came.
#[tracing::instrument(level = "debug", skip_all)]
pub fn grouped<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<Permission> {
    let mut out: Vec<Permission> = Vec::new();
    for (resource, scope) in pairs {
        match out.iter_mut().find(|one| one.resource == resource) {
            Some(one) => one.add(scope),
            None => out.push(Permission {
                resource: resource.to_string(),
                scopes: vec![scope.to_string()],
            }),
        }
    }
    out
}

fn malformed(why: String) -> Refusal {
    Refusal::new(400, codes::STS_UMA_0117, "invalid_request", why)
}

// One member of the request, or `None` where it is not one.
fn read_one(one: &Json) -> Option<Permission> {
    let resource = one["resource_id"].as_str().filter(|id| !id.is_empty())?;
    let scopes = one["resource_scopes"].as_array()?;
    let scopes: Option<Vec<String>> = scopes
        .iter()
        .map(|s| s.as_str().filter(|s| !s.is_empty()).map(str::to_string))
        .collect();
    Some(Permission {
        resource: resource.to_string(),
        scopes: scopes.filter(|all| !all.is_empty())?,
    })
}

/// `readPermissions()`: what a ticket is asked for. `registered` answers the
/// scopes of a resource the asking server registered for this owner, and
/// `None` for any other.
#[tracing::instrument(level = "debug", skip_all)]
pub fn read(
    body: Option<&Json>,
    registered: impl Fn(&str) -> Option<Vec<String>>,
) -> Result<Vec<Permission>, Refusal> {
    let one = std::slice::from_ref;
    let items = match body {
        None | Some(Json::Null) => &[],
        Some(Json::Array(all)) => all.as_slice(),
        Some(other) => one(other),
    };
    if items.is_empty() {
        return Err(malformed(
            "A permission request is an object, or a non-empty array of \
             objects, each with resource_id and resource_scopes."
                .to_string(),
        ));
    }
    if items.len() > MAX_PERMISSIONS {
        return Err(malformed(format!(
            "A permission request carries at most {MAX_PERMISSIONS} \
             permissions."
        )));
    }
    let mut out: Vec<Permission> = Vec::new();
    for item in items {
        let Some(asked) = read_one(item) else {
            return Err(malformed(
                "Every permission is an object with resource_id (a string) \
                 and resource_scopes (a non-empty array of strings)."
                    .to_string(),
            ));
        };
        let Some(held) = registered(&asked.resource) else {
            return Err(Refusal::new(
                400,
                codes::STS_UMA_0118,
                "invalid_resource_id",
                "At least one resource_id is not one this resource server \
                 registered for this resource owner.",
            ));
        };
        if asked.scopes.iter().any(|scope| !held.contains(scope)) {
            return Err(Refusal::new(
                400,
                codes::STS_UMA_0119,
                "invalid_scope",
                format!(
                    "At least one scope is not one the resource \"{}\" was \
                     registered with.",
                    asked.resource
                ),
            ));
        }
        out.push(asked);
    }
    Ok(grouped(out.iter().flat_map(|one| {
        let scopes = one.scopes.iter();
        scopes.map(|scope| (one.resource.as_str(), scope.as_str()))
    })))
}

/// `UmaGrant.requested()`: the ticket's permissions with the client's own
/// `scope` added wherever the resource was registered with it. The refusal
/// is of a scope no resource of the ticket has.
#[tracing::instrument(level = "debug", skip_all)]
pub fn with_client_scopes(
    held: &[Permission],
    asked: &str,
    registered: impl Fn(&str) -> Vec<String>,
) -> Result<Vec<Permission>, Refusal> {
    let mut out = held.to_vec();
    let all: Vec<Vec<String>> =
        out.iter().map(|one| registered(&one.resource)).collect();
    let mut is_stray = false;
    for scope in asked.split_whitespace() {
        let mut is_used = false;
        for (one, registered) in out.iter_mut().zip(&all) {
            if registered.iter().any(|held| held == scope) {
                is_used = true;
                one.add(scope);
            }
        }
        is_stray |= !is_used;
    }
    if is_stray {
        return Err(Refusal::new(
            400,
            codes::STS_UMA_0205,
            "invalid_scope",
            "At least one scope names no scope of a resource in the ticket.",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn held(id: &str) -> Option<Vec<String>> {
        let scopes = |all: &[&str]| all.iter().map(|s| s.to_string()).collect();
        match id {
            "photo" => Some(scopes(&["view", "print"])),
            "album" => Some(scopes(&["view", "list"])),
            _ => None,
        }
    }

    fn ask(id: &str, scopes: &[&str]) -> Json {
        json!({ "resource_id": id, "resource_scopes": scopes })
    }

    #[test]
    fn a_request_names_registered_resources_and_scopes() {
        let code = |body: Json| read(Some(&body), held).unwrap_err().code;
        assert_eq!(read(None, held).unwrap_err().code, codes::STS_UMA_0117);
        assert_eq!(code(json!([])), codes::STS_UMA_0117);
        assert_eq!(code(json!("photo")), codes::STS_UMA_0117);
        assert_eq!(code(ask("photo", &[])), codes::STS_UMA_0117);
        assert_eq!(code(ask("photo", &[""])), codes::STS_UMA_0117);
        assert_eq!(code(ask("other", &["view"])), codes::STS_UMA_0118);
        assert_eq!(code(ask("photo", &["list"])), codes::STS_UMA_0119);
        let many = vec![ask("photo", &["view"]); 101];
        assert_eq!(code(json!(many)), codes::STS_UMA_0117);
    }

    #[test]
    fn a_resource_named_twice_is_one_permission() {
        let body = json!([
            ask("photo", &["view", "view"]),
            ask("album", &["list"]),
            ask("photo", &["print", "view"]),
        ]);
        let read = read(Some(&body), held).unwrap();
        let rows: Vec<Json> = read.iter().map(Permission::to_json).collect();
        assert_eq!(
            json!(rows),
            json!([ask("photo", &["view", "print"]), ask("album", &["list"])])
        );
    }

    #[test]
    fn a_client_widens_a_ticket_only_by_registered_scopes() {
        let ticket = Permission::of(Some(&json!([
            ask("photo", &["view"]),
            ask("album", &["view"])
        ])));
        let of = |id: &str| held(id).unwrap_or_default();
        let more = with_client_scopes(&ticket, "print  list", of).unwrap();
        assert_eq!(more[0].scopes, ["view", "print"]);
        assert_eq!(more[1].scopes, ["view", "list"]);
        let stray = with_client_scopes(&ticket, "print delete", of);
        assert_eq!(stray.unwrap_err().code, codes::STS_UMA_0205);
        assert_eq!(with_client_scopes(&ticket, "", of).unwrap(), ticket);
    }
}
