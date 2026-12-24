// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHETHER A TOKEN THAT IS OUT WOULD STILL BE ISSUED
//! (`token_redecision.ts`): the issuance policy is asked again about what
//! the token's record says, and the eligibility policy about each role it
//! carries. The question is a preview: nothing is audited or counted, the
//! device is left to the next request, and the risk was judged at the
//! sign-in. Of an application that enforces fine-grained authorization,
//! its policy is asked about each of the token's `authorization_details` it
//! declares, as at the token's next refresh.
//!
//! **ONLY A POLICY THAT SAYS NO ENDS A TOKEN.** One that cannot be read or
//! evaluated ends none: its next refresh is refused in the ordinary way, and
//! a fault that ended every token of a realm could not be taken back.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::json;
use sts_core::errors::codes;
use sts_core::realm;
use sts_directory::EntryExt;
use sts_oauth::js::string_of;
use sts_pdp::eligibility::{Question, Stage};
use sts_pdp::fga;
use sts_pdp::issuance::Kind;

use super::units::Memo;
use super::Json;
use crate::family::Shared;
use crate::family_authzen::world::fga_state;

const SUBJECT: &str =
    "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
/// `ATTRIBUTE_PREFIX`: a person's own attribute, by its name in the
/// directory.
const PREFIX: &str = "urn:sts:xacml:attribute:";

/// The kinds of token a client is issued by the authorization server.
const DECIDED: [&str; 2] = ["access_token", "refresh_token"];

fn text(record: &Json, name: &str) -> String {
    string_of(record.get(name))
}

fn list(record: &Json, name: &str) -> Vec<String> {
    let held = record[name].as_array().into_iter().flatten();
    held.map(|one| string_of(Some(one))).collect()
}

/// `questionKey()`: tokens that would be decided alike are decided once.
fn question(record: &Json) -> String {
    let of = |name: &str| record.get(name).cloned().unwrap_or(Json::Null);
    json!([
        of("kind"),
        of("client_id"),
        of("username"),
        of("sub"),
        of("scope"),
        of("grant"),
        of("sessionId"),
        of("sessionAuthenticated"),
        of("roles"),
        of("acr"),
        of("amr"),
        of("authorizationDetails"),
    ])
    .to_string()
}

/// Whether the policies now refuse the token.
// A hot path (each token looked at): no span.
pub(super) fn refused(shared: &Shared, record: &Json, memo: &mut Memo) -> bool {
    let kind = text(record, "kind");
    let client = text(record, "client_id");
    if !DECIDED.contains(&kind.as_str()) || client.is_empty() {
        return false;
    }
    let key = question(record);
    if let Some(held) = memo.get(&key) {
        return *held;
    }
    let no = is_not_issued(shared, record, &kind, &client)
        || is_detail_refused(shared, record, &client)
        || is_not_eligible(shared, record, &client);
    memo.insert(key, no);
    no
}

/// `issuanceRefusal()`.
fn is_not_issued(
    shared: &Shared,
    record: &Json,
    kind: &str,
    client: &str,
) -> bool {
    let own = record["grant"] == "client_credentials";
    let username = text(record, "username");
    let subject = if own {
        json!({ "kind": "application", "name": client,
                "authenticated": true })
    } else if username.is_empty() {
        return false;
    } else {
        json!({ "kind": "user", "name": username,
                "authenticated": record["sessionAuthenticated"] != false })
    };
    let scope = text(record, "scope");
    let mut claims = json!({ "sub": text(record, "sub"),
                             "client_id": client, "scope": scope });
    if !username.is_empty() {
        claims["username"] = json!(username);
    }
    if record["grant"] == "token exchange" {
        let named = shared.deps.settings.value_of("roles.claimName");
        let named = Some(named.as_str()).filter(|name| !name.is_empty());
        claims[named.unwrap_or("roles")] = json!(list(record, "roles"));
    }
    let mut asked = json!({
        "application": client, "client": client, "subject": subject,
        "scopes": scope.split_whitespace().collect::<Vec<_>>(),
        "grantType": text(record, "grant"), "claims": claims,
        "risk": null, "preview": true, "deviceDeferred": true,
    });
    let sid = text(record, "sessionId");
    let session = (!sid.is_empty())
        .then(|| shared.deps.sessions.session_by_id(&sid))
        .flatten();
    if let Some(mut session) = session {
        if let Some(members) = session.as_object_mut() {
            // Proved by each request, and there is none.
            members.remove("dbsc");
        }
        asked["session"] = session;
    }
    let kinds: &[&str] = if kind == "refresh_token" {
        &["issue-refresh-token", "issue-access-token"]
    } else {
        &["issue-access-token"]
    };
    kinds
        .iter()
        .filter_map(|name| Kind::named(name))
        .any(|kind| {
            let answer = shared.issuance.preview(kind, &asked);
            let is = |name: &str| answer.detail.get(name) == Some(&json!(true));
            !answer.allowed
                && !is("deferred")
                && !is("retiring")
                && answer.decision != "Indeterminate"
        })
}

/// `fgaRefusal()`. The first detail that is not permitted answers for them
/// all, and only a denial ends the token. Details that were too large for the
/// record are decided at the next refresh, which has them whole.
fn is_detail_refused(shared: &Shared, record: &Json, client: &str) -> bool {
    let details = record["authorizationDetails"].as_array();
    let Some(details) = details.filter(|all| !all.is_empty()) else {
        return false;
    };
    if record["detailsUnknown"] == json!(true) {
        return false;
    }
    let apps = &shared.registers.apps;
    let types = apps.access_types();
    let (here, grant) = (realm::current_id(), text(record, "grant"));
    let own = grant == "client_credentials";
    let person = ["username", "sub"]
        .into_iter()
        .map(|name| text(record, name))
        .find(|name| !name.is_empty())
        .unwrap_or_default();
    let subject = fga::Who {
        id: if own { client } else { &person },
        kind: if own { "application" } else { "user" },
    };
    for detail in details {
        let declared = detail["type"].as_str().and_then(|t| types.get(t));
        let Some(definition) = declared.and_then(Json::as_object) else {
            continue;
        };
        let application = string_of(definition.get("identifier"));
        let state = fga_state(apps, &application);
        if !state.is_enforced {
            continue;
        }
        let answer = shared.engines.fga().decide(&fga::Question {
            realm: &here,
            application: &application,
            state: &state,
            detail,
            definition,
            stage: "refresh",
            client,
            subject,
            grant_type: &grant,
            is_dry_run: true,
        });
        match answer.outcome {
            fga::Outcome::Permit => {}
            fga::Outcome::Deny => return true,
            fga::Outcome::Failure => return false,
        }
    }
    false
}

/// `eligibilityRefusal()`: a role that is no dynamic one has no policy, and
/// is not this question's.
fn is_not_eligible(shared: &Shared, record: &Json, client: &str) -> bool {
    let username = text(record, "username");
    if username.is_empty() || record["grant"] == "client_credentials" {
        return false;
    }
    list(record, "roles").iter().any(|role| {
        let local = role.split_once('@').map(|(local, _)| local);
        let mut names = std::iter::once(role.as_str()).chain(local);
        names.any(|role| {
            let answer = shared.issuance.eligible(&Question {
                role: role.to_string(),
                username: username.clone(),
                application: client.to_string(),
                client_id: client.to_string(),
                stage: Stage::Issue,
                protocol: "OAuth 2.0".to_string(),
                acr: text(record, "acr"),
                amr: list(record, "amr"),
                ..Question::default()
            });
            !answer.is_eligible
                && answer.code == Some(codes::STS_XACML_0319)
                && answer.decision == "Deny"
        })
    })
}

/// `attributesRead()`: the attributes of a person that a policy of the
/// ambient realm reads, lower-cased.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn attributes_read(shared: &Shared) -> HashSet<String> {
    let read = shared.door.read(|tree, r| {
        let policies = tree.in_container(r, "policies").into_iter();
        let documents =
            policies.flat_map(|one| one.values("xacmlpolicydocument"));
        documents.flat_map(|one| designators_of(one)).collect()
    });
    read.unwrap_or_default()
}

fn compiled(pattern: &str) -> Option<Regex> {
    Regex::new(pattern)
        .inspect_err(|e| tracing::error!("a policy cannot be read: {e}"))
        .ok()
}

/// `designatorsOf()`: what a policy's document asks of the access subject.
fn designators_of(document: &str) -> Vec<String> {
    static TAG: LazyLock<Option<Regex>> = LazyLock::new(|| {
        compiled(r"<(?:[\w.-]+:)?AttributeDesignator\b([^>]*)>")
    });
    static ID: LazyLock<Option<Regex>> =
        LazyLock::new(|| compiled(r#"\bAttributeId\s*=\s*"([^"]*)""#));
    static CATEGORY: LazyLock<Option<Regex>> =
        LazyLock::new(|| compiled(r#"\bCategory\s*=\s*"([^"]*)""#));
    let first = |of: &LazyLock<Option<Regex>>, text: &str| {
        let found = of.as_ref()?.captures(text)?;
        Some(found[1].to_string())
    };
    let is_name = |name: &str| {
        name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ';')
    };
    let tags = TAG.as_ref().map(|tag| tag.captures_iter(document));
    tags.into_iter()
        .flatten()
        .filter(|tag| first(&CATEGORY, &tag[1]).as_deref() == Some(SUBJECT))
        .filter_map(|tag| first(&ID, &tag[1]))
        .filter_map(|id| match id.strip_prefix(PREFIX) {
            Some(name) => Some(name.to_lowercase()),
            None => is_name(&id).then(|| id.to_lowercase()),
        })
        .filter(|name| !name.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_says_which_attributes_it_reads() {
        let tag = |category: &str, id: &str| {
            format!(
                "<x:AttributeDesignator Category=\"{category}\" \
                     AttributeId=\"{id}\" MustBePresent=\"false\"/>"
            )
        };
        let document = [
            tag(SUBJECT, "urn:sts:xacml:attribute:Department"),
            tag(SUBJECT, "employeeType"),
            tag(SUBJECT, "urn:sts:xacml:role"),
            tag("urn:another", "mail"),
        ]
        .concat();
        assert_eq!(designators_of(&document), ["department", "employeetype"]);
        assert!(designators_of("not a policy").is_empty());
    }
}
