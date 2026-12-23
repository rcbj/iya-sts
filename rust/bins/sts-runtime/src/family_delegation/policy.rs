// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY DELEGATE TO WHOM, as an administrator reads it: the policy
//! WS-Trust and the token exchange are decided by
//! (`common/delegation_policy.ts`'s `list()`), and the same entries as the
//! KDC reads them, with what a pair can still fail on
//! (`kerberos/krb5_principals.js`'s `delegationPolicy()`).
//!
//! Each is a walk of the realm's applications, and the first of its people
//! too, which is why only a console page asks.

use serde_json::{json, Value as Json};
use sts_directory::Entry;
use sts_directory::{Directory, EntryExt};
use sts_oauth::delegation_policy::{attributes, values_of, DelegationPolicy};
use sts_registers::js::locale_compare;

use super::register::text;

// Hot paths, all three (a member of an entry): no span.
fn held(row: &Json, attribute: &str) -> Vec<String> {
    values_of(row["fields"].get(attribute))
}

fn flagged(row: &Json, attribute: &str) -> bool {
    held(row, attribute)
        .iter()
        .any(|v| v.eq_ignore_ascii_case("TRUE"))
}

fn semantics(row: &Json) -> Vec<String> {
    let all = held(row, attributes::SEMANTICS);
    all.iter().map(|v| v.to_lowercase()).collect()
}

fn impersonates(row: &Json) -> bool {
    semantics(row).iter().any(|v| v == "impersonation")
}

fn by(first: &'static str, then: &'static str, rows: &mut [Json]) {
    rows.sort_by(|a, b| {
        locale_compare(text(a, first), text(b, first))
            .then_with(|| locale_compare(text(a, then), text(b, then)))
    });
}

/// The pairs and intermediaries `rows` say, without the people.
#[tracing::instrument(level = "debug", skip_all)]
pub fn exchange(policy: &DelegationPolicy) -> Json {
    let mut pairs = Vec::new();
    let mut intermediaries = Vec::new();
    for row in &policy.directory.list() {
        let id = text(row, "identifier");
        let groups = held(row, attributes::SUBJECT_GROUP);
        for target in held(row, attributes::DELEGATE_TO) {
            let mut to = policy.resolve_target(&target, "audience");
            if to.is_empty() {
                to = policy.resolve_target(&target, "appliesTo");
            }
            let warning = match to.is_empty() {
                true => format!(
                    "No application here has registered \"{target}\"; it is \
                     matched exactly as written."
                ),
                false => String::new(),
            };
            pairs.push(json!({
                "mechanism": "constrained", "intermediary": id,
                "target": target, "targetApplication": to,
                "attribute": attributes::DELEGATE_TO, "setOn": id,
                "setOnRole": "intermediary",
                "impersonates": impersonates(row), "subjectGroups": groups,
                "targetKnown": !to.is_empty(), "warning": warning,
            }));
        }
        for who in held(row, attributes::ACT_ON_BEHALF_OF) {
            let found = policy.application_for(&who);
            let warning = match &found {
                None => format!(
                    "No application here is called \"{who}\", so nothing can \
                     act under that name."
                ),
                Some(_) => String::new(),
            };
            let theirs = found.unwrap_or(Json::Null);
            pairs.push(json!({
                "mechanism": "resource-based", "intermediary": who,
                "target": id, "targetApplication": id,
                "attribute": attributes::ACT_ON_BEHALF_OF, "setOn": id,
                "setOnRole": "target",
                "impersonates": impersonates(&theirs),
                "subjectGroups": held(&theirs, attributes::SUBJECT_GROUP),
                "targetKnown": true, "warning": warning,
            }));
        }
        let allowed = semantics(row);
        let default = held(row, attributes::DEFAULT_SEMANTICS)
            .first()
            .map(|v| v.to_lowercase())
            .unwrap_or_default();
        let protected = flagged(row, attributes::NOT_DELEGATED);
        if !allowed.is_empty()
            || !default.is_empty()
            || protected
            || !groups.is_empty()
        {
            intermediaries.push(json!({
                "application": id, "impersonates": impersonates(row),
                "semantics": allowed, "defaultSemantics": default,
                "notDelegated": protected, "subjectGroups": groups,
            }));
        }
    }
    by("target", "intermediary", &mut pairs);
    by("application", "application", &mut intermediaries);
    json!({
        "pairs": pairs, "intermediaries": intermediaries,
        "protectedGroups": policy.protected_group_names(),
        "enforced": policy.mode.authorizes_delegation(),
        "attributes": {
            "DELEGATE_TO": attributes::DELEGATE_TO,
            "ACT_ON_BEHALF_OF": attributes::ACT_ON_BEHALF_OF,
            "SUBJECT_GROUP": attributes::SUBJECT_GROUP,
            "SEMANTICS": attributes::SEMANTICS,
            "DEFAULT_SEMANTICS": attributes::DEFAULT_SEMANTICS,
            "NOT_DELEGATED": attributes::NOT_DELEGATED,
            "MAY_ACT": attributes::MAY_ACT,
        },
    })
}

/// `delegationFlaggedPersons()`: whoever says something of who may act for
/// them.
#[tracing::instrument(level = "debug", skip_all)]
pub fn people(tree: &Directory, r: usize) -> Vec<Json> {
    let said = |entry: &Entry| {
        let first = |name: &str| entry.first(name).unwrap_or("").to_string();
        let protected = first("stsnotdelegated").eq_ignore_ascii_case("TRUE");
        let may_act = first("stsmayact");
        let allowed = entry.values("stsdelegationsemantics").to_vec();
        let default = first("stsdefaultdelegationsemantics");
        // Read before the DN is taken apart, which costs more.
        if !protected
            && may_act.is_empty()
            && allowed.is_empty()
            && default.is_empty()
            || !tree.is_person_dn(r, &entry.dn)
        {
            return None;
        }
        Some(json!({
            "username": Directory::username_of_dn(&entry.dn),
            "dn": entry.dn, "notDelegated": protected, "mayAct": may_act,
            "semantics": allowed, "defaultSemantics": default,
        }))
    };
    let realm = tree.realms().get(r);
    let mut out: Vec<Json> = realm
        .into_iter()
        .flat_map(|realm| realm.entries.values().filter_map(said))
        .collect();
    by("username", "dn", &mut out);
    out
}

/// What the KDC says of the names in a pair.
pub trait Kdc {
    /// The Kerberos realm of the ambient realm.
    fn realm(&self) -> String;
    /// `kerberosServiceOf(spn, realm)`: the entry a service principal is.
    fn service_of(&self, principal: &str, realm: &str) -> String;
    /// `find()`: whether the KDC has the principal.
    fn has(&self, name: &[String], realm: &str) -> bool;
}

/// `delegationPolicy()`: the pairs and the flagged accounts of the realm's
/// Kerberos services, `rows` being its applications.
#[tracing::instrument(level = "debug", skip_all)]
pub fn kerberos(kdc: &dyn Kdc, rows: &[Json]) -> Json {
    let realm = kdc.realm();
    let suffix = format!("@{realm}");
    let is_service = |row: &Json| {
        let id = text(row, "identifier");
        (id.ends_with(&suffix) && id.contains('/'))
            || held(row, "krb5ServicePrincipalName").iter().any(|spn| {
                spn.contains('/')
                    && (!spn.contains('@') || spn.ends_with(&suffix))
                    && kdc.service_of(spn, &realm) == id
            })
    };
    let by_id = |id: &str| rows.iter().find(|r| r["identifier"] == id);
    let known = |name: &str| {
        let bare = name.rsplit_once('@').map_or(name, |(bare, _)| bare);
        let parts: Vec<String> = bare.split('/').map(String::from).collect();
        kdc.has(&parts, &realm)
            || !name.contains('/') && by_id(name).is_some_and(is_service)
    };
    let named = |name: &str| match name.contains('@') || !name.contains('/') {
        true => name.to_string(),
        false => format!("{name}{suffix}"),
    };
    let mut pairs = Vec::new();
    let mut accounts = Vec::new();
    for row in rows.iter().filter(|r| is_service(r)) {
        let id = text(row, "identifier");
        let note = text(row, "description");
        let impersonates = impersonates(row);
        for target in held(row, attributes::DELEGATE_TO) {
            let has = known(&target);
            let mut warnings = Vec::new();
            if !impersonates {
                warnings.push(NOT_FORWARDABLE.to_string());
            }
            if !has {
                warnings.push(format!(
                    "This KDC has no principal called {target}. The \
                     attribute names a SERVICE by its identifier (SPN@REALM) \
                     and has to match exactly; a ticket request for a name \
                     this KDC does not know is refused before the policy is \
                     ever asked."
                ));
            }
            pairs.push(json!({
                "mechanism": "classic", "type": "krb5-s4u2proxy-classic",
                "frontEnd": id, "target": named(&target), "realm": realm,
                "attribute": attributes::DELEGATE_TO, "setOn": id,
                "setOnRole": "front end",
                "requires": "a FORWARDABLE evidence ticket, which S4U2Self \
                             only returns to an account allowing \
                             impersonation (appDelegationSemantics)",
                "targetKnown": has, "warning": warnings.join(" "),
                "note": note,
            }));
        }
        for requester in held(row, attributes::ACT_ON_BEHALF_OF) {
            let meant = requester.contains('/') || by_id(&requester).is_some();
            let warning = match meant && !known(&requester) {
                true => format!(
                    "This KDC has no principal called {requester}. Whoever \
                     the attribute meant to authorize cannot present a \
                     ticket here under that name."
                ),
                false => String::new(),
            };
            pairs.push(json!({
                "mechanism": "rbcd", "type": "krb5-s4u2proxy-rbcd",
                "frontEnd": named(&requester), "target": id, "realm": realm,
                "attribute": attributes::ACT_ON_BEHALF_OF, "setOn": id,
                "setOnRole": "back end",
                "requires": "PA-PAC-OPTIONS with the resource-based bit. It \
                             needs NO forwardable evidence and no flag on \
                             the front end, which is why it is the easier \
                             path",
                "targetKnown": known(id), "warning": warning, "note": note,
            }));
        }
        let protected = first_is_true(row, attributes::NOT_DELEGATED);
        let trusted = first_is_true(row, "krb5TrustedForDelegation");
        let effects: Vec<&str> = [
            (protected, PROTECTED),
            (impersonates, TRANSITION),
            (trusted, UNCONSTRAINED),
        ]
        .into_iter()
        .filter_map(|(holds, says)| holds.then_some(says))
        .collect();
        if !effects.is_empty() {
            accounts.push(json!({
                "principal": id, "realm": realm, "notDelegated": protected,
                "trustedToAuthenticateForDelegation": impersonates,
                "okAsDelegate": trusted, "autoCreated": false,
                "description": note, "effects": effects,
            }));
        }
    }
    by("target", "frontEnd", &mut pairs);
    by("principal", "principal", &mut accounts);
    json!({ "pairs": pairs, "accounts": accounts })
}

// The KDC reads the first value only.
fn first_is_true(row: &Json, attribute: &str) -> bool {
    held(row, attribute)
        .first()
        .is_some_and(|v| v.eq_ignore_ascii_case("TRUE"))
}

const NOT_FORWARDABLE: &str = "This account does not allow IMPERSONATION \
    (appDelegationSemantics, which replaced \
    TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION), so the ticket it gets back from \
    S4U2Self is not FORWARDABLE — and classic constrained delegation \
    requires forwardable evidence. S4U2Self will succeed and S4U2Proxy will \
    then fail complaining about the evidence ticket, which is two steps from \
    the attribute that caused it. Resource-based delegation would not have \
    needed it.";
const PROTECTED: &str = "appNotDelegated — nobody may act for this account, \
    in any protocol, and the KDC gives it no forwardable ticket.";
const TRANSITION: &str = "appDelegationSemantics allows impersonation — \
    protocol transition. This account gets a FORWARDABLE ticket out of \
    S4U2Self, which classic constrained delegation then needs as evidence. \
    Without it S4U2Self still works and simply returns a ticket that is not \
    forwardable.";
const UNCONSTRAINED: &str = "krb5TrustedForDelegation — UNCONSTRAINED \
    delegation. Its tickets carry ok-as-delegate, ADVICE to a client that it \
    may forward its TGT here; a protected person's TGT is never forwardable, \
    so it never comes.";
