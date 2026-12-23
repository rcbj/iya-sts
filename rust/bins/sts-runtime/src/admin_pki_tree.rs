// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin-api/pki`'S `tree`: `common/pki.js`'s `describeTree()` — the
//! service Root, the process branch and the realm's own, each Issuing CA
//! with what it has certified — read from the rows, no private key in it.
//!
//! NOT PORTED: a CA key held in a hardware token, so every tier's key is in
//! software here and none is waiting to be destroyed.

use serde_json::{json, Value as Json};
use sts_enroll::wiring::Families;
use sts_mgmt_api::tables::tables;
use sts_pki::authority::catalog::{
    self, ScopeKind, PROCESS_SCOPE, SERVICE_SCOPE,
};
use sts_pki::authority::hierarchy::ms_of;
use sts_pki::authority::Authority;

fn text(one: &Json, name: &str) -> String {
    one[name].as_str().unwrap_or_default().to_string()
}

/// `value || null`.
fn or_null(value: &Json) -> Json {
    match value {
        Json::String(text) if text.is_empty() => Json::Null,
        other => other.clone(),
    }
}

/// What a tier or a use case is for, as the report publishes it.
fn what_of(table: &str, id: &str) -> Json {
    let rows = &tables().family_views["pki"][table];
    let found = rows
        .as_array()
        .and_then(|rows| rows.iter().find(|one| one["id"] == id));
    found.map_or_else(|| json!(""), |one| one["what"].clone())
}

fn expired(one: &Json) -> bool {
    ms_of(&text(one, "notAfter"))
        .is_some_and(|ends| ends < chrono::Utc::now().timestamp_millis())
}

/// `describeTier()`.
fn tier(one: Option<&Json>) -> Json {
    let Some(one) = one.filter(|one| one.is_object()) else {
        return Json::Null;
    };
    let use_case = text(one, "useCase");
    json!({
        "tier": one["tier"],
        "useCase": or_null(&one["useCase"]),
        "label": one["label"],
        "what": if use_case.is_empty() {
            what_of("tiers", &text(one, "tier"))
        } else {
            what_of("useCases", &use_case)
        },
        "scope": or_null(&one["scope"]),
        "subject": one["subject"],
        "serialHex": one["serialHex"],
        "notBefore": one["notBefore"],
        "notAfter": one["notAfter"],
        "keyAlg": one["keyAlg"],
        "signatureAlg": one["signatureAlg"],
        "altKeyAlg": or_null(&one["altKeyAlg"]),
        "altSignatureAlg": or_null(&one["altSignatureAlg"]),
        "thumbprint": one["thumbprint"],
        "imported": one["imported"] == json!(true),
        "certificatePem": one["certificatePem"],
        "expired": expired(one),
    })
}

/// `describeCertificate()`: member by member, so that a private key on the
/// row is not in it.
fn certificate(one: &Json) -> Json {
    let chain = one["chainPem"].as_array().cloned().unwrap_or_default();
    json!({
        "slot": one["slot"],
        "useCase": one["useCase"],
        "label": one["label"],
        "alg": text(one, "alg"),
        "keyAlg": text(one, "keyAlg"),
        "signatureAlg": text(one, "signatureAlg"),
        "subject": one["subject"],
        "serialHex": one["serialHex"],
        "notBefore": one["notBefore"],
        "notAfter": one["notAfter"],
        "expired": expired(one),
        "thumbprint": one["thumbprint"],
        "pinned": one["pinned"] == json!(true),
        "certificatePem": one["certificatePem"],
        "chainPem": chain,
        "createdAt": one["createdAt"],
    })
}

/// `describeScope()`.
fn scope(a: &Authority, id: &str) -> Json {
    let row = a.raw_row_for(id).unwrap_or(Json::Null);
    let (kind, kind_name) = if id == PROCESS_SCOPE {
        (ScopeKind::Process, "process")
    } else {
        (ScopeKind::Realm, "realm")
    };
    let intermediate = tier(row.get("intermediate"));
    let issuing: Vec<Json> =
        catalog::use_cases_for(kind, a.config().multi_cell)
            .into_iter()
            .map(|one| {
                let ca = tier(row["issuing"].get(one.id));
                let certified = a.certificates_for(id, one.id);
                json!({
                    "id": one.id,
                    "label": one.label,
                    "what": what_of("useCases", one.id),
                    "built": !ca.is_null(),
                    "ca": ca,
                    "certified":
                        certified.iter().map(certificate).collect::<Vec<_>>(),
                })
            })
            .collect();
    json!({
        "scope": id,
        "kind": kind_name,
        "label": if kind == ScopeKind::Process { "Process" } else { id },
        "built": !intermediate.is_null(),
        "keyAlg": text(&row, "keyAlg"),
        "signatureAlg": text(&row, "signatureAlg"),
        // A branch built classical on purpose says `none`; one built before
        // the member was recorded says nothing.
        "altKeyAlg": match row.get("altKeyAlg") {
            Some(Json::Null) => json!("none"),
            _ => json!(text(&row, "altKeyAlg")),
        },
        "organisation": text(&row, "organisation"),
        "country": text(&row, "country"),
        "intermediate": intermediate,
        "issuing": issuing,
    })
}

/// `caKeysReport()`.
fn ca_keys(a: &Authority, f: &Families, scopes: &[&str]) -> Json {
    let setting = f.settings.value_of("pki.caKeysInHsm");
    let setting = match setting.as_str() {
        one @ ("on" | "off") => one,
        _ => "auto",
    };
    let row = |scope: &str, one: &Json| {
        let alternative = !text(one, "altPrivateKeyPem").is_empty();
        let label = match text(one, "label") {
            none if none.is_empty() => text(one, "tier"),
            own => own,
        };
        json!({
            "scope": scope,
            "tier": one["tier"],
            "useCase": or_null(&one["useCase"]),
            "label": label,
            "location": "software",
            "altLocation": alternative.then_some("software"),
            "imported": one["imported"] == json!(true),
        })
    };
    let mut tiers = Vec::new();
    if let Some(root) = a.service_root() {
        tiers.push(row(SERVICE_SCOPE, &root));
    }
    for scope in scopes {
        let held = a.raw_row_for(scope).unwrap_or(Json::Null);
        let issuing = held["issuing"].as_object();
        let below = issuing.into_iter().flat_map(|all| all.values());
        let all = held.get("intermediate").into_iter().chain(below);
        tiers.extend(all.filter(|t| t.is_object()).map(|t| row(scope, t)));
    }
    let days = f.settings.value_of("pki.hsmKeyDestroyGraceDays").as_int();
    json!({
        "setting": setting,
        "inHsm": false,
        "token": "",
        "why": if setting == "off" {
            "pki.caKeysInHsm is off"
        } else {
            "no HSM token is open in this process (keys.signingKeyToken)"
        },
        "tiers": tiers,
        "destroyGraceDays": days,
        "pendingDestruction": [],
    })
}

/// `describeTree([realm])`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn tree(a: &Authority, f: &Families, realm: &str) -> Json {
    let root = a.service_root();
    let service = a.raw_row_for(SERVICE_SCOPE).unwrap_or(Json::Null);
    let scopes = [PROCESS_SCOPE, realm];
    json!({
        "root": tier(root.as_ref()),
        "rootBuilt": root.is_some(),
        "persisted": a.persists(),
        "organisation": text(&service, "organisation"),
        "useCases": tables().family_views["pki"]["useCases"],
        "scopes": scopes.map(|one| scope(a, one)),
        "caKeys": ca_keys(a, f, &scopes),
    })
}
