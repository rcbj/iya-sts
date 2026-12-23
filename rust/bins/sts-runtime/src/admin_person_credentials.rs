// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The `credentials` member of `GET /admin-api/users?user=`
//! (`admin_views.ts`'s `personCredentialsState().json`): a person's
//! assertion key pairs, one row for each of the two profiles. Never a
//! private key: whether one is held is all that is said.

use serde_json::{json, Value as Json};
use sts_enroll::assertion_keys::{PROFILES, REVOCATION_REASONS};
use sts_enroll::wiring::Families;
use sts_pki::authority::Authority;
use sts_registers::applications::write::KEY_SOURCES;
use sts_registers::js;

use super::application_credentials::{purpose_label, summaries};

fn key(one: &Json) -> Json {
    let text = |name: &str| js::or_empty(one.get(name));
    let certificate = summaries(&text("certificatePem"));
    json!({
        "handle": text("id"),
        "label": text("label"),
        "source": text("source"),
        "state": text("state"),
        "reason": text("reason"),
        "revokedAt": text("revokedAt"),
        "serialHex": text("serialHex"),
        "expiresAt": text("expiresAt"),
        "notAfter": text("notAfter"),
        "privateKeyHeld": one["privateKeyHeld"] == true,
        "certificate": certificate.first(),
        "chain": summaries(&text("chainPem")),
    })
}

/// The section, for the entry the page is about.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn state(a: &Authority, f: &Families, username: &str) -> Json {
    let people = &f.assertion_keys;
    let record = people.record_for(username);
    let pairs: Vec<Json> = PROFILES
        .iter()
        .map(|profile| {
            let held = record.as_ref().map(|r| &r[profile.id]);
            let list = |name: &str| {
                held.map_or_else(|| json!([]), |one| one[name].clone())
            };
            let keys: Vec<Json> = held
                .and_then(|one| one["keys"].as_array())
                .into_iter()
                .flatten()
                .map(key)
                .collect();
            let valid =
                keys.iter().filter(|one| one["state"] == "valid").count();
            json!({
                "purpose": profile.id,
                "label": purpose_label(profile.id),
                "held": valid > 0,
                "keys": keys,
                "valid": valid,
                "atCap": held.is_some_and(|one| one["atCap"] == true),
                "handleLabel": profile.handle_label,
                "issuers": list("declaredIssuers"),
                "effectiveIssuers": list("issuers"),
                "attributes": { "issuer": profile.issuer,
                                "keys": profile.keys,
                                "privateKey": profile.private_key },
            })
        })
        .collect();
    json!({
        // The directory is always loaded here.
        "storable": true,
        "found": record.is_some(),
        "keyPairs": pairs,
        "maxPerPerson": people.max_per_person(),
        "revocationReasons": REVOCATION_REASONS,
        "caAvailable": a.has_chain(&sts_core::realm::current_id()),
        "sealsAtRest": a.persists(),
        "selfService": f.settings.value_of("pki.personSelfService").as_bool(),
        "sources": KEY_SOURCES,
    })
}
