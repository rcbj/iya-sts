// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ADMINISTRATOR READS OF THE RELATIONSHIPS
//! (`GET /admin-api/federation`): `admin_views.ts`'s `federationJson()`,
//! the list and one relationship.
//!
//! **ONLY WHAT IS SERVED IS NAMED.** An address here is copied into a
//! partner's own configuration, so the sign-out addresses are the
//! back-channel's alone until the others are answered. A partner's Shared
//! Signals have no view for a relationship yet: `signals` and
//! `outboundSignals` are null, as Node's are where its receiver cannot
//! answer. `xmlRsaGrandfathered` is absent, because this runtime honours no
//! grandfathered key.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value as Json};
use sts_directory::directory::Directory;
use sts_directory::EntryExt;
use sts_federation::record::{field_applies, js_parse_int, Record};
use sts_federation::relying::material;
use sts_federation::rules::{self, Facts, SubjectPolicy};
use sts_federation::surface::{self, Editable};
use sts_federation::{links, providers};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_registers::js;
use sts_registers::people::encode_uri_component;

use super::ports::{entry_of, people, record_of, relationships, Rules};
use super::Federation;

/// The switches, which the page draws as two buttons and not as a field.
const SWITCHES: [&str; 16] = [
    "fedEnabled",
    "fedAutocreateUsers",
    "fedUpdateUserAttributes",
    "fedProvisionGroups",
    "fedMayAssertAdministrators",
    "fedSignRequest",
    "fedAllowUnsolicited",
    "fedAcceptSignout",
    "fedRequireSignedLogout",
    "fedAllowUnencrypted",
    "fedDiscovery",
    "fedInitiateLogin",
    "fedRefreshTokens",
    "fedRegister",
    "fedWebFinger",
    "fedUserinfo",
];

/// What means nothing to a relationship that encrypts nothing.
const ENCRYPTION_FIELDS: [&str; 3] = [
    "fedEncryptionKeyType",
    "fedKeyManagementAlgorithm",
    "fedContentEncryptionAlgorithm",
];

/// The Shared Signals switches.
const SIGNAL_SWITCHES: [&str; 2] = ["fedSignalsEnabled", "fedSignalEmailMatch"];

/// `protocolEndpoints` (`forPage()`): Node's rows of what answers here.
const ENDPOINTS: [(&str, &[&str], &str); 9] = [
    ("What federation is here", &["GET"], "/federation"),
    (
        "Start a federated sign-in",
        &["GET"],
        "/federation/login/:id",
    ),
    (
        "Assertion consumer service / wreply / redirect_uri",
        &["GET", "POST"],
        "/federation/acs/:id",
    ),
    (
        "Link a partner's subject at first sign-in",
        &["GET"],
        "/federation/link/:handle",
    ),
    (
        "A provider's server-to-server notification (#565)",
        &["POST"],
        "/federation/notifications/:id",
    ),
    (
        "This service's OWN SAML metadata, per partner",
        &["GET"],
        "/federation/metadata/:id",
    ),
    (
        "OpenID Connect Back-Channel Logout, as a relying party (#167)",
        &["POST"],
        "/federation/backchannel-logout/:id",
    ),
    (
        "Push endpoint for a federation partner's Shared Signals (RFC 8935)",
        &["POST"],
        "/federation/signals/:id",
    ),
    ("Federation partner chooser", &["GET"], "/authn/select-idp"),
];

/// A parameter of the query, as text.
fn asked_for(query: &Query, name: &str) -> String {
    js::or_empty(query.get(name))
}

/// `null` for nothing asked.
fn or_null(text: &str) -> Json {
    match text {
        "" => Json::Null,
        text => json!(text),
    }
}

/// `federationRow(record)`.
fn row_of(facts: &dyn Facts, record: &Record, dn: &str) -> Json {
    let missing = rules::missing(facts, record);
    let ready = missing.is_empty();
    let enabled = record.enabled();
    let role = record.text("fedRole");
    let short = surface::row(surface::roles(), "role", role)
        .map(|row| js::or_empty(row.get("short")))
        .filter(|short| !short.is_empty());
    let name = match record.text("fedName") {
        "" => record.id(),
        name => name,
    };
    let provider = record.text("fedProvider");
    let label = providers::profile(provider).map(|p| p.label.as_str());
    let count = |name: &str| js_parse_int(record.text(name)) as i64;
    json!({
        "id": record.id(), "name": name, "role": role,
        "roleLabel": short.unwrap_or_else(|| role.to_string()),
        "protocol": record.protocol(),
        "protocolLabel": surface::protocol_label(record.protocol()),
        "peer": record.text("fedPeer"),
        "application": record.text("fedApplication"),
        "category": category_of(record),
        "provider": provider, "providerLabel": label.unwrap_or(""),
        "enabled": enabled, "ready": ready, "missing": missing,
        "usable": enabled && ready,
        "signsIn": record.signs_in(),
        "signalsEnabled": record.signals_enabled(),
        "releases": record.list("fedRelease"),
        "mappings": record.list("fedAttributeMap"),
        "authentications": count("fedAuthentications"),
        "users": count("fedUsers"),
        "lastUser": record.text("fedLastUser"),
        "lastSeen": record.text("fedLastSeen"),
        "lastError": record.text("fedLastError"),
        "lastErrorAt": record.text("fedLastErrorAt"),
        "dn": dn,
    })
}

/// `categoryOf(record)`.
fn category_of(record: &Record) -> &'static str {
    match record.trimmed("fedProvider") {
        "" => "enterprise",
        _ => "consumer",
    }
}

fn holds(row: &Json, name: &str) -> bool {
    row[name] == true
}

fn tally<'a>(rows: &'a [Json], name: &str) -> BTreeMap<&'a str, usize> {
    let mut counts = BTreeMap::new();
    for row in rows {
        *counts.entry(row[name].as_str().unwrap_or("")).or_insert(0) += 1;
    }
    counts
}

/// The schema's own rows of the fields a relationship has that `keep`s.
fn fields_of(
    record: &Record,
    keep: impl Fn(&surface::Attribute) -> bool,
) -> Vec<Json> {
    let (role, protocol) = (record.text("fedRole"), record.protocol());
    let all = surface::schema()["attributes"].as_array();
    let all = all.map(Vec::as_slice).unwrap_or(&[]);
    surface::ATTRIBUTES
        .iter()
        .zip(all)
        .filter(|(one, _)| {
            one.editable != Editable::No
                && field_applies(one, role, protocol)
                && keep(one)
        })
        .map(|(_, row)| row.clone())
        .collect()
}

/// `enumLabels`: the label of every value a select offers.
fn labels_of(fields: &[Json]) -> Map<String, Json> {
    let mut out = Map::new();
    let values = fields.iter().filter_map(|row| row["enum"].as_array());
    for one in values.flatten().filter_map(Json::as_str) {
        let known = surface::row(surface::mechanisms(), "mechanism", one)
            .or_else(|| {
                surface::row(surface::subject_policies(), "policy", one)
            });
        if let Some(known) = known {
            out.insert(one.to_string(), known["label"].clone());
        }
    }
    out
}

impl Federation {
    /// `federationJson(req)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn view(&self, asked: &Asked<'_>) -> Json {
        let wanted = asked_for(asked.query, "relationship");
        let mut out = match js::trim(&wanted) {
            "" => self.list_view(asked),
            id => self.one_view(asked, id),
        };
        let all = ENDPOINTS.iter().map(|(name, methods, route)| {
            let shown = match route.split_once("/:") {
                Some((path, part)) => format!("{path}/{{{part}}}"),
                None => route.to_string(),
            };
            json!({ "name": name, "methods": methods, "route": route,
                    "url": format!("{}{shown}", asked.base) })
        });
        out["protocolEndpoints"] = all.collect();
        out
    }

    // `federationListJson(req)`.
    fn list_view(&self, asked: &Asked<'_>) -> Json {
        let facts = Rules(&self.shared.deps);
        let entries = relationships(&self.shared);
        let mut all: Vec<Json> = entries
            .iter()
            .map(|entry| row_of(&facts, &record_of(entry), &entry.dn))
            .collect();
        all.sort_by(|a, b| {
            let id = |row: &Json| js::or_empty(row.get("id"));
            js::locale_compare(&id(a), &id(b))
        });
        let text = asked_for(asked.query, "q");
        let part = js::trim(&text).to_lowercase();
        let role = asked_for(asked.query, "role");
        let role = js::trim(&role);
        let category = asked_for(asked.query, "category");
        let category = js::trim(&category);
        let matched: Vec<Json> = all
            .iter()
            .filter(|row| {
                let said = |name: &str| row[name].as_str().unwrap_or("");
                let names = ["id", "name", "peer", "application"];
                (role.is_empty() || said("role") == role)
                    && (category.is_empty() || said("category") == category)
                    && names.map(said).join(" ").to_lowercase().contains(&part)
            })
            .cloned()
            .collect();
        let paging = Paging::of(asked.query, matched.len(), Options::default());
        let shown = paging.slice(&matched);
        let count = |test: &dyn Fn(&Json) -> bool| {
            all.iter().filter(|row| test(row)).count()
        };
        let times = all.iter().filter_map(|r| r["authentications"].as_i64());
        let container = self.shared.door.read(|tree, r| {
            format!("ou=federations,{}", tree.realms()[r].base)
        });
        let settings = asked
            .setup
            .map(|setup| setup.page_settings("/admin/federation"));
        json!({
            "relationshipCount": all.len(), "matched": matched.len(),
            "shown": shown.len(),
            "ready": count(&|row| holds(row, "usable")),
            "filter": { "q": or_null(&text), "role": or_null(role),
                        "category": or_null(category) },
            "page": paging.page, "pages": paging.pages,
            "perPage": paging.per_page, "firstRow": paging.first_row,
            "lastRow": paging.last_row,
            "container": container.unwrap_or_default(),
            "max": facts.setting("federation.max"),
            "settings": settings,
            "roles": surface::roles(), "protocols": surface::protocols(),
            "paths": surface::paths(),
            "paging": paging.to_json(),
            "roleCounts": tally(&all, "role"),
            "categoryCounts": tally(&all, "category"),
            "consumerProviders": {
                "on": rules::consumer_providers_on(&facts),
                "catalogue": providers::catalogue(),
            },
            "enabledNotConfigured": count(&|row| {
                holds(row, "enabled") && !holds(row, "ready")
            }),
            "authentications": times.sum::<i64>(),
            "relationships": shown,
        })
    }

    // The people of `linkedThrough(id)`, by name.
    fn linked(&self, id: &str) -> Vec<(String, String, String)> {
        let prefix = format!("{id} ");
        let found = self.shared.door.read(|tree, r| {
            let mut out = Vec::new();
            for one in people(tree, r) {
                for value in one.values("federationlink") {
                    if value.starts_with(&prefix) {
                        out.push((
                            Directory::person_name_of(one),
                            one.dn.clone(),
                            value.to_string(),
                        ));
                    }
                }
            }
            out
        });
        let mut found = found.unwrap_or_default();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    }

    // `federationDetailJson(req, id)`.
    fn one_view(&self, asked: &Asked<'_>, id: &str) -> Json {
        let facts = Rules(&self.shared.deps);
        let entries = relationships(&self.shared);
        let Some(entry) = entry_of(&entries, id) else {
            return json!({ "found": false, "id": id,
                           "paths": surface::paths() });
        };
        let record = record_of(entry);
        let now = sts_core::time::now_ms_f64();
        let relying = record.is_relying();
        let oidc = record.protocol() == "oidc";
        let encrypts = record.encrypts();
        let base = asked.base;
        // The base is the realm's own: the one the wire uses, a proxy's
        // forwarded headers and the realm's prefix included.
        let local = |name: &str| {
            let id = encode_uri_component(record.id());
            format!("{}/{id}", surface::path(name))
        };
        let at = |name: &str| format!("{base}{}", local(name));
        let login = local("login");
        let mut sign_out = Map::new();
        let ends: &[_] = match record.protocol() {
            _ if !relying => &[],
            "saml2" => &[("singleLogout", "slo")],
            "wsfed" => &[("signOutCleanup", "slo")],
            "oidc" => &[
                ("backchannelLogout", "backchannelLogout"),
                ("frontchannelLogout", "frontchannelLogout"),
                ("postLogoutRedirect", "slo"),
            ],
            _ => &[],
        };
        for (name, path) in ends {
            sign_out.insert(name.to_string(), json!(at(path)));
        }
        let mut endpoints = json!({
            "assertionConsumerService": at("acs"),
            "login": self.shared.deps.registry.href(&login),
            "metadata": matches!(
                record.protocol(), "saml2" | "saml11" | "wsfed"
            ).then(|| at("metadata")),
            "jwks": (oidc && relying).then(|| at("jwks")),
            "initiateLogin": (oidc && relying).then(|| at("initiateLogin")),
        });
        if let Some(all) = endpoints.as_object_mut() {
            all.extend(sign_out.clone());
        }
        let signal =
            |a: &surface::Attribute| surface::SIGNAL_FIELDS.contains(&a.name);
        let set_fields = fields_of(&record, |a| {
            a.editable == Editable::Set
                && !signal(a)
                && !SWITCHES.contains(&a.name.as_str())
                && (oidc || a.name != "fedTrustAnchor")
                && (encrypts || !ENCRYPTION_FIELDS.contains(&a.name.as_str()))
        });
        let multi_fields =
            fields_of(&record, |a| a.editable == Editable::Multi && !signal(a));
        let signal_fields = fields_of(&record, |a| {
            relying
                && a.editable == Editable::Set
                && signal(a)
                && !SIGNAL_SWITCHES.contains(&a.name.as_str())
        });
        let mut fields = record.json();
        if let Some(all) = fields.as_object_mut() {
            for one in surface::ATTRIBUTES.iter().filter(|a| a.sensitive) {
                // A list is said to be set whatever it holds, as Node says.
                let held = one.multi || !record.text(&one.name).is_empty();
                let said = if held { "(set — not returned)" } else { "" };
                all.insert(one.name.clone(), json!(said));
            }
        }
        // Paged before a link is taken apart: ten thousand linked people is
        // an ordinary relationship.
        let linked = match relying {
            true => self.linked(record.id()),
            false => Vec::new(),
        };
        let options = Options {
            name: "links",
            noun: "links",
            ..Options::default()
        };
        let paging = Paging::of(asked.query, linked.len(), options);
        let shown: Vec<Json> = paging
            .slice(&linked)
            .iter()
            .map(|(username, dn, value)| {
                let mut row = json!({ "username": username, "dn": dn,
                                      "link": value });
                if let Some(link) = links::parse(value) {
                    row["issuer"] = json!(link.issuer);
                    row["subject"] = json!(link.subject);
                }
                row
            })
            .collect();
        let unmapped = match relying {
            true => self.stores.unmapped_of(record.id()),
            false => Vec::new(),
        };
        let provider =
            providers::profile(record.text("fedProvider")).map(|p| {
                json!({
                    "id": p.id, "label": p.label, "note": p.note,
                    "docs": p.docs,
                    "realmOn": rules::consumer_providers_on(&facts),
                })
            });
        let [signals, arrivals, outbound] = match self.shared.signals() {
            Some(signals) => signals.shown_of(&record),
            None => [Json::Null, json!([]), Json::Null],
        };
        let more = json!({
            "endpoints": endpoints,
            "fields": fields,
            "editable": fields_of(&record, |_| true),
            "unmappedAttributes": unmapped,
            "signals": signals, "signalArrivals": arrivals,
            "outboundSignals": outbound,
            "encryption": material::encryption_view(&facts, &record, now),
            "clientCertificate": material::certificate_view(&facts, &record),
            "links": shown, "linksPaging": paging.to_json(),
            "enumLabels": labels_of(&set_fields),
            "setFields": set_fields, "multiFields": multi_fields,
            "signalSetFields": signal_fields,
            "schema": surface::schema()["attributes"],
            "defaultSubjectPolicy": rules::DEFAULT_SUBJECT_POLICY,
            "autocreateDefault": facts.mode("defaultsFederatedAutocreate"),
            "subjectPolicy": SubjectPolicy::of(&record).id(),
            "encrypts": encrypts, "provider": provider,
            "paths": surface::paths(), "base": base, "loginHref": login,
            "metadataUrl": at("metadata"), "signOut": sign_out,
        });
        let mut out = row_of(&facts, &record, &entry.dn);
        out["found"] = json!(true);
        if let (Some(all), Json::Object(more)) = (out.as_object_mut(), more) {
            all.extend(more);
        }
        out
    }
}
