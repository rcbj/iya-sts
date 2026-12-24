// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN ARTIFACT SAYS OF A PERSON BEYOND ITS PROTOCOL'S OWN CLAIMS
//! (`common/admin_stats.js`'s claim sets, `common/claim_attributes.ts`,
//! `common/group_claims.ts`' cap and `federation.js`' release filter, #444).
//!
//! Two stores, a realm's each: the typed claims of the seven sets
//! (`admin_stats.claimSets`) and the directory attributes ticked for each
//! (`claim_attributes.selections`). [`ClaimSets`] is the one declaration of
//! both. A [`Resolver`] reads them over a set of registers: the console's
//! are the ones its acts write, and an issuer has registers of its own
//! ([`Issuing`]), refilled at each question, so a change made anywhere is in
//! the next token.
//!
//! THE LAYERS OF A TOKEN, the later winning: the roles, the groups, the
//! ticked attributes, the typed claims; then what a federation partner is
//! released, and then the cap on a groups claim.
//!
//! A CUSTOM ATTRIBUTE of the realm is a row of the catalogue too, named as
//! it is and carried by the type of its syntax; one named as a claim of the
//! catalogue is not offered (`STS-REG-0366`).
//!
//! A changed set is said to whoever tells the receivers
//! (`announceClaimsReshaped()`, [`Signals`]).
//!
//! NOT HERE: a role chosen at a sign-in, which no register here reads.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, StoreHandles, StoreSpec};
use sts_core::settings::Settings;
use sts_directory::EntryExt;
use sts_oauth::custom_claims::{CustomClaims, ResourceLayer};
use sts_oauth::requested_claims::{Catalogue, Produced};
use sts_oid4vc::claims::{self, Known, Said, CATALOGUE};
use sts_policy::kinds::attributes::Definition;
use sts_registers::app_permissions::permissions_of;
use sts_registers::applications::actions::{ActionPorts, NoActionPorts};
use sts_registers::applications::ApplicationRegistry;
use sts_registers::claim_rows::{self as rows, SETS};
use sts_registers::group_claims::GroupClaims;
use sts_registers::js;
use sts_registers::outcome::Outcome;
use sts_registers::persona::Persona;
use sts_registers::port as rp;
use sts_registers::roles::{Roles, Who};

use crate::account_events::{Change, Reshaped, Signals};
use crate::admin_api::{
    owners::OwnerDir, LiveDir, RegSettings, RegisterParts, Registers,
};
use crate::family_policy::PersonAttributes;

/// The realm's claim sets and selections.
#[derive(Clone)]
pub struct ClaimSets {
    typed: RealmMap<Json>,
    ticked: RealmMap<Json>,
}

impl ClaimSets {
    /// Declares both, one row a realm, under the empty key an object of
    /// Node's has.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> ClaimSets {
        let one = |handle: &str| {
            RealmMap::new(lifecycle, handles, StoreSpec::persisted(handle))
        };
        ClaimSets {
            typed: one("admin_stats.claimSets"),
            ticked: one("claim_attributes.selections"),
        }
    }

    /// `claimSet(id)`: the typed claims of a set.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn typed(&self, id: &str) -> Vec<Json> {
        let held = self.typed.get("").unwrap_or(Json::Null);
        held[id]["claims"].as_array().cloned().unwrap_or_default()
    }

    /// The attributes ticked for a set, in lower case.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ticked(&self, id: &str) -> Vec<String> {
        let held = self.ticked.get("").unwrap_or(Json::Null);
        js::strings(held.get(id))
    }

    // One set's member of a store's object, every other as it is held now.
    fn put(store: &RealmMap<Json>, id: &str, fresh: Json, value: Json) {
        if !store.has("") {
            store.set("", fresh);
        }
        let kept = store.update("", |held| {
            if let Some(held) = held.as_object_mut() {
                held.insert(id.to_string(), value);
            }
        });
        if kept.is_none() {
            tracing::warn!("claims: a set's row went while it was written");
        }
    }

    fn set_typed(&self, id: &str, claims: &[Json]) {
        let row = |label: &str, kind: &str, claims: Json| json!({ "label": label, "kind": kind, "claims": claims });
        let fresh: Map<String, Json> = SETS
            .iter()
            .map(|one| {
                (one.id.to_string(), row(one.label, one.kind, json!([])))
            })
            .collect();
        let Some(set) = rows::set_of(id) else {
            return;
        };
        let value = row(set.label, set.kind, json!(claims));
        ClaimSets::put(&self.typed, id, Json::Object(fresh), value);
    }

    fn set_ticked(&self, id: &str, names: &[String]) {
        let fresh: Map<String, Json> = SETS
            .iter()
            .map(|one| (one.id.to_string(), json!([])))
            .collect();
        let fresh = Json::Object(fresh);
        ClaimSets::put(&self.ticked, id, fresh, json!(names));
    }
}

/// A row a set can tick: the catalogue's, or a custom attribute's.
#[derive(Clone)]
pub struct Row {
    pub ldap: String,
    pub claim: Vec<String>,
    pub label: String,
    pub schema: String,
    ldp_term: &'static str,
    generated: bool,
    listed: Option<&'static claims::Row>,
    pub syntax: String,
    multi: bool,
}

impl Row {
    /// Whether it is one of the realm's own.
    // A hot path: once a row; no span.
    pub fn custom(&self) -> bool {
        self.listed.is_none()
    }
    fn key(&self) -> String {
        self.ldap.to_lowercase()
    }
    fn flat(&self) -> String {
        self.claim.join(".")
    }
}

/// A name of a claims request, and the rows it asks for.
struct Named {
    asked: String,
    /// Whether it carried a language tag, and so is answered as it was asked.
    tag: bool,
    grouped: bool,
    path: Vec<String>,
    rows: Vec<Row>,
}

/// `subjectClaimsFor()`'s answer.
#[derive(Default)]
pub struct Built {
    pub claims: Map<String, Json>,
    pub report: Vec<Json>,
    pub entry_found: bool,
}

type Entry = HashMap<String, Vec<String>>;

/// `customClaimValue()`.
fn custom_value(syntax: &str, text: &str) -> Json {
    match syntax {
        "integer" => match text.trim().parse::<i64>() {
            Ok(n) if n.unsigned_abs() < (1 << 53) => json!(n),
            _ => json!(text),
        },
        "boolean" => json!(text.eq_ignore_ascii_case("true")),
        "date"
            if text.len() == 8 && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            json!(format!("{}-{}-{}", &text[..4], &text[4..6], &text[6..]))
        }
        _ => json!(text),
    }
}

fn first_text(fields: &Json, attribute: &str) -> String {
    let value = &fields[attribute];
    let first = value.as_array().map_or(Some(value), |list| list.first());
    js::unless_null(first)
}

/// The claims of the realm's sets for a person, over one set of registers.
pub struct Resolver {
    pub sets: ClaimSets,
    mode: Arc<Mode>,
    audit: Arc<sts_audit::AuditLog>,
    dir: Arc<LiveDir>,
    apps: Arc<ApplicationRegistry>,
    roles: Arc<Roles>,
    pub groups: GroupClaims,
    custom: PersonAttributes,
    signals: Signals,
}

struct Tables;

impl rp::ClaimTables for Tables {
    fn reserved_jwt_claims(&self) -> Vec<String> {
        rows::RESERVED_JWT_CLAIMS
            .iter()
            .map(|n| n.to_string())
            .collect()
    }
    fn claim_set_ids(&self) -> Vec<String> {
        rows::ids_of(&[]).iter().map(|n| n.to_string()).collect()
    }
    fn default_saml11_namespace(&self) -> String {
        rows::DEFAULT_SAML11_NAMESPACE.to_string()
    }
}

struct Keys(Arc<LiveDir>);

impl rp::IdentityKeys for Keys {
    fn identity_key_of(&self, name: &str) -> String {
        named(&self.0, name)
    }
}

/// `identityKeyOf()`: a subject is its person's name.
/// A hot path, asked for every claim: no span.
pub(crate) fn named(dir: &LiveDir, name: &str) -> String {
    let text = name.trim();
    if text.to_lowercase().starts_with("urn:uuid:") {
        let found =
            dir.with(|t| t.name_for_subject(&realm::current_id(), text));
        if !found.is_empty() {
            return found;
        }
    }
    sts_registers::persona::plain_identity_key(text)
}

/// `rowsInRealm()`: the catalogue, and the realm's own attributes.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn rows_with(custom: Vec<Definition>) -> Vec<Row> {
    let mut out: Vec<Row> = CATALOGUE
        .iter()
        .map(|row| Row {
            ldap: row.ldap.to_string(),
            claim: row.claim.iter().map(|c| c.to_string()).collect(),
            label: row.label.to_string(),
            schema: row.schema.to_string(),
            ldp_term: row.ldp_term,
            generated: !row.from.is_empty(),
            listed: Some(row),
            syntax: String::new(),
            multi: false,
        })
        .collect();
    let mut taken: HashSet<String> = HashSet::new();
    for row in &out {
        taken.insert(row.key());
        taken.insert(row.flat().to_lowercase());
        taken.insert(row.claim[0].to_lowercase());
    }
    taken.insert("address.country_code".into());
    for one in custom {
        if one.name.is_empty() {
            continue;
        }
        if taken.contains(&one.name.to_lowercase()) {
            tracing::warn!(
                "{}claims: the custom attribute {} in realm {} is named \
                 as a catalogue claim is, so it is not offered to the \
                 claim sets; an attribute claim (#94) can carry it under \
                 another name.",
                tag(codes::STS_REG_0366),
                one.name,
                realm::current_id()
            );
            continue;
        }
        let syntax = match one.syntax.as_str() {
            "" => "string".to_string(),
            some => some.to_string(),
        };
        out.push(Row {
            claim: vec![one.name.clone()],
            label: if one.label.is_empty() {
                one.name.clone()
            } else {
                one.label
            },
            schema: format!("Custom attribute of this realm ({syntax})"),
            ldap: one.name,
            ldp_term: "",
            generated: false,
            listed: None,
            syntax,
            multi: one.multi,
        });
    }
    out
}

/// `checkNames(names)` over these rows.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn check_names(
    mut rows: Vec<Row>,
    names: &[Json],
    with_custom: bool,
) -> (Vec<String>, Vec<String>) {
    if !with_custom {
        rows.retain(|row| !row.custom());
    }
    let (mut wanted, mut errors) = (HashSet::new(), Vec::new());
    for name in names {
        let text = js::unless_null(Some(name));
        let key = js::trim(&text).to_lowercase();
        if key.is_empty() {
            continue;
        }
        if rows.iter().any(|row| row.key() == key) {
            wanted.insert(key);
        } else {
            errors.push(format!(
                "There is no attribute called \"{}\" in the \
                 catalogue{}.",
                js::slice_utf16(&text, 80),
                if with_custom {
                    " or among this realm's custom attributes"
                } else {
                    ""
                }
            ));
        }
    }
    let names = rows
        .into_iter()
        .filter(|row| wanted.contains(&row.key()))
        .map(|row| row.ldap)
        .collect();
    (names, errors)
}

impl Resolver {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        sets: ClaimSets,
        settings: &Arc<Settings>,
        mode: &Arc<Mode>,
        audit: &Arc<sts_audit::AuditLog>,
        dir: &Arc<LiveDir>,
        apps: &Arc<ApplicationRegistry>,
        roles: &Arc<Roles>,
    ) -> Resolver {
        Resolver {
            sets,
            mode: mode.clone(),
            audit: audit.clone(),
            groups: GroupClaims::new(
                Some(Arc::new(OwnerDir(dir.clone()))),
                apps.clone(),
                Arc::new(Keys(dir.clone())),
                Arc::new(Tables),
                Arc::new(RegSettings(settings.clone())),
            ),
            custom: PersonAttributes::new(
                dir.clone(),
                settings.clone(),
                mode.clone(),
            ),
            dir: dir.clone(),
            apps: apps.clone(),
            roles: roles.clone(),
            signals: Signals::default(),
        }
    }

    /// Says a changed set there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn telling(self, signals: &Signals) -> Resolver {
        Resolver {
            signals: signals.clone(),
            ..self
        }
    }

    // `announceClaimsReshaped()` of one set.
    fn announce(&self, id: &str, names: Vec<String>, why: String) {
        if !names.is_empty() {
            self.signals.say(Change::Reshaped(Reshaped {
                sets: vec![id.to_string()],
                names,
                why,
            }));
        }
    }

    // The claims attributes make, as the set names them: the whole of a
    // nested one in a JWT, its path in SAML, the attribute in a PAC.
    fn claims_of(&self, id: &str, attributes: &[String]) -> Vec<String> {
        let rows = self.rows();
        let mut out: Vec<String> = Vec::new();
        for attribute in attributes {
            let key = attribute.to_lowercase();
            let Some(row) = rows.iter().find(|row| row.key() == key) else {
                continue;
            };
            let name = match id {
                "kerberos-pac" => row.ldap.clone(),
                "saml2" | "saml11" => row.flat(),
                _ => row.claim.first().cloned().unwrap_or_default(),
            };
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    /// `groupsOf(username)` as a claim: its name and its values; `None`
    /// where no token carries one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn groups_held(&self, username: &str) -> Option<(String, Vec<String>)> {
        let held = self.groups.groups_of(username, "").answer;
        let name = js::or_empty(held.get("claim"));
        let on = held["enabled"] != json!(false) && !name.is_empty();
        on.then(|| (name, js::strings(held.get("values"))))
    }

    /// `roles.claimFor()` of a person: `None` where they hold no role.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn roles_held(&self, username: &str) -> Option<Vec<String>> {
        let context = json!({ "username": username });
        let claim = self.role_claims(&context);
        claim.values().next().map(|held| js::strings(Some(held)))
    }

    /// `rowsInRealm()`: the catalogue, and the realm's own attributes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn rows(&self) -> Vec<Row> {
        rows_with(self.custom.definitions())
    }

    fn picked(&self, keys: &[String]) -> Vec<Row> {
        if keys.is_empty() {
            return Vec::new();
        }
        let held: HashSet<&String> = keys.iter().collect();
        let mut rows = self.rows();
        rows.retain(|row| held.contains(&row.key()));
        rows
    }

    /// `selectedNames(setId)`: as the schema spells them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn selected_names(&self, id: &str) -> Vec<String> {
        let rows = self.picked(&self.sets.ticked(id));
        rows.into_iter().map(|row| row.ldap).collect()
    }

    /// `checkNames(names)`: the names there are, in the catalogue's order,
    /// and why another is not one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check_names(
        &self,
        names: &[Json],
        with_custom: bool,
    ) -> (Vec<String>, Vec<String>) {
        check_names(self.rows(), names, with_custom)
    }

    // ---- an application's own ---------------------------------------------

    /// `applicationForClaims(name)`.
    fn application(&self, name: &str) -> Option<Json> {
        let wanted = js::trim(name);
        if wanted.is_empty() {
            return None;
        }
        self.apps
            .get(wanted)
            .or_else(|| self.apps.for_client_id(wanted))
            .or_else(|| self.apps.for_applies_to(wanted))
            .or_else(|| self.apps.for_service_principal(wanted))
    }

    /// `claimApplicationOf(id, context)`.
    fn application_of(&self, id: &str, context: &Json) -> Option<Json> {
        let own = js::or_empty(context.get("application"));
        let name = if !own.is_empty() {
            own
        } else if id == "saml2" || id == "saml11" {
            js::or_empty(context.get("audience"))
        } else {
            js::or_empty(context.get("client_id"))
        };
        self.application(&name)
    }

    /// `applicationClaimSet(id, application)`.
    fn own_claims(&self, id: &str, view: &Json) -> Vec<Json> {
        rows::own_claims_of(id, view).unwrap_or_else(|why| {
            tracing::warn!(
                "{}admin: the {id} claims the application \"{}\" carries are \
                 {why}; they are ignored and the realm's are issued.",
                tag(codes::STS_REG_0205),
                js::unless_null(view.get("identifier"))
            );
            Vec::new()
        })
    }

    /// `effectiveClaimSet(id, context)`: the realm's typed claims with the
    /// application's own.
    fn typed_for(&self, id: &str, app: Option<&Json>) -> Vec<Json> {
        let realm_rows = self.sets.typed(id);
        let own = app.map_or(Vec::new(), |view| self.own_claims(id, view));
        let Some(view) = app.filter(|_| !own.is_empty()) else {
            return realm_rows;
        };
        let mode = match rows::realm_mode_of(id, &view["fields"]) {
            none if none.is_empty() => "union".to_string(),
            some => some,
        };
        if mode == "realm" {
            return realm_rows;
        }
        let names = |list: &[Json]| -> Vec<String> {
            list.iter()
                .map(|row| js::unless_null(row.get("name")))
                .collect()
        };
        let own_names = names(&own);
        let kept = rows::combine_names(&names(&realm_rows), &own_names, &mode);
        let is_kept =
            |row: &Json| kept.contains(&js::unless_null(row.get("name")));
        realm_rows
            .into_iter()
            .filter(|row| {
                !own_names.contains(&js::unless_null(row.get("name")))
            })
            .chain(own.iter().cloned())
            .filter(is_kept)
            .collect()
    }

    /// `applicationSelection(setId, application)`.
    fn own_selection(&self, id: &str, view: &Json) -> Option<Vec<String>> {
        let attribute =
            rows::selection_attribute_of(id).filter(|_| id != "credential")?;
        let raw = first_text(&view["fields"], attribute);
        if js::trim(&raw).is_empty() {
            return None;
        }
        if let Ok(Json::Array(named)) = serde_json::from_str(&raw) {
            let (names, errors) = self.check_names(&named, true);
            if errors.is_empty() {
                return Some(names);
            }
        }
        tracing::warn!(
            "{}admin: the application \"{}\" carries {attribute} that is not \
             a JSON array of catalogue attribute names; its own {id} \
             selection is ignored and the realm's is issued.",
            tag(codes::STS_REG_0214),
            js::unless_null(view.get("identifier"))
        );
        None
    }

    /// `effectiveRows(setId, application)`.
    fn rows_for(&self, id: &str, app: Option<&Json>) -> Vec<Row> {
        let realm_keys = self.sets.ticked(id);
        let own =
            app.and_then(|view| Some((view, self.own_selection(id, view)?)));
        let Some((view, own)) = own else {
            return self.picked(&realm_keys);
        };
        let mode = match rows::realm_mode_of(id, &view["fields"]) {
            none if none.is_empty() => "application".to_string(),
            some => some,
        };
        let own: Vec<String> = own.iter().map(|n| n.to_lowercase()).collect();
        self.picked(&rows::combine_names(&realm_keys, &own, &mode))
    }

    // ---- a person's values ------------------------------------------------

    // `entryAttributes(name)`: by lower-cased name.
    fn entry(&self, username: &str) -> Option<Entry> {
        let name = named(&self.dir, username);
        if name.is_empty() {
            return None;
        }
        self.dir.with(|t| {
            let r = LiveDir::realm_index(t, &realm::current_id())?;
            let entry = t.existing_user_entry(r, &name)?;
            let held = entry.attributes.iter();
            Some(held.map(|(k, v)| (k.to_lowercase(), v.clone())).collect())
        })
    }

    /// `subjectClaimsFor(name, {}, rows)`: the claims of the rows, and where
    /// each came from.
    #[tracing::instrument(level = "debug", skip(self, rows))]
    pub fn subject_claims(&self, username: &str, rows: &[Row]) -> Built {
        if rows.is_empty() {
            return Built::default();
        }
        let entry = self.entry(username);
        let persona = self
            .mode
            .invents_claim_values()
            .then(|| Persona::for_name(&named(&self.dir, username)));
        let known = Known {
            token: &Json::Null,
            entry: entry.as_ref(),
            persona: persona.as_ref(),
        };
        let mut out = Built {
            entry_found: entry.is_some(),
            ..Built::default()
        };
        for row in rows {
            let said = match row.listed {
                Some(listed) => claims::value_for(listed, &known),
                None => custom_said(row, entry.as_ref()),
            };
            let Some(Said { value, raw, source }) = said else {
                continue;
            };
            let path: Vec<&str> =
                row.claim.iter().map(String::as_str).collect();
            out.report.push(json!({
                "ldap": row.ldap, "claim": row.flat(), "value": value,
                "source": source, "ldpTerm": row.ldp_term }));
            claims::put(&mut out.claims, &path, value);
            // The Claims Registration's `address.country_code`.
            if row.ldap == "c" {
                let code = json!(claims::alpha3(&raw));
                out.report.push(json!({
                    "ldap": row.ldap, "claim": "address.country_code",
                    "value": code, "source": source, "ldpTerm": null }));
                let path = ["address", "country_code"];
                claims::put(&mut out.claims, &path, code);
            }
        }
        out
    }

    /// `previewFor(setId, username)`: the realm's own ticked attributes.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn preview(&self, id: &str, username: &str) -> Built {
        self.subject_claims(username, &self.rows_for(id, None))
    }

    // ---- what a partner is released ---------------------------------------

    /// The realm's attribute sources.
    // Hot path: an accessor.
    pub fn attribute_sources(&self) -> Vec<sts_attribute_sources::Source> {
        crate::family_attribute_sources::register::sources_of(&self.dir)
    }

    /// The relationships this service is the identity provider of or not,
    /// each as its entry holds it, by `fedId`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn relationships(&self) -> Vec<Json> {
        let mut out: Vec<Json> = self.dir.with(|t| {
            let id = realm::current_id();
            let Some(r) = LiveDir::realm_index(t, &id) else {
                return Vec::new();
            };
            t.in_container(r, "federations")
                .into_iter()
                .map(|e| {
                    let all = |name: &str| {
                        e.attributes.get(name).cloned().unwrap_or_default()
                    };
                    json!({
                        "fedId": e.first("fedid").or(e.first("cn"))
                            .unwrap_or(""),
                        "fedRole": e.first("fedrole").unwrap_or(""),
                        "fedEnabled": e.first("fedenabled")
                            .is_some_and(|v| {
                                let on = v.trim().to_uppercase();
                                ["TRUE", "YES", "1", "ON"]
                                    .contains(&on.as_str())
                            }),
                        "fedApplication":
                            e.first("fedapplication").unwrap_or("").trim(),
                        "fedRelease": all("fedrelease"),
                        "fedAttributeMap": all("fedattributemap"),
                    })
                })
                .collect()
        });
        out.sort_by(|a, b| {
            let id = |row: &Json| js::unless_null(row.get("fedId"));
            js::locale_compare(&id(a), &id(b))
        });
        out
    }

    /// `releaseFilterFor(context)`: what the audience of an artifact may be
    /// told, where a relationship says so. By its client, then its audience
    /// whole, then the first party of it that has a policy.
    fn released_to(&self, context: &Json) -> Option<(String, HashSet<String>)> {
        let mut index: HashMap<String, (String, HashSet<String>)> =
            HashMap::new();
        for one in self.relationships() {
            let application = js::unless_null(one.get("fedApplication"));
            let names: HashSet<String> = js::strings(one.get("fedRelease"))
                .iter()
                .map(|n| js::trim(n).to_string())
                .filter(|n| !n.is_empty())
                .collect();
            if one["fedRole"] == json!("identity-provider")
                && one["fedEnabled"] == json!(true)
                && !application.is_empty()
                && !names.is_empty()
            {
                let id = js::unless_null(one.get("fedId"));
                index.insert(application, (id, names));
            }
        }
        if index.is_empty() {
            return None;
        }
        let text =
            |key: &str| js::trim(&js::or_empty(context.get(key))).to_string();
        let audience = text("audience");
        index
            .remove(&text("client_id"))
            .or_else(|| index.remove(&audience))
            .or_else(|| {
                let mut parts = audience.split_whitespace();
                parts.find_map(|part| index.remove(part))
            })
    }

    /// `applyClaimRelease(out, context, what)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn release(
        &self,
        out: &mut Map<String, Json>,
        context: &Json,
        what: &str,
    ) {
        let Some((id, names)) = self.released_to(context) else {
            return;
        };
        let before = out.len();
        let mut withheld = Vec::new();
        out.retain(|name, _| {
            let kept = names.contains(name);
            if !kept {
                withheld.push(name.clone());
            }
            kept
        });
        if !withheld.is_empty() {
            tracing::info!(
                "admin: the federation relationship \"{id}\" releases {} of \
                 {before} {what} to this audience; {} withheld. The \
                 protocol's own claims are untouched.",
                out.len(),
                withheld.join(", ")
            );
        }
    }

    // ---- the layers -------------------------------------------------------

    /// `claimApplicationsOf(ctx)`: whom an artifact is for.
    fn applications_of(&self, context: &Json) -> Vec<String> {
        let mut out: Vec<String> =
            Some(js::or_empty(context.get("application")))
                .filter(|a| !a.is_empty())
                .into_iter()
                .collect();
        let audience = js::or_empty(context.get("audience"));
        for value in audience.split_whitespace() {
            let found = self
                .apps
                .get(value)
                .map(|_| value.to_string())
                .or_else(|| {
                    self.apps
                        .for_client_id(value)
                        .or_else(|| self.apps.for_audience(value))
                        .or_else(|| self.apps.for_permission_base(value))
                        .or_else(|| self.apps.for_applies_to(value))
                        .map(|view| js::unless_null(view.get("identifier")))
                })
                .filter(|id| !id.is_empty());
            if let Some(id) = found.filter(|id| !out.contains(id)) {
                out.push(id);
            }
        }
        out
    }

    /// `resolvedRoleClaims(context)`.
    fn role_claims(&self, context: &Json) -> Map<String, Json> {
        let subject = [context.get("username"), context.get("subject")]
            .into_iter()
            .map(js::or_empty)
            .find(|name| !name.is_empty());
        let who = match &subject {
            Some(name) => Who::subject(false, name, true),
            None => {
                let client = js::or_empty(context.get("client_id"));
                Who::subject(true, &client, true)
            }
        };
        let applications = self.applications_of(context);
        // THE SESSION'S CHOSEN DYNAMIC ROLES (#1072) are for the application
        // the sign-in was for: the client a token is issued to, never the
        // resource it is for; with no client, the application the caller
        // resolved, or the one an assertion is for.
        let session_id = [context.get("session_id"), context.get("sessionId")]
            .into_iter()
            .map(js::or_empty)
            .find(|id| !id.is_empty())
            .unwrap_or_default();
        let client = js::or_empty(context.get("client_id"));
        let resolved = js::or_empty(context.get("application"));
        let chosen_for = if !client.is_empty() {
            let found = self.apps.for_client_id(&client);
            let id = found.map(|view| js::unless_null(view.get("identifier")));
            vec![id.filter(|id| !id.is_empty()).unwrap_or(client)]
        } else if !resolved.is_empty() {
            vec![resolved]
        } else {
            applications.clone()
        };
        let who = Who {
            session_id,
            selection_applications: Some(chosen_for),
            applications,
            ..who
        };
        match self.roles.claim_for(&who) {
            Some(Json::Object(claim)) => claim,
            _ => Map::new(),
        }
    }

    /// `configuredClaimObject(id, context)`.
    fn configured(
        &self,
        id: &str,
        context: &Json,
        app: Option<&Json>,
        now_ms: i64,
    ) -> Map<String, Json> {
        let typed = self.typed_for(id, app);
        let carries = |claim: &Json| {
            claim["attribute"]
                .as_str()
                .filter(|a| !a.is_empty())
                .map(str::to_lowercase)
        };
        let subject = subject_of(context);
        let entry = typed
            .iter()
            .any(|claim| carries(claim).is_some())
            .then(|| self.entry(&subject))
            .flatten();
        let mut out = Map::new();
        for claim in &typed {
            let name = js::unless_null(claim.get("name"));
            let value = match carries(claim) {
                Some(attribute) => {
                    let held = entry.as_ref().and_then(|e| e.get(&attribute));
                    let held = held.map(Vec::as_slice).unwrap_or_default();
                    rows::attribute_claim_value(held, claim)
                }
                None => {
                    let said = js::unless_null(claim.get("value"));
                    let said = rows::expand_value(&said, context, now_ms);
                    Some(rows::typed_value(&said))
                }
            };
            if let Some(value) = value {
                out.insert(name, value);
            }
        }
        out
    }

    /// `configuredJwtClaims(id, context)`: the typed rows alone, without the
    /// groups, the roles and the ticked attributes.
    #[tracing::instrument(level = "debug", skip(self, context))]
    pub fn configured_jwt_claims(
        &self,
        id: &str,
        context: &Json,
        now_ms: i64,
    ) -> Map<String, Json> {
        let app = self.application_of(id, context);
        let mut out = self.configured(id, context, app.as_ref(), now_ms);
        self.release(&mut out, context, "custom claim(s)");
        out
    }

    /// `jwtClaims(id, context)`: every layer, as a token of this set carries
    /// them.
    #[tracing::instrument(level = "debug", skip(self, context))]
    pub fn jwt_claims(
        &self,
        id: &str,
        context: &Json,
        now_ms: i64,
    ) -> Map<String, Json> {
        let app = self.application_of(id, context);
        let app = app.as_ref();
        let mut out = self.role_claims(context);
        let groups = match self.groups.jwt_claims_for(id, context) {
            Json::Object(claims) => claims,
            _ => Map::new(),
        };
        out.extend(groups.clone());
        let rows = self.rows_for(id, app);
        let ticked = self.subject_claims(&subject_of(context), &rows);
        out.extend(ticked.claims.clone());
        let typed = self.configured(id, context, app, now_ms);
        // Another layer's claim of the groups claim's name is not capped.
        let from_groups = groups.iter().next().filter(|(name, _)| {
            !ticked.claims.contains_key(*name) && !typed.contains_key(*name)
        });
        out.extend(typed);
        self.release(&mut out, context, "custom claim(s)");
        if let Some((name, _)) = from_groups {
            self.cap_groups(id, context, name, &mut out);
        }
        out
    }

    /// `samlAttributes(id, context)`: the same layers as an assertion's
    /// attributes. A list and not an object, so a name an upper layer has is
    /// taken out of the lower ones: a relying party reads the first of two.
    #[tracing::instrument(level = "debug", skip(self, context))]
    pub fn saml_attributes(
        &self,
        id: &str,
        context: &Json,
        now_ms: i64,
    ) -> Vec<Json> {
        let app = self.application_of(id, context);
        let app = app.as_ref();
        let named = |mut row: Json| {
            if id == "saml11" {
                row["namespace"] = json!(rows::DEFAULT_SAML11_NAMESPACE);
            }
            row
        };
        let typed = self.typed_attributes(id, context, app, now_ms);
        let ticked = self.rows_for(id, app);
        let own: HashSet<String> =
            ticked.iter().filter(|r| r.custom()).map(Row::key).collect();
        let subject = subject_of(context);
        let from_entry = self.subject_claims(&subject, &ticked).report;
        let from_entry = from_entry.iter().map(|said| {
            let key = js::or_empty(said.get("ldap")).to_lowercase();
            // One of the realm's own is an <AttributeValue> per value.
            let list = said["value"].as_array().filter(|_| own.contains(&key));
            named(match list {
                Some(list) => json!({ "name": said["claim"],
                    "values": list.iter().map(js::string)
                        .collect::<Vec<_>>() }),
                None => json!({ "name": said["claim"],
                    "value": js::string(&said["value"]) }),
            })
        });
        let roles = self.role_claims(context).into_iter();
        let roles = roles
            .map(|(name, held)| named(json!({ "name": name, "values": held })));
        let layers = [
            typed,
            from_entry.collect(),
            self.groups.saml_attributes_for(id, context),
            roles.collect(),
        ];
        let mut names: HashSet<String> = HashSet::new();
        let mut kept: Vec<Vec<Json>> = Vec::new();
        for mut layer in layers {
            let name = |row: &Json| js::unless_null(row.get("name"));
            layer.retain(|row| !names.contains(&name(row)));
            names.extend(layer.iter().map(name));
            kept.push(layer);
        }
        // The lowest first, as they are written.
        let mut out: Vec<Json> = kept.into_iter().rev().flatten().collect();
        if let Some((relationship, names)) = self.released_to(context) {
            let before = out.len();
            out.retain(|row| names.contains(&js::unless_null(row.get("name"))));
            if out.len() != before {
                tracing::info!(
                    "admin: the federation relationship \"{relationship}\" \
                     releases {} of {before} custom attribute(s) to this \
                     audience. The assertion's own elements are untouched.",
                    out.len()
                );
            }
        }
        out
    }

    /// The typed claims of a SAML set, as attributes.
    fn typed_attributes(
        &self,
        id: &str,
        context: &Json,
        app: Option<&Json>,
        now_ms: i64,
    ) -> Vec<Json> {
        let typed = self.typed_for(id, app);
        let carried =
            |claim: &Json| js::or_empty(claim.get("attribute")).to_lowercase();
        // Read once, and only when a row needs it.
        let entry = typed
            .iter()
            .any(|claim| !carried(claim).is_empty())
            .then(|| self.entry(&subject_of(context)))
            .flatten();
        let mut out = Vec::new();
        for claim in &typed {
            let mut row = json!({ "name": claim["name"] });
            let attribute = carried(claim);
            if attribute.is_empty() {
                let said = js::unless_null(claim.get("value"));
                row["value"] =
                    json!(rows::expand_value(&said, context, now_ms));
            } else {
                let held = entry.as_ref().and_then(|e| e.get(&attribute));
                let mut held: Vec<String> = held.cloned().unwrap_or_default();
                held.retain(|one| !one.is_empty());
                if claim["multi"] != json!(true) {
                    held.truncate(1);
                }
                // With none, a lower layer may answer under the name.
                if held.is_empty() {
                    continue;
                }
                row["values"] = json!(held);
            }
            let format = js::or_empty(claim.get("nameFormat"));
            if id == "saml2" && !format.is_empty() {
                row["nameFormat"] = json!(format);
            }
            if id == "saml11" {
                let namespace = js::or_empty(claim.get("namespace"));
                row["namespace"] = if namespace.is_empty() {
                    json!(rows::DEFAULT_SAML11_NAMESPACE)
                } else {
                    json!(namespace)
                };
            }
            out.push(row);
        }
        out
    }

    /// `permissionClaimsOf(application, exposed)`: the attributes each
    /// permission of an application maps, in lower case.
    fn mapped_by(&self, app: &Json) -> HashMap<String, Vec<String>> {
        let raw = first_text(&app["fields"], "oauthPermissionClaims");
        if js::trim(&raw).is_empty() {
            return HashMap::new();
        }
        let Ok(Json::Object(parsed)) = serde_json::from_str(&raw) else {
            tracing::warn!(
                "{}admin: the application \"{}\" carries \
                 oauthPermissionClaims that is not a JSON object; its \
                 permissions map no claim.",
                tag(codes::STS_REG_0343),
                js::unless_null(app.get("identifier"))
            );
            return HashMap::new();
        };
        parsed
            .into_iter()
            .filter_map(|(name, of)| {
                let (names, _) = self.check_names(of.as_array()?, true);
                let keys = names.iter().map(|n| n.to_lowercase()).collect();
                Some((name, keys))
            })
            .collect()
    }

    /// `resourceServerClaims(aud, user, granted)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn resource_layer(
        &self,
        audiences: &[String],
        username: &str,
        granted: &str,
    ) -> Option<ResourceLayer> {
        let granted: HashSet<&str> = granted.split_whitespace().collect();
        let mut wanted: Vec<Vec<String>> = Vec::new();
        let mut mapped: Vec<Map<String, Json>> = Vec::new();
        let mut modes: Vec<String> = Vec::new();
        for audience in audiences {
            let app = self
                .apps
                .for_audience(audience)
                .or_else(|| self.apps.for_permission_base(audience))
                .or_else(|| self.apps.for_client_id(audience))
                .or_else(|| self.apps.get(audience));
            let Some(app) = app else {
                wanted.push(Vec::new());
                mapped.push(Map::new());
                continue;
            };
            let fields = &app["fields"];
            let mut declared = js::strings(fields.get("oauthAccessTokenClaim"));
            declared.retain(|name| {
                let scope = rows::scope_of(name);
                !scope.is_empty() && granted.contains(scope)
            });
            let by_name = self.mapped_by(&app);
            let mut keys: Vec<String> = Vec::new();
            for one in permissions_of(&app) {
                let text = |name: &str| js::unless_null(one.get(name));
                let (id, name) = (text("id"), text("name"));
                let asked = (!id.is_empty() && granted.contains(id.as_str()))
                    || (audiences.len() == 1
                        && granted.contains(name.as_str()));
                if asked {
                    keys.extend(
                        by_name.get(&name).cloned().unwrap_or_default(),
                    );
                }
            }
            if !declared.is_empty() || !keys.is_empty() {
                modes.push(rows::mode_of(
                    &fields["oauthAccessTokenClaimsCombine"],
                    &["union", "intersection", "resource", "client"],
                    "union",
                ));
            }
            let claims = if username.is_empty() {
                Map::new()
            } else {
                self.subject_claims(username, &self.picked(&keys)).claims
            };
            declared.extend(claims.keys().cloned());
            wanted.push(declared);
            mapped.push(claims);
        }
        let mode = modes.first()?.clone();
        let agreed = modes.iter().all(|one| *one == mode);
        let mut out = ResourceLayer {
            mode: if agreed {
                mode
            } else {
                "intersection".to_string()
            },
            ..ResourceLayer::default()
        };
        // What every audience wants, so no one of them is told another's.
        let (first, others) = wanted.split_first()?;
        for name in first {
            if !others.iter().all(|list| list.contains(name)) {
                continue;
            }
            match mapped.iter().find_map(|claims| claims.get(name)) {
                Some(value) => {
                    out.claims.insert(name.clone(), value.clone());
                    out.granted_by_permission.push(name.clone());
                }
                None => out.named.push(name.clone()),
            }
        }
        Some(out)
    }

    /// `overage()` (#2247): a groups claim past `groups.claimMaxBytes` is a
    /// distributed claim (OIDC Core section 5.6.2) the endpoint answers.
    fn cap_groups(
        &self,
        id: &str,
        context: &Json,
        name: &str,
        out: &mut Map<String, Json>,
    ) {
        if !["access_token", "id_token"].contains(&id)
            || context["groups_uncapped"] == json!(true)
        {
            return;
        }
        let Some(size) = out.get(name).map(|v| v.to_string().len() as u64)
        else {
            return;
        };
        let budget = self.groups.max_bytes();
        let base = js::or_empty(context.get("base_url"));
        let base = base.trim_end_matches('/');
        if budget == 0 || size <= budget || base.is_empty() {
            return;
        }
        out.shift_remove(name);
        let mut add = |member: &str, key: &str, value: Json| {
            let held = out.entry(member).or_insert_with(|| json!({}));
            if !held.is_object() {
                *held = json!({});
            }
            held[key] = value;
        };
        const SOURCE: &str = "sts-groups";
        add("_claim_names", name, json!(SOURCE));
        let endpoint = format!("{base}/oauth2/groups");
        add("_claim_sources", SOURCE, json!({ "endpoint": endpoint }));
    }

    // ---- the console's acts -----------------------------------------------

    fn record(
        &self,
        id: &str,
        how: (&str, &str),
        moved: (&[String], &[String]),
        count: usize,
        refused: Option<(ErrorCode, &[String])>,
    ) {
        let label = rows::set_of(id).map_or(id, |set| set.label);
        let (how, counted) = how;
        let (added, removed) = (moved.0.join(", "), moved.1.join(", "));
        let summary = match refused {
            Some((_, errors)) => format!(
                "A change to the {label} set was refused: {}",
                errors.join(" ")
            ),
            None => {
                let what = if how == "claims" {
                    "typed claim(s)"
                } else {
                    "directory attribute(s)"
                };
                let mut said =
                    format!("The {label} set now carries {count} {what}");
                if !added.is_empty() {
                    said.push_str(&format!("; added {added}"));
                }
                if !removed.is_empty() {
                    said.push_str(&format!("; removed {removed}"));
                }
                said + "."
            }
        };
        let mut detail = json!({ "set": id, "how": how, "added": added,
                                 "removed": removed });
        detail[counted] = json!(count);
        self.audit.audit(&json!({
            "action": "claims.change",
            "outcome": if refused.is_some() { "refused" } else { "success" },
            "errorCode": refused.map_or("", |(code, _)| code.as_str()),
            "actor": "", "target": id, "channel": "http",
            "summary": summary, "detail": detail,
        }));
    }

    fn no_such_set(id: &str) -> Outcome {
        let ids = rows::ids_of(&[]);
        Outcome::marked(
            codes::STS_REG_0034,
            json!({ "ok": false, "errors": [format!(
                "There is no claim set called \"{id}\". The {} are: {}.",
                ids.len(), ids.join(", "))] }),
        )
    }

    /// `setClaimSet(id, entries)`.
    #[tracing::instrument(level = "debug", skip(self, entries))]
    pub fn set_typed(&self, id: &str, entries: &[Json]) -> Outcome {
        let Some(set) = rows::set_of(id) else {
            return Resolver::no_such_set(id);
        };
        const HOW: (&str, &str) = ("claims", "claimCount");
        let checked = rows::check_entries(id, entries);
        let before = self.sets.typed(id);
        if let Some(code) = checked.code {
            let why = Some((code, checked.errors.as_slice()));
            self.record(id, HOW, (&[], &[]), before.len(), why);
            let answer = json!({ "ok": false, "errors": checked.errors });
            return Outcome::marked(code, answer);
        }
        let names = |list: &[Json]| -> Vec<String> {
            list.iter()
                .map(|c| js::unless_null(c.get("name")))
                .collect()
        };
        let (was, now) = (names(&before), names(&checked.claims));
        let (added, removed) = moved(&was, &now);
        self.sets.set_typed(id, &checked.claims);
        tracing::info!(
            "admin: the {} claim set now has {} custom claim(s): {}",
            set.label,
            now.len(),
            or_none(&now)
        );
        self.record(id, HOW, (&added, &removed), now.len(), None);
        // One kept under its name with another value moved too.
        let changed = checked.claims.iter().filter(|claim| {
            before
                .iter()
                .any(|one| one["name"] == claim["name"] && one != *claim)
        });
        let changed = changed.map(|c| js::unless_null(c.get("name")));
        let all: Vec<String> =
            added.into_iter().chain(removed).chain(changed).collect();
        let why =
            format!("The {} claim set changed {}", set.label, all.join(", "));
        self.announce(id, all, why);
        Outcome::ok(json!({ "ok": true, "errors": [],
                            "claims": checked.claims }))
    }

    /// `setSelection(setId, names, how)`; `None` is every attribute there
    /// is.
    #[tracing::instrument(level = "debug", skip(self, names))]
    pub fn set_ticked(
        &self,
        id: &str,
        names: Option<&[String]>,
        how: &str,
    ) -> Outcome {
        let Some(set) = rows::set_of(id) else {
            return Resolver::no_such_set(id);
        };
        let how = (how, "attributeCount");
        let rows = self.rows();
        let before = self.sets.ticked(id);
        let every: Vec<String> = rows.iter().map(|r| r.ldap.clone()).collect();
        let (mut wanted, mut errors) = (Vec::<String>::new(), Vec::new());
        for name in names.unwrap_or(&every) {
            let key = js::trim(name).to_lowercase();
            if key.is_empty() || wanted.contains(&key) {
                continue;
            }
            if rows.iter().any(|row| row.key() == key) {
                wanted.push(key);
            } else {
                errors.push(format!(
                    "There is no attribute called \"{name}\" in the \
                     catalogue or among this realm's custom attributes. GET \
                     /admin-api/claims lists every one of them."
                ));
            }
        }
        if !errors.is_empty() {
            let code = codes::STS_REG_0035;
            let why = Some((code, errors.as_slice()));
            self.record(id, how, (&[], &[]), before.len(), why);
            let answer = json!({ "ok": false, "errors": errors });
            return Outcome::marked(code, answer);
        }
        let spelled = |keys: Vec<String>| -> Vec<String> {
            keys.into_iter()
                .map(|key| {
                    let row = rows.iter().find(|row| row.key() == key);
                    row.map_or(key, |row| row.ldap.clone())
                })
                .collect()
        };
        let (added, removed) = moved(&before, &wanted);
        let (added, removed) = (spelled(added), spelled(removed));
        self.sets.set_ticked(id, &wanted);
        let now = self.selected_names(id);
        tracing::info!(
            "admin: the {} set now carries the directory attribute(s) {}.",
            set.label,
            or_none(&now)
        );
        self.record(id, how, (&added, &removed), now.len(), None);
        let all = [added.as_slice(), removed.as_slice()].concat();
        let why = format!(
            "The {} set changed which directory attributes it carries ({})",
            set.label,
            all.join(", ")
        );
        self.announce(id, self.claims_of(id, &all), why);
        Outcome::ok(json!({ "ok": true, "set": id, "attributes": now,
                            "added": added, "removed": removed }))
    }

    /// `catalogueRows()`: each row, and the sets that tick it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn catalogue(&self) -> Json {
        let ticked: Vec<(&str, Vec<String>)> = SETS
            .iter()
            .map(|set| (set.id, self.sets.ticked(set.id)))
            .collect();
        self.rows()
            .iter()
            .map(|row| {
                let key = row.key();
                let sets: Map<String, Json> = ticked
                    .iter()
                    .map(|(id, on)| (id.to_string(), json!(on.contains(&key))))
                    .collect();
                json!({ "ldap": row.ldap, "claim": row.flat(),
                        "label": row.label, "schema": row.schema,
                        "sets": sets, "generated": row.generated,
                        "custom": row.custom(),
                        "syntax": if row.custom() { json!(row.syntax) }
                                  else { Json::Null } })
            })
            .collect()
    }

    /// `requestableClaims()`: every name a claims request can ask for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn requestable(&self) -> Json {
        let mut seen: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        let rows = self.rows();
        for row in &rows {
            let top = &row.claim[0];
            if row.claim.len() > 1 && seen.insert(top.clone()) {
                let ldap: Vec<&str> = rows
                    .iter()
                    .filter(|r| r.claim.len() > 1 && r.claim[0] == *top)
                    .map(|r| r.ldap.as_str())
                    .collect();
                out.push(json!({ "claim": top, "ldap": ldap.join(", "),
                    "label": format!(
                        "The whole {top} claim (OIDC Core 5.1.1)"),
                    "grouped": true }));
            }
            if seen.insert(row.flat()) {
                out.push(json!({ "claim": row.flat(), "ldap": row.ldap,
                    "label": row.label, "grouped": false }));
            }
            if row.ldap == "c" && seen.insert("address.country_code".into()) {
                out.push(json!({ "claim": "address.country_code",
                    "ldap": row.ldap, "grouped": false,
                    "label": format!("{} (ISO 3166-1 Alpha-3)", row.label) }));
            }
        }
        Json::Array(out)
    }

    /// `rowsForClaim(name)`: the rows a name of OpenID Connect Core section
    /// 5.5 asks for; none is a name there is no row for.
    fn named_by(&self, asked: &str, rows: &[Row]) -> Option<Named> {
        let raw = js::trim(asked);
        let (base, tag) = match raw.split_once('#') {
            Some((base, _)) => (base, true),
            None => (raw, false),
        };
        let key = base.to_lowercase();
        if key.is_empty() {
            return None;
        }
        let of = |is: &dyn Fn(&Row) -> bool| -> Vec<Row> {
            rows.iter().filter(|row| is(row)).cloned().collect()
        };
        let listed = |row: &Row| !row.custom();
        let also = key == "address.country_code";
        let mut found = if also {
            of(&|row| listed(row) && row.ldap == "c")
        } else {
            of(&|row| {
                listed(row)
                    && row.claim.len() > 1
                    && row.claim[0].to_lowercase() == key
            })
        };
        let mut grouped = !also && !found.is_empty();
        if found.is_empty() {
            found = of(&|row| listed(row) && row.flat().to_lowercase() == key);
            found.truncate(1);
        }
        if found.is_empty() {
            found = of(&|row| row.custom() && row.key() == key);
            grouped = found.len() > 1;
        }
        let first = found.first()?;
        let path = if also {
            vec!["address".to_string(), "country_code".to_string()]
        } else {
            first.claim.clone()
        };
        Some(Named {
            asked: raw.to_string(),
            tag,
            grouped,
            path,
            rows: found,
        })
    }

    /// `requestedClaimsFor(username, names)`: what a claims request naming
    /// these is answered, and which of them nothing here produces.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn requested(&self, username: &str, names: &[String]) -> Produced {
        let rows = self.rows();
        let (mut asked, mut out) = (Vec::new(), Produced::default());
        for name in names {
            match self.named_by(name, &rows) {
                Some(found) => asked.push(found),
                None => out.unknown.push(name.clone()),
            }
        }
        if asked.is_empty() {
            return out;
        }
        let wanted: HashSet<String> = asked
            .iter()
            .flat_map(|one| one.rows.iter().map(Row::key))
            .collect();
        let rows: Vec<Row> = rows
            .into_iter()
            .filter(|row| wanted.contains(&row.key()))
            .collect();
        let built = self.subject_claims(username, &rows);
        out.entry_found = built.entry_found;
        let item = |flat: &str| {
            built.report.iter().rfind(|one| one["claim"] == json!(flat))
        };
        let said = |asked: &str, item: &Json| {
            json!({ "requested": asked, "claim": item["claim"],
                    "ldap": item["ldap"], "value": item["value"],
                    "source": item["source"] })
        };
        for one in asked {
            if one.grouped {
                let top = &one.path[0];
                let Some(value) = built.claims.get(top) else {
                    out.unknown.push(one.asked);
                    continue;
                };
                out.claims.insert(top.clone(), value.clone());
                for row in &one.rows {
                    if let Some(item) = item(&row.flat()) {
                        out.report.push(said(&one.asked, item));
                    }
                }
                continue;
            }
            let Some(item) = item(&one.path.join(".")) else {
                out.unknown.push(one.asked);
                continue;
            };
            out.report.push(said(&one.asked, item));
            let value = item["value"].clone();
            if one.tag {
                out.claims.insert(one.asked, value);
            } else {
                let path: Vec<&str> =
                    one.path.iter().map(String::as_str).collect();
                claims::put(&mut out.claims, &path, value);
            }
        }
        out
    }

    /// `catalogueValuesFor(username)`: every row's value for a person.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn every_value(&self, username: &str) -> Json {
        let built = self.subject_claims(username, &self.rows());
        let by_ldap: Map<String, Json> = built
            .report
            .into_iter()
            .map(|one| (js::unless_null(one.get("ldap")).to_lowercase(), one))
            .collect();
        json!({ "byLdap": by_ldap, "entryFound": built.entry_found })
    }
}

fn subject_of(context: &Json) -> String {
    let name = js::or_empty(context.get("username"));
    if name.is_empty() {
        js::or_empty(context.get("subject"))
    } else {
        name
    }
}

fn or_none(names: &[String]) -> String {
    if names.is_empty() {
        "(none)".to_string()
    } else {
        names.join(", ")
    }
}

/// What is in the second and not the first, and the other way round.
fn moved(was: &[String], now: &[String]) -> (Vec<String>, Vec<String>) {
    let missing = |from: &[String], of: &[String]| -> Vec<String> {
        of.iter().filter(|n| !from.contains(n)).cloned().collect()
    };
    (missing(was, now), missing(now, was))
}

fn custom_said(row: &Row, entry: Option<&Entry>) -> Option<Said> {
    let held: Vec<&String> = entry?
        .get(&row.key())?
        .iter()
        .filter(|one| !one.is_empty())
        .collect();
    let first = held.first()?.to_string();
    let value = if row.multi {
        held.iter().map(|v| custom_value(&row.syntax, v)).collect()
    } else {
        custom_value(&row.syntax, &first)
    };
    Some(Said {
        value,
        raw: first,
        source: "directory",
    })
}

/// The claims of an artifact being issued: a resolver over registers of its
/// own, refilled from the live directory at each question, so what was
/// changed at any door is in the next token.
pub struct Issuing {
    resolver: Resolver,
    dir: Arc<LiveDir>,
    one_at_a_time: Mutex<()>,
}

impl Issuing {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(parts: &RegisterParts, sets: ClaimSets) -> Issuing {
        let own = Registers::over(parts);
        Issuing {
            resolver: Resolver::new(
                sets,
                &parts.settings,
                &parts.mode,
                &parts.audit,
                &own.dir,
                &own.apps,
                &own.roles,
            ),
            dir: own.dir,
            one_at_a_time: Mutex::new(()),
        }
    }

    /// Asks the resolver, over the directory as it is now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ask<R>(&self, question: impl FnOnce(&Resolver) -> R) -> R {
        let _one = self
            .one_at_a_time
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.dir.reload();
        question(&self.resolver)
    }
}

/// What an act on an application's own claims reads: the catalogue, and what
/// is selected now. The SAML metadata consumer is asked in
/// `application_documents.rs`; the scope policy's warnings are not in this
/// runtime yet.
impl ActionPorts for Resolver {
    fn sp_metadata(&self, id: &str, text: &str, by: &str, new: bool) -> Json {
        NoActionPorts.sp_metadata(id, text, by, new)
    }

    fn scope_warnings(&self, identifier: &str) -> Vec<Json> {
        NoActionPorts.scope_warnings(identifier)
    }

    fn check_claim_names(
        &self,
        set: &str,
        names: &[Json],
    ) -> (Vec<String>, Vec<String>) {
        // A credential says what the catalogue holds, and no attribute of
        // the realm's own.
        self.check_names(names, set != "credential")
    }

    fn claim_selection(&self, set: &str, entry: &Json) -> (Vec<String>, bool) {
        match self.own_selection(set, entry) {
            Some(own) => (own, true),
            None => (self.selected_names(set), false),
        }
    }
}

impl CustomClaims for Issuing {
    fn jwt_claims(&self, set: &str, context: &Json) -> Map<String, Json> {
        let now = chrono::Utc::now().timestamp_millis();
        self.ask(|r| r.jwt_claims(set, context, now))
    }
    fn saml_attributes(&self, set: &str, context: &Json) -> Vec<Json> {
        let now = chrono::Utc::now().timestamp_millis();
        self.ask(|r| r.saml_attributes(set, context, now))
    }
    fn release(
        &self,
        claims: &mut Map<String, Json>,
        context: &Json,
        what: &str,
    ) {
        self.ask(|r| r.release(claims, context, what));
    }
    fn resource_layer(
        &self,
        audiences: &[String],
        username: &str,
        granted: &str,
    ) -> Option<ResourceLayer> {
        self.ask(|r| r.resource_layer(audiences, username, granted))
    }
}

impl Catalogue for Resolver {
    fn requested(&self, username: &str, names: &[String]) -> Produced {
        Resolver::requested(self, username, names)
    }
}

impl Catalogue for Issuing {
    fn requested(&self, username: &str, names: &[String]) -> Produced {
        self.ask(|r| r.requested(username, names))
    }
}

#[path = "claim_sets_pac.rs"]
pub mod pac;
#[cfg(test)]
#[path = "claim_sets_tests.rs"]
mod tests;
