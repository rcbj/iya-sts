// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ROWS OF EACH SOURCE, off this service's registers
//! (`report/sources.ts`). What a row is made of is `sts-report`'s
//! (`projections`, `people`); here is where the records are, and how much of
//! them a query may read.
//!
//! **PEOPLE ARE READ BY AN INDEX WHERE THE FILTER NAMES ONE** (a username, a
//! mail, an entryUUID, a group), and otherwise a page at a time: the
//! directory is let go of between two pages, the run's time is asked, and
//! nobody's entry is held longer than its row takes to make. The directory
//! files nothing under a date, a lock, a part of a username or a held
//! credential, so those are found on such a walk, which stops at the same
//! number Node's index does.
//!
//! **A SOURCE NOTHING IS BEHIND IS REFUSED**, and is never an empty result:
//! see [`read`].

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_authzen::caller::{Caller, Who};
use sts_authzen::search::Kind;
use sts_authzen::service::Evaluator;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::credentials::Credentials;
use sts_directory::entries::Field;
use sts_directory::entry::EntryExt as _;
use sts_directory::{Directory, Entry};
use sts_enroll::wiring::Families;
use sts_federation::record::Record;
use sts_report::js::date_parse;
use sts_report::narrow::{self, Ask, Lookup};
use sts_report::people::{self, Facts, Issued, Mechanism, MECHANISMS};
use sts_report::projections;
use sts_report::properties::{CANDIDATE_CAP, GROUP_MEMBERS_MAX, PAGE};
use sts_report::query::Plan;
use sts_report::refusal::Refusal;
use sts_report::rows::{Row, Rows};
use sts_report::runs::{Control, Halt};

use super::ports::{is_windowed, Here};
use crate::admin_api::groups::Groups;
use crate::family_attribute_sources::register::sources_of;
use crate::family_authzen::Authzen;
use crate::family_policy::SignInPolicies;

type Read = Result<(), Halt>;

/// The application a search is asked for: this one.
const APPLICATION: &str = "sts-report";

/// Reads the plan's source.
///
/// Refused as not available, for having nothing behind it here: the metrics
/// of the service.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn read(
    here: &Here,
    plan: &Plan,
    rows: &mut Rows<'_>,
    control: &Control<'_>,
) -> Read {
    let settings = &here.shared.deps.settings;
    if is_windowed(settings) {
        narrow::anchored(plan)?;
    }
    let asked = narrow::authzen_inputs(plan)?;
    let mut offer = Offer {
        rows,
        control,
        n: 0,
    };
    if let Some(asked) = asked {
        return searched(here, plan, &asked, &mut offer);
    }
    match plan.source.as_str() {
        "users" => users(here, plan, &mut offer),
        "credentialHolders" => holders(here, plan, &mut offer),
        "groups" => groups(here, plan, &mut offer),
        "applications" => {
            offer.all(here.shared.registers.apps.list().iter().map(application))
        }
        "federation" => {
            use crate::family_federation::{record_of, relationships};
            let all = relationships(&here.shared);
            offer.all(all.iter().map(|entry| relationship(&record_of(entry))))
        }
        "attributeSources" => {
            let all = sources_of(here.shared.door.dir());
            offer.all(all.iter().map(|one| {
                projections::attribute_source(&json!(one.members()))
            }))
        }
        "authMechanisms" => offer.all(mechanisms(here).into_iter()),
        "auditEvents" => {
            offer.all(events(here).map(|event| projections::audit(&event)))
        }
        "authActivity" => {
            offer.all(events(here).filter_map(|e| projections::activity(&e)))
        }
        "passkeyCeremonies" => {
            let is_pq = sts_credentials::webauthn::policy::is_post_quantum;
            offer.all(
                events(here).filter_map(|e| projections::ceremony(&e, &is_pq)),
            )
        }
        "passkeyHistory" => {
            let days = here.passkeys.get().map(|report| report.history());
            let days = days.unwrap_or_default();
            offer.all(days.iter().flat_map(projections::passkey_day))
        }
        "reportJobs" => {
            let jobs = here.reports().map(|r| r.jobs(|_| true));
            let jobs = jobs.unwrap_or_default();
            offer.all(jobs.iter().map(projections::job))
        }
        "postLoginProgress" => progress(here, &mut offer),
        other => Err(narrow::not_available(other).into()),
    }
}

// `reportReadPostLogin()`: as many rows as people were asked or mailed.
fn progress(here: &Here, offer: &mut Offer<'_, '_, '_>) -> Read {
    let register = &here.shared.deps.post_login;
    let now = sts_core::time::now_ms_f64();
    let mut ended = Ok(());
    register.each_progress(|username, activity, held| {
        let row = projections::post_login_progress(
            username,
            activity,
            held,
            now,
            || register.allowed_now(username, activity),
        );
        let next = offer.row(&row);
        let goes_on = matches!(next, Ok(true));
        ended = next.map(|_| ());
        goes_on
    });
    ended
}

/// `reportReadAuthzen()`: one AuthZEN search (#1176), asked as the report's
/// owner of the realm's policies, and a row for each entity they permit.
///
/// The caller is a name, so whoever is not recorded as a person of this realm
/// is refused, and so is a query answered in its own request, which is read
/// as nobody.
#[tracing::instrument(level = "debug", skip_all)]
fn searched(
    here: &Here,
    plan: &Plan,
    asked: &Row,
    offer: &mut Offer<'_, '_, '_>,
) -> Read {
    let settings = &here.shared.deps.settings;
    if !settings.value_of("authzen.searchEnabled").as_bool() {
        let why = "The AuthZEN search APIs are off in this realm \
                   (authzen.searchEnabled).";
        let no = Refusal::new(codes::STS_REPORT_0055, "unavailable", why);
        return Err(no.logged().into());
    }
    let owner = offer.control.owner;
    owner.person_of(&sts_core::realm::current_id())?;
    let (kind, found) = match plan.source.as_str() {
        "authzenSubjects" => (Kind::Subject, "subjectId"),
        "authzenResources" => (Kind::Resource, "resourceId"),
        _ => (Kind::Action, "action"),
    };
    // As large a page as there are candidates: a report pages its own rows.
    let most = settings.value_of("authzen.searchMaxCandidates").as_int();
    let mut body = json!({
        "subject": { "type": asked["subjectType"] },
        "resource": { "type": asked["resourceType"] },
        "page": { "limit": most },
    });
    if let Some(id) = asked.get("subjectId").filter(|_| kind != Kind::Subject) {
        body["subject"]["id"] = id.clone();
    }
    if let Some(id) = asked.get("resourceId").filter(|_| kind != Kind::Resource)
    {
        body["resource"]["id"] = id.clone();
    }
    if let Some(name) = asked.get("action").filter(|_| kind != Kind::Action) {
        body["action"] = json!({ "name": name });
    }
    let caller = Caller {
        who: Who::Entry {
            dn: owner.username.to_string(),
        },
        door: "report",
        iss: String::new(),
        act: None,
        embedded_in: None,
    };
    let authzen = Authzen::over(here.shared.clone());
    let answer = Evaluator::new(&authzen, &caller, "")
        .search_for(kind, &body, APPLICATION, "report")
        .map_err(|no| {
            let error = match no.status {
                501 => "unavailable",
                _ => "invalid_query",
            };
            Refusal::new(no.code, error, no.message)
        })?;
    let member = if kind == Kind::Action { "name" } else { "id" };
    let results = answer["results"].as_array();
    offer.all(results.into_iter().flatten().map(|one| {
        // Every field of the source: what was asked, and what was found.
        let mut row = asked.clone();
        row.insert(found.to_string(), one[member].clone());
        row
    }))?;
    if answer["context"]["incomplete"] == json!(true) {
        tracing::warn!(
            "{}report: the {} search of {} was incomplete; {}",
            tag(codes::STS_AUTHZEN_0045),
            kind.name(),
            plan.source,
            answer["context"]["reason_admin"]["en"]
                .as_str()
                .unwrap_or("")
        );
    }
    Ok(())
}

/// Where the rows go, asking now and then whether to go on.
struct Offer<'a, 'p, 'c> {
    rows: &'a mut Rows<'p>,
    control: &'a Control<'c>,
    n: usize,
}

impl Offer<'_, '_, '_> {
    /// Whether the source is to be read further.
    fn row(&mut self, row: &Row) -> Result<bool, Halt> {
        if self.n % PAGE == 0 {
            self.control.check()?;
        }
        self.n += 1;
        Ok(self.rows.take(row))
    }

    fn all(&mut self, rows: impl Iterator<Item = Row>) -> Read {
        for row in rows {
            if !self.row(&row)? {
                break;
            }
        }
        Ok(())
    }

    fn each(&mut self, rows: &[Row]) -> Result<bool, Halt> {
        for row in rows {
            if !self.row(row)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// The realm's events, the newest first. The log is a ring of at most
// `audit.maxEvents` rows and is copied whole, having no pages.
fn events(here: &Here) -> impl Iterator<Item = Json> {
    here.shared
        .deps
        .audit
        .list()
        .into_iter()
        .map(|row| json!(row))
}

fn text(row: &Json, names: &[&str]) -> String {
    let said = |name: &&str| match &row[*name] {
        Json::String(text) if !text.is_empty() => Some(text.clone()),
        Json::Array(all) => all.first()?.as_str().map(str::to_string),
        _ => None,
    };
    names.iter().find_map(said).unwrap_or_default()
}

fn row_of(value: Json) -> Row {
    match value {
        Json::Object(row) => row,
        _ => Row::new(),
    }
}

fn application(view: &Json) -> Row {
    let is_on =
        view["registered"] != json!(false) && view["enabled"] != json!(false);
    row_of(json!({
        "id": text(view, &["identifier", "clientId", "id"]),
        "name": text(view, &["name"]),
        "status": if is_on { "active" } else { "disabled" },
        "enabled": is_on,
    }))
}

fn relationship(record: &Record) -> Row {
    let partner = match record.text("fedName") {
        "" => record.text("fedPeer"),
        name => name,
    };
    row_of(json!({
        "id": record.id(), "partner": partner,
        "protocol": record.protocol(), "enabled": record.enabled(),
    }))
}

// The realm's own, those of the policy each application names, and those of
// each policy a group names.
fn mechanisms(here: &Here) -> Vec<Row> {
    let deps = &here.shared.deps;
    let policies = SignInPolicies::new(
        here.shared.door.dir().clone(),
        deps.settings.clone(),
        deps.mode.clone(),
    );
    let id = sts_core::realm::current_id();
    let mut out =
        policies.with(|p| projections::realm_mechanisms(&p.read(&id, None)));
    for view in here.shared.registers.apps.list() {
        let name = text(&view, &["identifier", "clientId", "id"]);
        if name.is_empty() {
            continue;
        }
        let named = policies.mechanisms_for(view["fields"].as_object(), "");
        out.extend(projections::policy_mechanisms(&named, &name, ""));
    }
    let by_group = policies.with(|p| {
        let mut out = Vec::new();
        for policy in p.named(&id) {
            let named = json!({
                "policy": policy.name, "mechanisms": policy.mechanisms,
                "secondFactors": policy.second_factors,
            });
            for group in p.named_by(&id, &json!(policy.name)).groups {
                let rows = projections::policy_mechanisms(&named, "", &group);
                out.extend(rows);
            }
        }
        out
    });
    out.extend(by_group);
    out
}

/// A page of the realm's entries at a time, with the directory let go of
/// between two. `f` is asked under the directory's lock what to keep of an
/// entry, and `then` is given that outside it, until it says no.
fn pages<T>(
    here: &Here,
    f: impl Fn(&Directory, usize, &Entry) -> Option<T>,
    mut then: impl FnMut(Vec<T>) -> Result<bool, Halt>,
) -> Read {
    let mut after = None;
    loop {
        let page = here.shared.door.read(|tree, r| {
            let entries = &tree.realms()[r].entries;
            let (keys, next) = entries.page(after, PAGE);
            let kept: Vec<T> = keys
                .iter()
                .filter_map(|key| entries.get(key))
                .filter_map(|entry| f(tree, r, entry))
                .collect();
            (kept, next)
        });
        let Some((kept, next)) = page else {
            return Ok(());
        };
        if !then(kept)? || next.is_none() {
            return Ok(());
        }
        after = next;
    }
}

/// Every group of the realm, until `f` says to stop.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn each_group(here: &Here, mut f: impl FnMut(&Entry) -> bool) {
    let is_group = |tree: &Directory, r: usize, entry: &Entry| {
        let rule = tree.group_rule(r, &entry.dn, &entry.attributes);
        (!rule.is_empty()).then(|| entry.clone())
    };
    let ended = pages(here, is_group, |all| Ok(all.iter().all(&mut f)));
    if let Err(why) = ended {
        // Nothing above refuses.
        tracing::debug!("report: the groups were not all read: {why:?}");
    }
}

/// `reportGroupMemberNames()`: the people a group lists, by the `uid=` of
/// their DN. Any other member is no person.
fn names_in(tree: &Directory, r: usize, group: &str) -> Vec<String> {
    let groups = Groups { tree, r };
    let wanted = group.trim();
    if wanted.is_empty() {
        return Vec::new();
    }
    let found = groups.read_group_entry(&groups.group_dn_for(wanted));
    let members = found.map(|mut one| one["members"].take());
    let members = members.as_ref().and_then(Json::as_array);
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for one in members.into_iter().flatten().take(GROUP_MEMBERS_MAX) {
        let dn = one["dn"].as_str().unwrap_or("");
        let uid = dn.get(..4).filter(|at| at.eq_ignore_ascii_case("uid="));
        let name = uid.and_then(|_| dn[4..].split_once(','));
        let Some((name, _)) = name.filter(|(name, _)| !name.is_empty()) else {
            continue;
        };
        if seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    }
    out
}

fn groups(here: &Here, plan: &Plan, offer: &mut Offer<'_, '_, '_>) -> Read {
    let description =
        |e: &Entry| e.first("description").unwrap_or("").to_string();
    if let Some(lookups) = narrow::of_plan(plan) {
        let mut seen: Vec<String> = Vec::new();
        for wanted in narrow::values(&lookups) {
            let name = wanted.trim();
            if seen.contains(&name.to_lowercase()) {
                continue;
            }
            seen.push(name.to_lowercase());
            let row = here.shared.door.read(|tree, r| {
                let found = Groups { tree, r };
                let stored = tree.get(r, &found.group_dn_for(name))?;
                let rule = tree.group_rule(r, &stored.dn, &stored.attributes);
                if rule.is_empty() {
                    return None;
                }
                let members = names_in(tree, r, name);
                Some(row_of(json!({
                    "name": name, "description": description(stored),
                    "memberCount": members.len(),
                    "members": members.join(", "),
                })))
            });
            if let Some(row) = row.flatten() {
                if !offer.row(&row)? {
                    break;
                }
            }
        }
        return Ok(());
    }
    let row = |tree: &Directory, r: usize, entry: &Entry| {
        if tree.group_rule(r, &entry.dn, &entry.attributes).is_empty() {
            return None;
        }
        let members: Vec<&str> = ["member", "uniquemember"]
            .iter()
            .flat_map(|name| entry.values(name))
            .map(String::as_str)
            .filter(|member| !member.is_empty())
            .collect();
        Some(row_of(json!({
            "name": entry.first("cn").unwrap_or(""),
            "description": description(entry),
            "memberCount": members.len(), "members": members.join(", "),
        })))
    };
    pages(here, row, |all| offer.each(&all))
}

/// A person, with the names of the groups that list them.
struct Person {
    entry: Entry,
    groups: Vec<String>,
}

/// An entry that is a person's own: under the people, with a username, and
/// no projection of another record.
fn person(tree: &Directory, r: usize, entry: &Entry) -> Option<Person> {
    let is_projected = entry
        .origin
        .as_deref()
        .is_some_and(|origin| origin.starts_with("projection"));
    let username = entry.first("uid").filter(|uid| !uid.is_empty())?;
    if is_projected || !tree.is_person_dn(r, &entry.dn) {
        return None;
    }
    let mut groups: Vec<String> = Vec::new();
    for group in tree.groups_of_person(r, username).groups {
        if !group.cn.is_empty() && !groups.contains(&group.cn) {
            groups.push(group.cn);
        }
    }
    Some(Person {
        entry: entry.clone(),
        groups,
    })
}

/// The people an index names for a lookup; `None` for one only a walk
/// answers.
fn indexed(here: &Here, lookup: &Lookup) -> Option<Vec<Person>> {
    let Ask::Is(values) = &lookup.ask else {
        return None;
    };
    here.shared.door.read(|tree, r| {
        let entries = &tree.realms()[r].entries;
        let mut found: Vec<&Entry> = Vec::new();
        for value in values {
            match lookup.field.as_str() {
                "username" => found.extend(tree.existing_user_entry(r, value)),
                "entryUuid" => found.extend(tree.entry_by_uuid(r, value)),
                "mail" => {
                    let address = value.trim().to_lowercase();
                    let all = entries.holding(Field::Mail, &address);
                    found.extend(all.into_iter().map(|(_, entry)| entry));
                }
                "memberOf" => found.extend(
                    names_in(tree, r, value)
                        .iter()
                        .filter_map(|name| tree.existing_user_entry(r, name)),
                ),
                _ => return None,
            }
        }
        let people = found.into_iter().filter_map(|e| person(tree, r, e));
        Some(people.collect())
    })?
}

/// What some lookups find, each person once; `None` where one of them is
/// answered by no index.
fn candidates(here: &Here, lookups: &[Lookup]) -> Option<Vec<Person>> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for lookup in lookups {
        for one in indexed(here, lookup)? {
            if seen.insert(one.entry.dn.to_lowercase()) {
                out.push(one);
            }
        }
    }
    Some(out)
}

/// Whether a lookup finds an entry, for a walk.
fn finds(lookup: &Lookup, entry: &Entry, groups: &[String]) -> bool {
    match (&lookup.ask, lookup.field.as_str()) {
        (Ask::Contains(needle), "username") => {
            let uid = entry.first("uid").unwrap_or("");
            uid.to_lowercase().contains(needle)
        }
        (Ask::Between(from, to), field) => {
            let name = match field {
                "modifiedAt" => "modifytimestamp",
                _ => "createtimestamp",
            };
            let at = projections::ldap_time(entry.first(name).unwrap_or(""));
            at.as_str().and_then(date_parse).is_some_and(|at| {
                from.is_none_or(|from| at >= from)
                    && to.is_none_or(|to| at < to)
            })
        }
        (Ask::Is(_), "status") => entry
            .first("pwdaccountlockedtime")
            .is_some_and(|since| !since.is_empty()),
        (Ask::Is(values), "username") => values.iter().any(|value| {
            entry
                .values("uid")
                .iter()
                .any(|uid| uid.eq_ignore_ascii_case(value))
        }),
        (Ask::Is(values), "entryUuid") => {
            let uuid = entry.entry_uuid();
            values
                .iter()
                .any(|value| value.trim().to_lowercase() == uuid)
        }
        (Ask::Is(values), "mail") => values.iter().any(|value| {
            let all = entry.values("mail").iter();
            let mut all = all.map(|mail| mail.trim().to_lowercase());
            all.any(|mail| mail == value.trim().to_lowercase())
        }),
        (Ask::Is(values), "memberOf") => {
            values.iter().any(|value| groups.contains(value))
        }
        _ => true,
    }
}

fn users(here: &Here, plan: &Plan, offer: &mut Offer<'_, '_, '_>) -> Read {
    let shared = &here.shared;
    let is_windowed = is_windowed(&shared.deps.settings);
    let needs_all = narrow::needs_everybody(plan);
    let lookups = narrow::of_plan(plan);
    if let Some(found) = lookups.as_ref().and_then(|l| candidates(here, l)) {
        for one in found {
            if !offer.row(&people::user(&one.entry, &one.groups))? {
                break;
            }
        }
        return Ok(());
    }
    if is_windowed && lookups.is_none() && needs_all {
        if plan.sync {
            return Err(narrow::reads_everybody("users").into());
        }
        let most = report_limit(here, false);
        let everybody = shared
            .door
            .read(|tree, r| tree.realms()[r].entries.len() as i64)
            .unwrap_or(0);
        if everybody > most {
            return Err(narrow::too_many_people(everybody, most).into());
        }
    }
    // A first page of what an index would have found is enough for a query
    // that asks for no order and no count.
    let is_ordered = !plan.order_by.is_empty() || plan.counted;
    let is_capped = is_windowed && is_ordered;
    let mut found = 0;
    pages(here, person, |all| {
        for one in all {
            if let Some(lookups) = &lookups {
                let is_found = |by: &Lookup| finds(by, &one.entry, &one.groups);
                if !lookups.iter().any(is_found) {
                    continue;
                }
                found += 1;
                if is_capped && found >= CANDIDATE_CAP {
                    return Err(narrow::too_many_candidates().into());
                }
            }
            if !offer.row(&people::user(&one.entry, &one.groups))? {
                return Ok(false);
            }
        }
        offer.control.check()?;
        Ok(true)
    })
}

/// The most rows a query of its kind may read.
fn report_limit(here: &Here, sync: bool) -> i64 {
    let name = match sync {
        true => "report.syncMaxRows",
        false => "report.asyncMaxRows",
    };
    here.shared.deps.settings.value_of(name).as_int()
}

/// What a holder's rows ask of the other registers, read once for a query.
struct Known {
    /// The copies issued to each subject.
    issued: HashMap<String, Vec<Issued>>,
    keys: Option<Arc<Families>>,
    /// The certificates read so far, by their text.
    certificates: RefCell<HashMap<String, (String, Option<i64>)>>,
}

/// `reportCertKeyAlg()`: the name of a key off its facts.
fn key_name(key: &Json) -> String {
    let curve = key["namedCurve"].as_str().unwrap_or("EC");
    match key["type"].as_str().unwrap_or("") {
        "rsa" | "rsa-pss" => {
            format!("RSA-{}", key["modulusBits"].as_i64().unwrap_or_default())
        }
        "ec" => match curve {
            "prime256v1" => "P-256",
            "secp384r1" => "P-384",
            "secp521r1" => "P-521",
            other => other,
        }
        .to_string(),
        "ed25519" => "Ed25519".into(),
        "ed448" => "Ed448".into(),
        other => other.to_uppercase(),
    }
}

impl Facts for Known {
    fn passkey_algorithm(&self, key: &Json) -> (String, String) {
        let said = Credentials::key_algorithm(key);
        (text(&said, &["name"]), text(&said, &["lane"]))
    }

    fn did_algorithm(&self, did: &str) -> String {
        use sts_oid4vc::multikey::{jwk_of_did_jwk, jwk_of_multikey};
        let jwk = if did.starts_with("did:jwk:") {
            jwk_of_did_jwk(did)
        } else if let Some(key) = did.strip_prefix("did:key:") {
            jwk_of_multikey(key)
        } else {
            return String::new();
        };
        match jwk {
            Ok(jwk) => {
                let key = json!({ "publicKeyJwk": jwk });
                text(&Credentials::key_algorithm(&key), &["name"])
            }
            Err(e) => {
                tracing::debug!("report: a DID spells no key: {e}");
                String::new()
            }
        }
    }

    fn certificate(&self, pem: &str) -> (String, Option<i64>) {
        if let Some(known) = self.certificates.borrow().get(pem) {
            return known.clone();
        }
        use sts_pki::x509::details::describe;
        let read = match describe(pem, chrono::Utc::now()) {
            Ok(said) => {
                let key = &said["fields"]["tbsCertificate"]
                    ["subjectPublicKeyInfo"]["key"];
                let begins = said["summary"]["notBefore"].as_str();
                (key_name(key), begins.and_then(date_parse))
            }
            Err(e) => {
                tracing::debug!("report: a certificate was not read: {e}");
                (String::new(), None)
            }
        };
        let mut known = self.certificates.borrow_mut();
        known.insert(pem.to_string(), read.clone());
        read
    }

    // Nothing to ask is no key that stands: a page would call it usable.
    fn is_valid(&self, pair: &Json) -> bool {
        self.keys
            .as_ref()
            .is_some_and(|keys| keys.assertion_keys.stands(pair))
    }

    fn issued(&self, subject: &str) -> Vec<Issued> {
        self.issued.get(subject).cloned().unwrap_or_default()
    }
}

/// The credentials that stand and were not removed, by their subject.
fn issued(here: &Here) -> Result<HashMap<String, Vec<Issued>>, Halt> {
    let Some(wallet) = here.shared.wallet.get() else {
        // Not nobody: nobody can say.
        return Err(narrow::not_available("credentialHolders").into());
    };
    let mut out: HashMap<String, Vec<Issued>> = HashMap::new();
    for row in wallet.issued(|register| register.standing()) {
        if row.subject.is_empty() {
            continue;
        }
        let held = out.entry(row.subject.clone()).or_default();
        for one in row.credentials.iter().filter(|one| one.removed_at == 0) {
            held.push(Issued {
                config_id: row.config_id.clone(),
                format: row.format.clone(),
                algorithm: one.holder_alg.clone(),
                channel: one.channel.clone(),
                issued_at: one.issued_at,
                wallet_event_at: one.wallet_event_at,
            });
        }
    }
    Ok(out)
}

fn holders(here: &Here, plan: &Plan, offer: &mut Offer<'_, '_, '_>) -> Read {
    let is_windowed = is_windowed(&here.shared.deps.settings);
    let named = narrow::of_fields(plan, &["username", "mail", "entryUuid"]);
    let grouped = narrow::of_fields(plan, &["memberOf"]);
    let wanted = narrow::values(&narrow::of_fields(plan, &["mechanism"]));
    let table: Vec<&Mechanism> = MECHANISMS
        .iter()
        .filter(|one| wanted.is_empty() || wanted.iter().any(|w| w == one.id))
        .collect();
    let is_narrowed =
        !(named.is_empty() && grouped.is_empty() && wanted.is_empty());
    if !is_narrowed && plan.sync && is_windowed {
        return Err(narrow::reads_everybody("credentialHolders").into());
    }
    let is_registered = table.iter().any(|one| one.attribute.is_empty());
    let known = Known {
        issued: if is_registered {
            issued(here)?
        } else {
            HashMap::new()
        },
        keys: here.shared.deps.trust.families().cloned(),
        certificates: RefCell::default(),
    };
    if known.keys.is_none() && table.iter().any(|one| one.is_signer()) {
        return Err(narrow::not_available("credentialHolders").into());
    }
    let cap = report_limit(here, plan.sync);
    let rows = |one: &Person, table: &[&Mechanism]| -> Vec<Row> {
        let each = table.iter().flat_map(|mechanism| {
            people::holder(&one.entry, mechanism, &one.groups, &known)
        });
        each.collect()
    };
    // The people named, else the group's.
    let few = [(&named, "people"), (&grouped, "group members")];
    for (lookups, what) in few.iter().filter(|(l, _)| !l.is_empty()) {
        let Some(found) = candidates(here, lookups) else {
            continue;
        };
        let n = found.len() as i64;
        if n > cap {
            return Err(
                narrow::too_many_holders(n, cap, plan.sync, what).into()
            );
        }
        for one in &found {
            if !offer.each(&rows(one, &table))? {
                break;
            }
        }
        return Ok(());
    }
    // THE PASSWORD'S CENSUS IS A NUMBER (#1040): a count by mechanism alone
    // counts those who hold one and makes no row of each.
    let is_census = is_windowed
        && plan.counted
        && plan.group_by == ["mechanism"]
        && named.is_empty()
        && grouped.is_empty()
        && narrow::only_mechanisms(&plan.filter);
    let (counted, table): (Vec<&Mechanism>, Vec<&Mechanism>) = table
        .into_iter()
        .partition(|one| is_census && one.id == "password");
    let (mut passwords, mut held) = (0, 0);
    let holds = |entry: &Entry, mechanism: &Mechanism| {
        if mechanism.attribute.is_empty() {
            let subject = format!("urn:uuid:{}", entry.entry_uuid());
            known.issued.contains_key(&subject)
        } else {
            people::holds(&entry.attributes, mechanism)
        }
    };
    pages(here, person, |all| {
        for one in all {
            let has = |all: &[&Mechanism]| {
                all.iter().filter(|m| holds(&one.entry, m)).count() as i64
            };
            passwords += has(&counted);
            held += has(&table);
            if is_windowed && held > cap {
                let what = "credential holders";
                let no = narrow::too_many_holders(held, cap, plan.sync, what);
                return Err(no.into());
            }
            if !offer.each(&rows(&one, &table))? {
                return Ok(false);
            }
        }
        offer.control.check()?;
        Ok(true)
    })?;
    if !counted.is_empty() {
        let row = row_of(json!({ "mechanism": "password" }));
        offer.rows.take_counted(&row, passwords);
    }
    Ok(())
}
