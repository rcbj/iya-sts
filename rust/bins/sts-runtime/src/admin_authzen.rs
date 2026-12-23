// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/xacml/authzen` (`authzen/authzen_admin.ts`): the AuthZEN
//! API's attribute catalogue, who may call it and what each may ask about.
//!
//! A CALLER is a member of the group that grants AUTHZEN_PEPS, and what it
//! may ask about is on its own entry. [`Callers`] reads and writes both; it
//! is also what puts the realm's remote PEPs there when an application's
//! fine-grained policy is switched on (`admin_fga.rs`).
//!
//! NOT HERE: the Access Request and Approval Profile. Its four acts are not
//! operations of this runtime, and the view says it is off.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError};

use serde_json::{json, Map, Value as Json};
use sts_authzen::caller::{API_OBJECT, AUTHZEN_ROLE, AUTHZEN_SCOPE};
use sts_authzen::catalogue::{self, Row};
use sts_core::errors::{codes, known, ErrorCode};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_directory::{Attributes, Directory, Entry, EntryExt};
use sts_mgmt_api::families::{Asked as AdminAsked, FamilyPorts as _};
use sts_mgmt_api::setup::{Answered, Setup};
use sts_oauth::delegation_policy::values_of;
use sts_registers::applications::{ApplicationRegistry, Marked};
use sts_registers::port::GroupWriter;
use sts_xacml::attribute_rows::{
    CATEGORY_NAMES, MULTIPLICITIES, RESERVED_PREFIX, TYPE_NAMES,
};
use sts_xacml::js::js_slice;

use super::groups::Groups;
use super::views::text_of;
use super::LiveDir;
use crate::policy_watch::PolicyWatch;

const PERSON_SCOPE: &str = "stsAuthzenApplication";
const APPLICATION_SCOPE: &str = "appAuthzenApplication";
const PERSON_CALLBACK: &str = "stsAuthzenCallbackUri";
const APPLICATION_CALLBACK: &str = "appAuthzenCallbackUri";
const APPLICATION_CALLBACK_CONFIG: &str = "appAuthzenCallbackConfig";
const CATALOGUE: &str = "authzenAttribute";

const MAX_CALLBACKS: usize = 8;
const MAX_URL: usize = 2048;
const MAX_MEMBERS: usize = 200;
const MAX_SCOPE: usize = 64;
const MAX_PEP_GRANT: usize = 200;

/// The acts, as an unknown one is told them (`ACTIONS`).
const ACTIONS: [&str; 8] = [
    "set-attribute",
    "remove-attribute",
    "set-scope",
    "set-callbacks",
    "approve-access-request",
    "deny-access-request",
    "revoke-access-request",
    "cancel-access-request",
];

fn is_kept(values: Vec<String>) -> Vec<String> {
    values.into_iter().filter(|one| !one.is_empty()).collect()
}

fn text(value: &Json) -> String {
    sts_pdp::js::text(Some(value).filter(|one| !one.is_null()))
}

/// A member of a group, found.
#[derive(Debug, Clone)]
pub(crate) struct Located {
    pub dn: String,
    pub name: String,
    pub kind: &'static str,
    pub attributes: Attributes,
}

impl Located {
    fn is_application(&self) -> bool {
        self.kind == "application"
    }

    fn values(&self, name: &str) -> Vec<String> {
        let held = self.attributes.get(&name.to_lowercase());
        is_kept(held.cloned().unwrap_or_default())
    }

    fn holder(&self) -> Json {
        json!({ "name": self.name, "kind": self.kind, "dn": self.dn })
    }
}

/// `locateMembers()`.
#[derive(Debug, Default)]
pub(crate) struct Members {
    pub total: usize,
    pub candidates: Vec<Located>,
    pub unlocated: Vec<String>,
}

/// The registered applications by their entry's DN, for [`Members::of`]:
/// read before the tree is, since the register takes the tree itself.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn by_dn(apps: &ApplicationRegistry) -> HashMap<String, String> {
    let row = |one: &Json| {
        let dn = one["dn"].as_str()?.to_lowercase();
        Some((dn, one["identifier"].as_str()?.to_string()))
    };
    apps.list().iter().filter_map(row).collect()
}

/// `members(group)`: what a group lists, by DN.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn listed(tree: &Directory, r: usize, group: &str) -> Vec<String> {
    if group.is_empty() {
        return Vec::new();
    }
    let reads = Groups { tree, r };
    let read = reads.read_group_entry(&reads.group_dn_for(group));
    let members = read.as_ref().and_then(|one| one["members"].as_array());
    let name = |one: &Json| match text(&one["dn"]) {
        dn if dn.is_empty() => text(&one["value"]),
        dn => dn,
    };
    is_kept(members.into_iter().flatten().map(name).collect())
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn person(
    tree: &Directory,
    r: usize,
    entry: &Entry,
) -> Option<Located> {
    let name = entry
        .first("uid")
        .or_else(|| entry.first("cn"))
        .filter(|name| !name.is_empty())
        .unwrap_or(&entry.dn);
    let kind = if entry.values("stsserviceaccount").is_empty() {
        "person"
    } else {
        "service-account"
    };
    tree.is_person_dn(r, &entry.dn).then(|| Located {
        dn: entry.dn.clone(),
        name: name.to_string(),
        kind,
        attributes: entry.attributes.clone(),
    })
}

impl Members {
    /// The first `most` members of a group, each found or not.
    #[tracing::instrument(level = "debug", skip(tree, apps))]
    pub(crate) fn of(
        tree: &Directory,
        r: usize,
        group: &str,
        apps: &HashMap<String, String>,
        most: usize,
    ) -> Members {
        let all = listed(tree, r, group);
        let mut out = Members {
            total: all.len(),
            ..Members::default()
        };
        for member in all.into_iter().take(most) {
            let entry = tree.locate(r, &member);
            let found = entry.and_then(|entry| {
                match apps.get(&entry.dn.to_lowercase()) {
                    Some(identifier) => Some(Located {
                        dn: entry.dn.clone(),
                        name: identifier.clone(),
                        kind: "application",
                        attributes: entry.attributes.clone(),
                    }),
                    None => person(tree, r, entry),
                }
            });
            match found {
                Some(one) => out.candidates.push(one),
                None => out.unlocated.push(member),
            }
        }
        out
    }
}

/// One caller, as the tab draws it (`callerOf()`).
#[derive(Debug, Clone)]
pub(crate) struct CallerRow {
    pub dn: String,
    pub name: String,
    pub kind: &'static str,
    applications: Vec<String>,
    pub callbacks: Vec<String>,
    pub callback_configs: Vec<String>,
    is_member: bool,
}

impl CallerRow {
    fn json(&self) -> Json {
        json!({ "dn": self.dn, "name": self.name, "kind": self.kind,
                "applications": self.applications,
                "callbacks": self.callbacks,
                "callbackConfigs": self.callback_configs,
                "member": self.is_member })
    }
}

/// Whether a remote PEP may call, and about this application
/// (`pepState()`).
struct PepState {
    is_member: bool,
    is_scoped: bool,
    scope: Vec<String>,
}

/// Who may call the AuthZEN API of the ambient realm.
pub(crate) struct Callers {
    pub dir: Arc<LiveDir>,
    pub apps: Arc<ApplicationRegistry>,
    pub settings: Arc<Settings>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub groups: Arc<dyn GroupWriter>,
}

impl Callers {
    fn group(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().trim().to_string()
    }

    fn read<R: Default>(&self, f: impl FnOnce(&Directory, usize) -> R) -> R {
        self.dir.with(|tree| {
            let r = LiveDir::realm_index(tree, &realm::current_id());
            r.map(|r| f(tree, r)).unwrap_or_default()
        })
    }

    fn members(&self, group: &str) -> Vec<String> {
        self.read(|tree, r| listed(tree, r, group))
    }

    fn located(&self, group: &str, most: usize) -> Members {
        let apps = by_dn(&self.apps);
        self.read(|tree, r| Members::of(tree, r, group, &apps, most))
    }

    fn holds(members: &[String], dn: &str, name: &str) -> bool {
        members.iter().any(|one| {
            let one = one.to_lowercase();
            one == dn.to_lowercase()
                || (!name.is_empty() && one == name.to_lowercase())
        })
    }

    // `callerOf()`.
    fn caller_of(&self, key: &str, members: &[String]) -> Option<CallerRow> {
        let mut one = Callers::registered(&self.dir, &self.apps, key)?;
        let is_application = one.kind == "application";
        let name = if is_application {
            ""
        } else {
            one.name.as_str()
        };
        one.is_member =
            !one.dn.is_empty() && Callers::holds(members, &one.dn, name);
        Some(one)
    }

    /// `callerOf()` for who asks nothing of the group: an application by its
    /// identifier or its entry's DN, or a person by any name.
    #[tracing::instrument(level = "debug", skip(dir, apps))]
    pub(crate) fn registered(
        dir: &LiveDir,
        apps: &ApplicationRegistry,
        key: &str,
    ) -> Option<CallerRow> {
        let wanted = key.trim();
        if wanted.is_empty() {
            return None;
        }
        let entry = apps.get(wanted).or_else(|| {
            let named = by_dn(apps);
            apps.get(named.get(&wanted.to_lowercase())?)
        });
        if let Some(entry) = entry {
            let field =
                |name: &str| is_kept(values_of(entry["fields"].get(name)));
            return Some(CallerRow {
                dn: text(&entry["dn"]),
                name: text(&entry["identifier"]),
                kind: "application",
                applications: field(APPLICATION_SCOPE),
                callbacks: field(APPLICATION_CALLBACK),
                callback_configs: field(APPLICATION_CALLBACK_CONFIG),
                is_member: false,
            });
        }
        let one = dir.with(|tree| {
            let r = LiveDir::realm_index(tree, &realm::current_id())?;
            tree.locate(r, wanted)
                .and_then(|entry| person(tree, r, entry))
        })?;
        Some(CallerRow {
            applications: one.values(PERSON_SCOPE),
            callbacks: one.values(PERSON_CALLBACK),
            callback_configs: Vec::new(),
            is_member: false,
            dn: one.dn,
            name: one.name,
            kind: one.kind,
        })
    }

    // `write(dn, name, values)`.
    fn write(&self, dn: &str, name: &str, values: &[String]) -> bool {
        let mut tree =
            self.dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(r) = LiveDir::realm_index(&tree, &realm::current_id()) else {
            return false;
        };
        let change = [(name.to_string(), values.to_vec())];
        match tree.write_person_attributes(r, dn, &change) {
            Ok(written) => written,
            Err(why) => {
                tracing::warn!("authzen: {name} was not written: {why:?}");
                false
            }
        }
    }

    fn change(&self, app: &str, mode: &str, name: &str, value: &str) -> Marked {
        let change = json!({ "mode": mode, "attribute": name, "value": value });
        self.apps.update_application(app, &change)
    }

    fn state(
        &self,
        application: &str,
        one: &Located,
        members: &[String],
    ) -> PepState {
        let scope = if one.is_application() {
            let entry = self.apps.get(&one.name);
            is_kept(entry.map_or_else(Vec::new, |entry| {
                values_of(entry["fields"].get(APPLICATION_SCOPE))
            }))
        } else {
            one.values(PERSON_SCOPE)
        };
        let is_itself = one.is_application() && one.name == application;
        PepState {
            is_member: Callers::holds(members, &one.dn, &one.name),
            is_scoped: is_itself || scope.iter().any(|s| s == application),
            scope,
        }
    }

    // One remote PEP made a caller about the application: whether it joined
    // the group, and whether its scope was written.
    fn granted(
        &self,
        application: &str,
        one: &Located,
        state: &PepState,
        group: &str,
        actor: &str,
    ) -> Result<(bool, bool), String> {
        if !state.is_scoped && state.scope.len() >= MAX_SCOPE {
            return Err(format!(
                "Its scope already names {} applications, the most a caller \
                 may be scoped to ({MAX_SCOPE}).",
                state.scope.len()
            ));
        }
        let mut has_joined = false;
        if !state.is_member {
            let done = self.groups.add_group_member(
                group,
                &one.dn,
                &json!({ "actor": actor, "protocol": "AuthZEN",
                         "channel": "api" }),
            );
            if done.value["ok"] != json!(true) {
                let why = values_of(done.value.get("errors")).join(" ");
                return Err(format!("It could not be added to {group}: {why}"));
            }
            has_joined = done.value["changed"] == json!(true);
        }
        if !state.is_scoped {
            self.add_scope(application, one, &state.scope)
                .map_err(|why| {
                    let kept = if has_joined {
                        format!(" It was added to {group}, which is kept.")
                    } else {
                        String::new()
                    };
                    format!("{why}{kept}")
                })?;
        }
        Ok((has_joined, !state.is_scoped))
    }

    fn add_scope(
        &self,
        application: &str,
        one: &Located,
        scope: &[String],
    ) -> Result<(), String> {
        if one.is_application() {
            let added =
                self.change(&one.name, "add", APPLICATION_SCOPE, application);
            if added.is_ok() {
                return Ok(());
            }
            let why = values_of(added.answer.get("errors")).join(" ");
            let why = if why.is_empty() { "refused" } else { &why };
            return Err(format!(
                "The application {} would not take {APPLICATION_SCOPE}: {why}.",
                one.name
            ));
        }
        let mut scope = scope.to_vec();
        scope.push(application.to_string());
        if self.write(&one.dn, PERSON_SCOPE, &scope) {
            Ok(())
        } else {
            Err(format!(
                "{PERSON_SCOPE} could not be written onto {}.",
                one.dn
            ))
        }
    }

    /// `grantRemotePeps()`: every remote PEP of the realm may call, and ask
    /// about this application. One that cannot be made so is told, and
    /// stops nothing.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn grant_remote_peps(
        &self,
        application: &str,
        actor: &str,
    ) -> Json {
        let group = self.group("roles.remotePepGroup");
        let callers = self.group("roles.authzenPepGroup");
        let read = self.located(&group, MAX_PEP_GRANT);
        let members = self.members(&callers);
        let (mut granted, mut held, mut failed) = (vec![], vec![], vec![]);
        let mut fail = |mut holder: Json, why: String| {
            self.audit_grant(application, &holder, actor, &why);
            holder["why"] = json!(why);
            failed.push(holder);
        };
        for member in &read.unlocated {
            fail(
                json!({ "name": member, "kind": "unknown", "dn": member }),
                format!(
                    "The member \"{}\" of {group} names no person, service \
                     account or application in this realm, so there is no \
                     entry to carry the scope.",
                    js_slice(member, 200)
                ),
            );
        }
        for one in &read.candidates {
            if callers.is_empty() {
                let why = "roles.authzenPepGroup is empty, so no group grants \
                           AUTHZEN_PEPS in this realm.";
                fail(one.holder(), why.to_string());
                continue;
            }
            let state = self.state(application, one, &members);
            if state.is_member && state.is_scoped {
                held.push(one.holder());
                continue;
            }
            match self.granted(application, one, &state, &callers, actor) {
                Ok((has_joined, is_scoped)) => {
                    let mut holder = one.holder();
                    holder["member"] = json!(has_joined);
                    holder["scope"] = json!(is_scoped);
                    self.audit_grant(application, &holder, actor, "");
                    granted.push(holder);
                }
                Err(why) => fail(one.holder(), why),
            }
        }
        json!({ "group": group, "authzenGroup": callers, "total": read.total,
                "truncated": read.total > MAX_PEP_GRANT,
                "granted": granted, "held": held, "failed": failed })
    }

    fn audit_grant(&self, app: &str, holder: &Json, actor: &str, why: &str) {
        let name = text(&holder["name"]);
        let target = match text(&holder["dn"]) {
            dn if dn.is_empty() => name.clone(),
            dn => dn,
        };
        let mut detail = json!({ "application": app, "holder": name,
                                 "kind": holder["kind"], "via": "api" });
        let mut row = json!({
            "action": "admin.authzen.pep.granted", "category": "admin",
            "actor": actor, "protocol": "AuthZEN", "target": target,
        });
        if why.is_empty() {
            let is_on = |name: &str| holder[name] == json!(true);
            let mut what = Vec::new();
            if is_on("member") {
                what.push(format!(
                    "membership of {}",
                    self.group("roles.authzenPepGroup")
                ));
            }
            if is_on("scope") {
                let attribute = if holder["kind"] == "application" {
                    APPLICATION_SCOPE
                } else {
                    PERSON_SCOPE
                };
                what.push(format!("\"{app}\" in its {attribute}"));
            }
            detail["member"] = json!(is_on("member"));
            detail["scope"] = json!(is_on("scope"));
            row["summary"] = json!(format!(
                "Enabling fine-grained authorization on \"{app}\" granted the \
                 remote PEP {name} {}, so its edge PDP may forward \
                 evaluations about it (via api).",
                what.join(" and ")
            ));
        } else {
            row["errorCode"] = json!(codes::STS_FGA_0025.as_str());
            row["outcome"] = json!("failure");
            row["summary"] = json!(format!(
                "Enabling fine-grained authorization on \"{app}\" did not \
                 grant the remote PEP {name}: {why} (via api)."
            ));
        }
        row["detail"] = detail;
        self.audit.audit(&row);
    }

    /// `remotePepsOf()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn remote_peps_of(&self, application: &str) -> Json {
        let group = self.group("roles.remotePepGroup");
        let callers = self.group("roles.authzenPepGroup");
        let read = self.located(&group, MAX_PEP_GRANT);
        let members = self.members(&callers);
        let holder = |one: &Located| {
            let state = self.state(application, one, &members);
            let mut out = one.holder();
            out["member"] = json!(!callers.is_empty() && state.is_member);
            out["scoped"] = json!(state.is_scoped);
            out
        };
        let holders: Vec<Json> = read.candidates.iter().map(holder).collect();
        json!({ "group": group, "authzenGroup": callers, "total": read.total,
                "truncated": read.total > MAX_PEP_GRANT,
                "unlocated": read.unlocated.len(), "holders": holders })
    }
}

/// One callback address and what it overrides (`parseCallbackItem()`).
struct Callback {
    url: String,
    attempts: Option<u64>,
    backoff: Option<u64>,
    is_subscribed: bool,
}

enum BadCallback {
    Url(String),
    Override(String),
}

impl Callback {
    fn parse(item: &str) -> Result<Callback, BadCallback> {
        let mut tokens = item.split_whitespace();
        let url = tokens.next().unwrap_or("").to_string();
        let is_one = url::Url::parse(&url).is_ok_and(|read| {
            read.scheme() == "https"
                && url.encode_utf16().count() <= MAX_URL
                && read.username().is_empty()
                && read.password().unwrap_or("").is_empty()
                && read.fragment().unwrap_or("").is_empty()
        });
        if !is_one {
            return Err(BadCallback::Url(url));
        }
        let mut out = Callback {
            url,
            attempts: None,
            backoff: None,
            is_subscribed: false,
        };
        for token in tokens {
            let is_taken = match token.split_once('=') {
                None => {
                    token == "subscribe"
                        && !std::mem::replace(&mut out.is_subscribed, true)
                }
                Some(("attempts", n)) => {
                    out.attempts.is_none() && {
                        out.attempts = whole(n, 1, 20);
                        out.attempts.is_some()
                    }
                }
                Some(("backoff", n)) => {
                    out.backoff.is_none() && {
                        out.backoff = whole(n, 60, 86_400);
                        out.backoff.is_some()
                    }
                }
                Some(_) => false,
            };
            if !is_taken {
                return Err(BadCallback::Override(out.url));
            }
        }
        Ok(out)
    }

    fn has_override(&self) -> bool {
        self.attempts.is_some() || self.backoff.is_some() || self.is_subscribed
    }

    fn line(&self) -> String {
        let mut line = self.url.clone();
        if let Some(n) = self.attempts {
            line.push_str(&format!(" attempts={n}"));
        }
        if let Some(n) = self.backoff {
            line.push_str(&format!(" backoff={n}"));
        }
        if self.is_subscribed {
            line.push_str(" subscribe");
        }
        line
    }
}

fn whole(text: &str, least: u64, most: u64) -> Option<u64> {
    let is_number = text.bytes().all(|b| b.is_ascii_digit());
    let n = text.parse().ok().filter(|_| is_number)?;
    (least..=most).contains(&n).then_some(n)
}

// `callbackItems()`: lines where there are lines, one address with its
// overrides, or a list of addresses.
fn callback_items(raw: &Json) -> Vec<String> {
    let trimmed = |one: &str| one.trim().to_string();
    if let Json::Array(all) = raw {
        return is_kept(all.iter().map(|one| trimmed(&text(one))).collect());
    }
    let given = text(raw);
    let words: Vec<&str> = given.split_whitespace().collect();
    is_kept(if given.contains('\n') {
        given.split('\n').map(trimmed).collect()
    } else if given.contains("attempts=")
        || given.contains("backoff=")
        || words.iter().skip(1).any(|one| *one == "subscribe")
    {
        vec![trimmed(&given)]
    } else {
        given
            .split(|c: char| c.is_whitespace() || c == ',')
            .map(trimmed)
            .collect()
    })
}

type Done = Result<Json, Answered>;

fn refused(code: ErrorCode, why: String) -> Answered {
    Answered {
        status: 400,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

// What the register refused, as it said it.
fn took(done: Marked) -> Result<(), Answered> {
    if done.is_ok() {
        return Ok(());
    }
    Err(Answered {
        status: 400,
        code: Some(done.code.unwrap_or(codes::STS_AUTHZEN_0034)),
        body: done.answer,
    })
}

fn named(table: &[(&str, &str)]) -> Vec<String> {
    table.iter().map(|(name, _)| name.to_string()).collect()
}

fn with_key(row: &Row) -> Json {
    let mut out = json!({ "key": row.key() });
    if let (Some(out), Json::Object(row)) = (out.as_object_mut(), row.json()) {
        out.extend(row);
    }
    out
}

/// The AuthZEN tab.
pub(crate) struct ConsoleAuthzen {
    pub callers: Arc<Callers>,
    pub watch: Arc<PolicyWatch>,
    /// Where the access requests are.
    pub families: Arc<crate::admin_families::AdminFamilies>,
}

impl ConsoleAuthzen {
    // The access requests are the AuthZEN family's, which holds them.
    fn access_requests(&self, asked: &AdminAsked<'_>) -> Json {
        let of = AdminAsked {
            family: crate::family_authzen::REQUESTS,
            action: "",
            ..*asked
        };
        let answered = self.families.answer(&of).map(|one| one.body);
        answered.unwrap_or_else(|| {
            json!({ "enabled": false, "rows": [],
                    "maxCallbacks": MAX_CALLBACKS })
        })
    }

    /// One operation; `None` for one that is not here.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn answer(
        &self,
        asked: &AdminAsked<'_>,
        setup: &Setup<'_>,
        body: &Json,
    ) -> Option<Answered> {
        if asked.operation_id == "getXacmlAuthzen" {
            let caller = text_of(asked.query, "caller");
            return Some(Answered {
                status: 200,
                body: self.view(asked, setup, caller.trim()),
                code: None,
            });
        }
        let actor = asked.caller.map(|one| one.name.as_str()).unwrap_or("");
        let done = match asked.action {
            "set-attribute" => self.set_attribute(body, actor),
            "remove-attribute" => self.remove_attribute(body, actor),
            "set-scope" => self.set_scope(body, actor),
            "set-callbacks" => self.set_callbacks(body, actor),
            one if ACTIONS.contains(&one) => return None,
            one => Err(refused(
                codes::STS_AUTHZEN_0030,
                format!(
                    "Unknown action \"{}\". The {} are: {}.",
                    js_slice(one, 60),
                    ACTIONS.len(),
                    ACTIONS.join(", ")
                ),
            )),
        };
        Some(match done {
            Ok(body) => Answered {
                status: 200,
                body,
                code: None,
            },
            Err(refused) => refused,
        })
    }

    fn stored(&self) -> Option<Vec<String>> {
        let object = self.callers.apps.get(API_OBJECT)?;
        Some(values_of(object["fields"].get(CATALOGUE)))
    }

    fn audit(&self, action: &str, actor: &str, detail: String) {
        self.callers.audit.audit(&json!({
            "action": action, "actor": actor, "protocol": "AuthZEN",
            "detail": detail }));
    }

    // `view()`.
    fn view(
        &self,
        from: &AdminAsked<'_>,
        setup: &Setup<'_>,
        asked: &str,
    ) -> Json {
        let settings = &self.callers.settings;
        let is_on = |key: &str| settings.value_of(key).as_bool();
        let object = self.callers.apps.get(API_OBJECT);
        let field = |name: &str| {
            object
                .as_ref()
                .map_or_else(Vec::new, |one| values_of(one["fields"].get(name)))
        };
        let stored: Vec<Json> =
            field(CATALOGUE).into_iter().map(Json::String).collect();
        let (rows, problems) = catalogue::rows_of(&stored);
        let group = self.callers.group("roles.authzenPepGroup");
        let members = self.callers.members(&group);
        let nobody = |name: &str, kind: &str, is_member: bool| {
            json!({ "name": name, "kind": kind, "applications": [],
                    "callbacks": [], "callbackConfigs": [],
                    "member": is_member })
        };
        let shown: Vec<Json> = members
            .iter()
            .take(MAX_MEMBERS)
            .map(|dn| match self.callers.caller_of(dn, &members) {
                Some(one) => one.json(),
                None => {
                    let mut out = nobody(dn, "unknown", true);
                    out["dn"] = json!(dn);
                    out
                }
            })
            .collect();
        let looked = if asked.is_empty() {
            Json::Null
        } else {
            self.callers
                .caller_of(asked, &members)
                .map_or_else(|| nobody(asked, "none", false), |one| one.json())
        };
        let door = settings.value_of("authzen.callerAuthentication");
        let door = Some(door.as_str()).filter(|one| !one.is_empty());
        json!({
            "realm": realm::current_id(),
            "enabled": is_on("authzen.enabled"),
            "xacmlEnabled": is_on("xacml.enabled"),
            "apiObject": object.is_some(),
            "audience": is_kept(field("oauthAudience")),
            "callerAuthentication": door.unwrap_or("mtls"),
            "doors": ["mtls", "bearer", "mtls+bearer"],
            "role": AUTHZEN_ROLE,
            "scope": AUTHZEN_SCOPE,
            "group": group,
            "settings": setup.page_settings_only("/admin/xacml", &["AuthZEN"]),
            "catalogue": {
                "rows": rows.iter().map(with_key).collect::<Vec<_>>(),
                "problems": problems,
                "objects": catalogue::OBJECTS,
                "categories": named(&CATEGORY_NAMES),
                "dataTypes": named(&TYPE_NAMES),
                "multiplicities": MULTIPLICITIES,
                "reservedPrefix": RESERVED_PREFIX,
                "reservedContext": *catalogue::RESERVED_CONTEXT,
            },
            "callers": shown,
            "callersTotal": members.len(),
            "looked": looked,
            "accessRequests": self.access_requests(from),
        })
    }

    // The catalogue's stored values for one key.
    fn rows_for(held: &[String], key: &str) -> Vec<String> {
        let is_it = |one: &&String| {
            let read = catalogue::parse(&json!(one));
            read.is_ok_and(|row| row.key() == key)
        };
        held.iter().filter(is_it).cloned().collect()
    }

    fn take_rows(&self, rows: &[String]) -> Result<(), Answered> {
        rows.iter().try_for_each(|one| {
            took(self.callers.change(API_OBJECT, "remove", CATALOGUE, one))
        })
    }

    // `setAttribute()`.
    fn set_attribute(&self, body: &Json, actor: &str) -> Done {
        let mut fields = Map::new();
        for name in [
            "object",
            "property",
            "attributeId",
            "category",
            "dataType",
            "multiplicity",
            "description",
        ] {
            let given = text(&body[name]).trim().to_string();
            if !given.is_empty() {
                fields.insert(name.to_string(), json!(given));
            }
        }
        let fields = Json::Object(fields);
        if let Some(why) = catalogue::operator_code_problem(&fields) {
            return Err(refused(codes::STS_AUTHZEN_0172, why.to_string()));
        }
        let row = catalogue::parse(&fields).map_err(|not| {
            let code = known(not.code).unwrap_or(codes::STS_AUTHZEN_0010);
            refused(code, not.problem)
        })?;
        let Some(held) = self.stored() else {
            return Err(refused(
                codes::STS_AUTHZEN_0014,
                format!(
                    "This realm has no {API_OBJECT} application to hold the \
                     catalogue."
                ),
            ));
        };
        let key = row.key();
        let replaced = ConsoleAuthzen::rows_for(&held, &key);
        self.take_rows(&replaced)?;
        let added =
            self.callers
                .change(API_OBJECT, "add", CATALOGUE, &row.stored());
        if !added.is_ok() && added.code.is_none() {
            let why = values_of(added.answer.get("errors")).join(" ");
            return Err(refused(codes::STS_AUTHZEN_0010, why));
        }
        took(added)?;
        self.audit(
            "admin.authzen.attribute.set",
            actor,
            format!(
                "{} the catalogue row {}.{} → {} (via api).",
                if replaced.is_empty() {
                    "Added"
                } else {
                    "Replaced"
                },
                row.object,
                row.property,
                row.attribute_id
            ),
        );
        self.tell("an AuthZEN catalogue row was set");
        Ok(json!({ "ok": true, "changed": true,
                   "replaced": !replaced.is_empty(), "row": with_key(&row) }))
    }

    // The remote PEPs read the catalogue too, so they are told.
    fn tell(&self, what: &str) {
        self.watch.tell(&realm::current_id(), what);
    }

    // `removeAttribute()`.
    fn remove_attribute(&self, body: &Json, actor: &str) -> Done {
        let given = |name: &str| text(&body[name]).trim().to_string();
        let key = catalogue::key_of(&given("object"), &given("property"));
        let held = self.stored().unwrap_or_default();
        let mine = ConsoleAuthzen::rows_for(&held, &key);
        let shown = key.replacen(':', ".", 1);
        if mine.is_empty() {
            return Err(refused(
                codes::STS_AUTHZEN_0031,
                format!(
                    "The catalogue has no row for {}.",
                    js_slice(&shown, 200)
                ),
            ));
        }
        self.take_rows(&mine)?;
        self.audit(
            "admin.authzen.attribute.removed",
            actor,
            format!("Removed the catalogue row {shown} (via api)."),
        );
        self.tell("an AuthZEN catalogue row was removed");
        Ok(json!({ "ok": true, "changed": true, "removed": key }))
    }

    fn caller(
        &self,
        body: &Json,
        code: ErrorCode,
    ) -> Result<CallerRow, Answered> {
        let group = self.callers.group("roles.authzenPepGroup");
        let members = self.callers.members(&group);
        let name = text(&body["caller"]);
        self.callers.caller_of(&name, &members).ok_or_else(|| {
            refused(
                code,
                format!(
                    "There is no person, service account or application \
                     called \"{}\" in this realm.",
                    js_slice(&name, 120)
                ),
            )
        })
    }

    // Every value of an application's attribute, replaced.
    fn replace(
        &self,
        application: &str,
        attribute: &str,
        old: &[String],
        new: &[String],
    ) -> Result<(), Answered> {
        for one in old {
            took(self.callers.change(application, "remove", attribute, one))?;
        }
        new.iter().try_for_each(|one| {
            took(self.callers.change(application, "add", attribute, one))
        })
    }

    // `setScope()`.
    fn set_scope(&self, body: &Json, actor: &str) -> Done {
        let given: Vec<String> = match &body["applications"] {
            Json::Array(all) => {
                all.iter().map(|one| text(one).trim().to_string()).collect()
            }
            one => text(one)
                .split(|c: char| c.is_whitespace() || c == ',')
                .map(str::to_string)
                .collect(),
        };
        let mut list: Vec<String> = Vec::new();
        for one in is_kept(given) {
            if !list.contains(&one) {
                list.push(one);
            }
        }
        let is_bad = |one: &String| {
            one.encode_utf16().count() > 256 || one.chars().any(|c| c < ' ')
        };
        if list.len() > MAX_SCOPE || list.iter().any(is_bad) {
            return Err(refused(
                codes::STS_AUTHZEN_0032,
                format!(
                    "A caller may be scoped to at most {MAX_SCOPE} \
                     applications, each a name of at most 256 printable \
                     characters."
                ),
            ));
        }
        let mut caller = self.caller(body, codes::STS_AUTHZEN_0033)?;
        if caller.kind == "application" {
            let (name, old) = (&caller.name, &caller.applications);
            self.replace(name, APPLICATION_SCOPE, old, &list)?;
        } else if !self.callers.write(&caller.dn, PERSON_SCOPE, &list) {
            return Err(refused(
                codes::STS_AUTHZEN_0033,
                format!("The scope could not be written onto {}.", caller.dn),
            ));
        }
        self.audit(
            "admin.authzen.scope.set",
            actor,
            format!(
                "Scoped the AuthZEN caller {} to {} (via api).",
                caller.name,
                if list.is_empty() {
                    "no application".to_string()
                } else {
                    list.join(", ")
                }
            ),
        );
        caller.applications = list;
        Ok(json!({ "ok": true, "changed": true, "caller": caller.json() }))
    }

    // `setCallbacks()`.
    fn set_callbacks(&self, body: &Json, actor: &str) -> Done {
        let mut specs: Vec<Callback> = Vec::new();
        let (mut bad_url, mut bad_override) = (None, None);
        for item in callback_items(&body["callbacks"]) {
            match Callback::parse(&item) {
                Ok(one) if specs.iter().any(|held| held.url == one.url) => {}
                Ok(one) => specs.push(one),
                Err(BadCallback::Url(url)) => {
                    bad_url.get_or_insert(url);
                }
                Err(BadCallback::Override(url)) => {
                    bad_override.get_or_insert(url);
                }
            }
        }
        if specs.len() > MAX_CALLBACKS || bad_url.is_some() {
            let which = bad_url.map_or_else(String::new, |url| {
                format!("; \"{}\" is not one", js_slice(&url, 120))
            });
            return Err(refused(
                codes::STS_AUTHZEN_0094,
                format!(
                    "An application may have at most {MAX_CALLBACKS} callback \
                     URLs, each an https URL with no credentials and no \
                     fragment{which}."
                ),
            ));
        }
        if let Some(url) = bad_override {
            return Err(refused(
                codes::STS_AUTHZEN_0137,
                format!(
                    "A callback override is attempts=N (1 to 20), backoff=S \
                     (60 to 86400) or subscribe, each at most once; \"{}\" is \
                     not.",
                    js_slice(&url, 120)
                ),
            ));
        }
        let mut caller = self.caller(body, codes::STS_AUTHZEN_0094)?;
        let urls: Vec<String> =
            specs.iter().map(|one| one.url.clone()).collect();
        if caller.kind != "application" {
            if specs.iter().any(Callback::has_override) {
                return Err(refused(
                    codes::STS_AUTHZEN_0137,
                    format!(
                        "attempts=N, backoff=S and subscribe are an \
                         application's; {} is a {}, whose callbacks take the \
                         realm's settings.",
                        caller.name, caller.kind
                    ),
                ));
            }
            if !self.callers.write(&caller.dn, PERSON_CALLBACK, &urls) {
                return Err(refused(
                    codes::STS_AUTHZEN_0094,
                    format!(
                        "The callback URLs could not be written onto {}.",
                        caller.dn
                    ),
                ));
            }
            self.audit(
                "admin.authzen.callbacks.set",
                actor,
                format!(
                    "Registered {} access request callback URL(s) for the \
                     AuthZEN caller {}, via api.",
                    urls.len(),
                    caller.name
                ),
            );
            caller.callbacks = urls;
            return Ok(
                json!({ "ok": true, "changed": true, "caller": caller.json() }),
            );
        }
        if specs.iter().filter(|one| one.is_subscribed).count() > 1 {
            return Err(refused(
                codes::STS_AUTHZEN_0169,
                "An application has at most one standing subscription: one \
                 callback URL marked subscribe."
                    .to_string(),
            ));
        }
        let configs: Vec<String> = specs
            .iter()
            .filter(|one| one.has_override())
            .map(Callback::line)
            .collect();
        for (attribute, old, new) in [
            (APPLICATION_CALLBACK, &caller.callbacks, &urls),
            (
                APPLICATION_CALLBACK_CONFIG,
                &caller.callback_configs,
                &configs,
            ),
        ] {
            self.replace(&caller.name, attribute, old, new)?;
        }
        self.audit(
            "admin.authzen.callbacks.set",
            actor,
            format!(
                "Registered {} access request callback URL(s) for the \
                 application {} ({} with a retry override), via api.",
                urls.len(),
                caller.name,
                configs.len()
            ),
        );
        caller.callbacks = urls;
        caller.callback_configs = configs;
        Ok(json!({ "ok": true, "changed": true, "caller": caller.json() }))
    }
}
