// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO HOLDS WHICH KIND OF PASSKEY, COUNTED (`common/passkey_report.ts`,
//! #942, #1109): the four operations of `/admin-api/passkey-report`, the
//! daily recount, and the day's row the `passkeyHistory` source is made of.
//! What is counted of a key is `sts-report`'s ([`passkeys`]).
//!
//! **NO PAGE COUNTS A REALM.** The recount reads every holder once a day, a
//! page at a time, and keeps the counts under an `epoch`; from then on each
//! write of a person's keys is noted as the difference it made
//! ([`Follower`]), under the epoch it was made in. A page is the two added
//! up. A note of an earlier epoch is in the count already and is left out.
//!
//! **THE LISTS ARE PAGED BY WHO HOLDS A KEY**, in the order of their DNs,
//! which is one order on every node. The people holding none are not filed
//! anywhere: that list is a walk that stops after [`LIST_SCAN`] entries and
//! says where.

use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value as Json};
use sts_cluster::schedule::{JobSpec, RunContext, Schedule, Scope};
use sts_cluster::scheduler::{By, Scheduler};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_store::{Merge, RealmMap, Reason, StoreSpec};
use sts_directory::{Directory, Entry, EntryExt as _};
use sts_ldap::service_dn::normalize_dn;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_report::js::member;
use sts_report::passkeys::{
    self, add, add_names, facets_of, Counts, Facets, List, Names, EXPORT_LIMIT,
    HISTORY_PROFILES, KINDS, LISTS, LIST_SCAN, PER_MAX, POPULATION_LIMIT,
};
use sts_store::live_directory::EntryWrite;
use sts_store::model::StoredEntry;

use crate::account_events::Follower;
use crate::admin_api::groups::Groups;
use crate::family::Shared;
use crate::family_policy::SignInPolicies;

const BASELINE: &str = "passkey_report.baseline";
const CHANGES: &str = "passkey_report.changes";
const HISTORY: &str = "passkey_report.history";
const BASELINE_KEY: &str = "baseline";
const CHANGES_KEY: &str = "changes";
const JOB: &str = "passkeys.report-recount";
const ATTRIBUTE: &str = "stswebauthncredential";
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const TIMEOUT_S: f64 = 3600.0;
/// Entries read under the directory's lock at a time.
const PAGE: usize = 200;

/// The counts, and what they are read from.
pub(super) struct Passkeys {
    shared: Arc<Shared>,
    /// The realm's last whole count, one row.
    baseline: RealmMap<Json>,
    /// What this process's writes changed since, one row.
    changes: RealmMap<Json>,
    /// A row for each day, by the day. No more than
    /// `webauthn.passkeyHistoryDays` of them, so they are read whole.
    history: RealmMap<Json>,
    /// The row of the changes is read and written by one at a time.
    noting: Mutex<()>,
    scheduler: OnceLock<Weak<Scheduler>>,
}

/// One person, as a scan hands them over.
struct Person {
    username: String,
    dn: String,
    keys: Vec<String>,
}

/// Where a scan stopped.
struct Scanned {
    next: String,
    read: usize,
    is_done: bool,
}

/// The members of some groups.
struct Population {
    groups: Vec<Json>,
    members: usize,
    rows: Vec<(Person, Facets)>,
    counts: Counts,
    names: Names,
}

impl Population {
    fn is_complete(&self) -> bool {
        self.members <= POPULATION_LIMIT
    }
}

/// What a query is about (`filterOf()`).
struct Filter {
    scope: &'static str,
    /// The group, the profile or the application, as asked.
    named: String,
    /// The groups whose members are counted, for a group or a profile.
    selectors: Option<Vec<String>>,
    /// The profile's or the application's row.
    row: Json,
}

impl Filter {
    fn said(&self) -> Json {
        let of = |scope| if self.scope == scope { &self.named } else { "" };
        json!({ "scope": self.scope, "group": of("group"),
                "profile": of("profile"), "application": of("application") })
    }
}

fn iso(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms).map_or_else(String::new, |at| {
        at.to_rfc3339_opts(SecondsFormat::Millis, true)
    })
}

fn day_of(ms: i64) -> String {
    iso(ms).chars().take(10).collect()
}

fn number(row: &Json, name: &str) -> i64 {
    row[name].as_i64().unwrap_or(0)
}

/// The person an entry is, or `None` for what is nobody's.
fn person(tree: &Directory, r: usize, entry: &Entry) -> Option<Person> {
    let username = entry.first("uid").filter(|uid| !uid.is_empty())?;
    let is_projected = entry
        .origin
        .as_deref()
        .is_some_and(|origin| origin.starts_with("projection"));
    (!is_projected && tree.is_person_dn(r, &entry.dn)).then(|| Person {
        username: username.to_string(),
        dn: entry.dn.clone(),
        keys: entry.values(ATTRIBUTE).to_vec(),
    })
}

fn refused(status: u16, code: ErrorCode, why: String) -> Answered {
    Answered {
        status,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

/// A day's or a profile's keys, less what a page alone shows.
fn key_totals(tables: &Map<String, Json>, names: &[&str]) -> Json {
    let all = &tables["keys"];
    names
        .iter()
        .map(|name| (*name, all[*name].clone()))
        .collect()
}

impl Passkeys {
    /// Declares the three stores, and follows the directory's writes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn declare(shared: Arc<Shared>) -> Arc<Passkeys> {
        let deps = &shared.deps;
        let made = |spec| RealmMap::new(&deps.lifecycle, &deps.handles, spec);
        let baseline = made(StoreSpec::persisted(BASELINE));
        let changes = made(StoreSpec {
            merge: Merge::Own,
            observation: true,
            independent: Some(Reason::new(
                "a tally of what was done, which the recount corrects",
            )),
            ..StoreSpec::persisted(CHANGES)
        });
        let history = made(StoreSpec::persisted(HISTORY));
        let signals = deps.signals.clone();
        let made = Arc::new(Passkeys {
            shared,
            baseline,
            changes,
            history,
            noting: Mutex::new(()),
            scheduler: OnceLock::new(),
        });
        signals.followed_by(
            crate::account_events::Keeps::PasskeyTally,
            made.clone(),
        );
        made
    }

    /// Where a recount is asked for, once there is a scheduler.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn scheduled_by(&self, scheduler: Weak<Scheduler>) {
        if self.scheduler.set(scheduler).is_err() {
            tracing::warn!("passkey report: the scheduler was given twice");
        }
    }

    fn scheduler(&self) -> Option<Arc<Scheduler>> {
        self.scheduler.get()?.upgrade()
    }

    /// `historyRows()`: the realm's days, the oldest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn history(&self) -> Vec<Json> {
        let mut days = self.history.entries();
        days.sort_by(|a, b| a.0.cmp(&b.0));
        days.into_iter().map(|(_, row)| row).collect()
    }

    /// `passkeyScanAsync()`: the holders of a passkey after a DN, or with
    /// `everybody` every person, until `accept` said yes `wanted` times or
    /// `limit` were read. The directory is let go of between two pages.
    fn scan(
        &self,
        everybody: bool,
        after: &str,
        limit: usize,
        wanted: usize,
        mut accept: impl FnMut(Person) -> bool,
    ) -> Result<Scanned, String> {
        let mut out = Scanned {
            next: after.to_string(),
            read: 0,
            is_done: false,
        };
        let mut taken = 0;
        while out.read < limit && taken < wanted {
            let size = PAGE.min(limit - out.read);
            let page = self.shared.door.read(|tree, r| {
                let entries = &tree.realms()[r].entries;
                let keys = if !everybody {
                    entries.passkey_holders(&out.next, size)
                } else if out.next.is_empty() {
                    entries.page(None, size).0
                } else {
                    // In the order this process filed them, for want of any
                    // other; whose place is gone has no next.
                    let (at, _, _) = entries.get_full(&out.next)?;
                    entries.page(Some(at), size).0
                };
                let of = |key: &String| {
                    let one = entries.get(key)?;
                    person(tree, r, one)
                };
                let rows = keys.iter().map(|key| (key.clone(), of(key)));
                Some(rows.collect::<Vec<_>>())
            });
            let page = page
                .ok_or("the realm has no directory")?
                .ok_or("the list's place is gone; ask from its start")?;
            let is_last = page.len() < size;
            for (key, found) in page {
                out.next = key;
                out.read += 1;
                taken += usize::from(found.is_some_and(&mut accept));
                if taken >= wanted {
                    return Ok(out);
                }
            }
            if is_last {
                out.is_done = true;
                break;
            }
        }
        Ok(out)
    }

    /// How many people the realm has (`personCount()`), from the index.
    fn people(&self) -> Option<i64> {
        let count = self.shared.door.read(|tree, r| {
            let users = normalize_dn(Some(&tree.users_dn(r)));
            tree.realms()[r].entries.beneath(&users)
        });
        count.and_then(|n| i64::try_from(n).ok())
    }

    /// `populationAsync()`: the members of the groups, each once.
    fn population(&self, selectors: &[String]) -> Result<Population, String> {
        let mut wanted = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut groups = Vec::new();
        for asked in selectors.iter().map(|s| s.trim().to_string()) {
            if asked.is_empty() {
                continue;
            }
            let found = self.shared.door.read(|tree, r| {
                let groups = Groups { tree, r };
                let dn = groups.group_dn_for(&asked);
                let group = groups.read_group_entry(&dn);
                (dn, group)
            });
            let (dn, group) = found.ok_or("the realm has no directory")?;
            let Some(group) = group else {
                groups.push(json!({ "asked": asked, "dn": dn,
                                    "found": false, "members": 0 }));
                continue;
            };
            let members = group["members"].as_array();
            let members = members.map_or(&[][..], Vec::as_slice);
            groups.push(json!({
                "asked": asked,
                "dn": group["dn"].as_str().unwrap_or(&dn),
                "found": true, "members": members.len(),
            }));
            for one in members {
                let key = normalize_dn(one["dn"].as_str());
                if seen.insert(key.clone()) && wanted.len() < POPULATION_LIMIT {
                    wanted.push(key);
                }
            }
        }
        let mut out = Population {
            groups,
            members: seen.len(),
            rows: Vec::new(),
            counts: Counts::new(),
            names: Names::new(),
        };
        for keys in wanted.chunks(PAGE) {
            let people = self.shared.door.read(|tree, r| {
                let entries = &tree.realms()[r].entries;
                let found = keys.iter().filter_map(|key| entries.get(key));
                let people = found.filter_map(|entry| person(tree, r, entry));
                people.collect::<Vec<_>>()
            });
            for one in people.ok_or("the realm has no directory")? {
                let facets = facets_of(&one.keys);
                add(&mut out.counts, &facets.counts, 1);
                add_names(&mut out.names, &facets.names);
                out.rows.push((one, facets));
            }
        }
        Ok(out)
    }

    /// `profiles()`: each passkey profile, and who names it.
    fn profiles(&self) -> Vec<Json> {
        let id = realm::current_id();
        self.policies().with_passkeys(|policy| {
            let row = |one: &Json| {
                let name = member(one, "name");
                let by = if name == "default" {
                    Default::default()
                } else {
                    policy.named_by(&id, &name)
                };
                let required = match member(one, "postQuantumRequired") {
                    none if none.is_empty() => "off".to_string(),
                    said => said,
                };
                json!({ "name": name, "postQuantumRequired": required,
                        "precedence": number(one, "precedence"),
                        "selectGroups": by.groups,
                        "namedByApplications": by.applications })
            };
            policy.list(&id).iter().map(row).collect()
        })
    }

    fn policies(&self) -> SignInPolicies {
        let deps = &self.shared.deps;
        SignInPolicies::new(
            self.shared.door.dir().clone(),
            deps.settings.clone(),
            deps.mode.clone(),
        )
    }

    /// `applicationFacts()`: the profile an application's sign-ins use.
    fn application(&self, view: &Json) -> Json {
        let named = &view["fields"]["appPasskeyPolicy"];
        let named = named.get(0).unwrap_or(named).clone();
        let id = realm::current_id();
        let policies = self.policies();
        let is = policies.with_passkeys(|p| p.for_application(&id, &named));
        json!({ "identifier": member(view, "identifier"),
                "named": is["named"], "missing": is["missing"],
                "applies": is["applies"],
                "groupPolicies": is["groupPolicies"] })
    }

    /// `filterOf()`.
    fn filter(
        &self,
        query: &Json,
        profiles: &[Json],
    ) -> Result<Filter, String> {
        let text = |name: &str| member(query, name).trim().to_string();
        let (group, application) = (text("group"), text("application"));
        let profile = text("profile").to_lowercase();
        let given = [&group, &profile, &application];
        if given.iter().filter(|one| !one.is_empty()).count() > 1 {
            return Err("Filter by one of group, profile and application at \
                        a time."
                .into());
        }
        if !group.is_empty() {
            return Ok(Filter {
                scope: "group",
                selectors: Some(vec![group.clone()]),
                named: group,
                row: Json::Null,
            });
        }
        if profile == "default" {
            return Err("The default passkey profile selects nobody by \
                        group: it is what applies where no named profile \
                        does. The realm's own counts, with no filter, are \
                        its population."
                .into());
        }
        if !profile.is_empty() {
            let row = profiles.iter().find(|p| p["name"] == profile.as_str());
            let Some(row) = row else {
                return Err(format!(
                    "This realm has no named passkey profile \"{profile}\". \
                     Directory → Policies → Passkey policy lists them."
                ));
            };
            return Ok(Filter {
                scope: "profile",
                named: profile,
                selectors: Some(selectors_of(row)),
                row: row.clone(),
            });
        }
        if application.is_empty() {
            return Ok(Filter {
                scope: "realm",
                named: String::new(),
                selectors: None,
                row: Json::Null,
            });
        }
        match self.shared.registers.apps.get(&application) {
            Some(row) => Ok(Filter {
                scope: "application",
                named: application,
                selectors: None,
                row,
            }),
            None => Err(format!(
                "This realm has no application \"{application}\". Directory \
                 → Applications lists them."
            )),
        }
    }

    /// `aggregateAsync()`: the baseline with every process's changes since;
    /// nothing before the first recount.
    fn aggregate(&self) -> (Option<Json>, Counts, Names, i64, String) {
        let (mut counts, mut names) = (Counts::new(), Names::new());
        let Some(base) = self.baseline.get(BASELINE_KEY) else {
            return (None, counts, names, 0, String::new());
        };
        add(&mut counts, &passkeys::counts_in(&base), 1);
        add_names(&mut names, &passkeys::names_in(&base));
        let mut rows: Vec<Json> =
            self.changes.get(CHANGES_KEY).into_iter().collect();
        if let Some(minted) = self.shared.deps.persistence.minted() {
            let fan = minted.fan_in();
            rows.extend(fan.remote_rows(CHANGES, None, CHANGES_KEY));
        }
        let (mut notes, mut last) = (0, String::new());
        for row in rows.iter().filter(|row| row["epoch"] == base["epoch"]) {
            add(&mut counts, &passkeys::counts_in(row), 1);
            add_names(&mut names, &passkeys::names_in(row));
            notes += number(row, "notes");
            last = last.max(member(row, "lastAt"));
        }
        (Some(base), counts, names, notes, last)
    }

    /// `reportAsync()`.
    fn report(&self, query: &Json) -> Result<Answered, String> {
        let profiles = self.profiles();
        let filter = match self.filter(query, &profiles) {
            Ok(filter) => filter,
            Err(why) => return Ok(refused(400, codes::STS_AUTHN_0416, why)),
        };
        let now = iso(Utc::now().timestamp_millis());
        let mut out = json!({
            "ok": true, "realm": realm::current_id(), "generatedAt": now,
            "filter": filter.said(), "profiles": profiles,
            "lists": LISTS, "kinds": KINDS,
            "limits": { "listScan": LIST_SCAN, "population": POPULATION_LIMIT,
                        "export": EXPORT_LIMIT, "perMax": PER_MAX },
            "recount": { "job": JOB, "every": "daily" },
            "installed": true,
        });
        let mut population = None;
        let tables = if let Some(selectors) = &filter.selectors {
            let of = self.population(selectors)?;
            let read = of.rows.len();
            out["population"] = json!({
                "groups": of.groups, "members": of.members, "read": read,
                "complete": of.is_complete(),
            });
            out["counted"] = json!({ "from": "population", "at": now });
            if filter.scope == "profile" {
                out["profile"] = filter.row.clone();
            }
            let people = i64::try_from(read).ok();
            let tables = passkeys::tables(&of.counts, &of.names, people);
            population = Some(of);
            tables
        } else {
            let (base, counts, names, notes, last) = self.aggregate();
            out["counted"] = base.as_ref().map_or(Json::Null, |base| {
                json!({
                    "from": "baseline", "at": base["countedAt"],
                    "startedAt": base["startedAt"],
                    "durationMs": base["durationMs"],
                    "holders": base["holders"], "changesSince": notes,
                    "lastChangeAt": Some(&last).filter(|at| !at.is_empty()),
                })
            });
            if filter.scope == "application" {
                out["application"] = self.application(&filter.row);
            }
            let people = base.and_then(|_| self.people());
            passkeys::tables(&counts, &names, people)
        };
        if let Some(all) = out.as_object_mut() {
            all.extend(tables);
        }
        if !member(query, "list").is_empty() {
            out["list"] = self.list(query, population)?;
        }
        Ok(Answered::ok(out))
    }

    /// `listAsync()`.
    fn list(
        &self,
        query: &Json,
        population: Option<Population>,
    ) -> Result<Json, String> {
        let want = List::of(query);
        let before = want.page.saturating_sub(1).saturating_mul(want.per);
        let mut rows = Vec::new();
        let (read, total, next, is_complete);
        if let Some(of) = population {
            read = of.rows.len();
            is_complete = of.is_complete();
            let mut hits = 0;
            for (one, facets) in of.rows {
                if !want.matches(&facets) {
                    continue;
                }
                if hits >= before && rows.len() < want.per {
                    rows.push(row_of(one, facets));
                }
                hits += 1;
            }
            total = Some(hits);
            next = (hits > before.saturating_add(want.per)).then(String::new);
        } else {
            let mut skip = if want.from.is_empty() { before } else { 0 };
            let wanted = skip.saturating_add(want.per);
            let everybody = want.list == "none";
            let stopped =
                self.scan(everybody, &want.from, LIST_SCAN, wanted, |one| {
                    let facets = facets_of(&one.keys);
                    if !want.matches(&facets) {
                        return false;
                    }
                    if skip > 0 {
                        skip -= 1;
                    } else {
                        rows.push(row_of(one, facets));
                    }
                    true
                })?;
            read = stopped.read;
            total = None;
            is_complete = stopped.is_done || rows.len() >= want.per;
            next = (!stopped.is_done).then_some(stopped.next);
        }
        let first = if rows.is_empty() { 0 } else { before + 1 };
        let last = if rows.is_empty() {
            0
        } else {
            before + rows.len()
        };
        Ok(json!({
            "list": want.list, "algorithm": want.algorithm,
            "lane": want.lane, "aaguid": want.model(),
            "paging": {
                "page": want.page, "perPage": want.per, "param": "page",
                "noun": "people", "total": total,
                "pages": total.map(|n: usize| n.div_ceil(want.per).max(1)),
                "firstRow": first, "lastRow": last,
                "hasNext": next.is_some(),
                "nextFrom": next.unwrap_or_default(),
                "scanned": read, "complete": is_complete,
            },
            "rows": rows,
        }))
    }

    /// `exportAsync()`.
    fn export(&self, query: &Json) -> Result<Answered, String> {
        let filter = match self.filter(query, &self.profiles()) {
            Ok(filter) => filter,
            Err(why) => return Ok(refused(400, codes::STS_AUTHN_0416, why)),
        };
        let want = List::of(query);
        let mut rows = Vec::new();
        let is_cut;
        if let Some(selectors) = &filter.selectors {
            let of = self.population(selectors)?;
            is_cut = !of.is_complete();
            for (one, facets) in of.rows {
                if want.matches(&facets) {
                    rows.push(row_of(one, facets));
                }
            }
        } else {
            let everybody = want.list == "none";
            let most = usize::MAX;
            let stopped =
                self.scan(everybody, "", most, EXPORT_LIMIT, |one| {
                    let facets = facets_of(&one.keys);
                    let is_wanted = want.matches(&facets);
                    if is_wanted {
                        rows.push(row_of(one, facets));
                    }
                    is_wanted
                })?;
            is_cut = !stopped.is_done;
        }
        let id = realm::current_id();
        let is_json = member(query, "format") == "json";
        let (format, kind, content) = if is_json {
            let whole = json!({
                "realm": id, "list": want.list, "filter": filter.said(),
                "truncated": is_cut, "rows": rows,
            });
            let text = serde_json::to_string_pretty(&whole);
            ("json", "application/json", text.map_err(|e| e.to_string())?)
        } else {
            ("csv", "text/csv; charset=utf-8", passkeys::csv(&rows))
        };
        Ok(Answered::ok(json!({
            "filename": want.file_name(&id, format), "contentType": kind,
            "content": content, "truncated": is_cut,
        })))
    }

    /// `GET /admin-api/passkey-report/evidence`: the evidence kept with one
    /// key's attestation.
    fn evidence(&self, query: &Json) -> Result<Answered, String> {
        let username = member(query, "username").trim().to_string();
        let id = member(query, "credentialId");
        let no = |status, code, why: &str| Answered {
            status,
            body: json!({ "errors": [why] }),
            code: Some(code),
        };
        if username.is_empty() || id.is_empty() {
            let why = "username and credentialId are required.";
            return Ok(no(400, codes::STS_AUTHN_0421, why));
        }
        let keys = self.shared.deps.credentials.keys_of(&username);
        let found = keys.iter().find(|key| key["credentialId"] == id.as_str());
        let evidence = found
            .map(|key| &key["attestation"]["evidence"])
            .filter(|evidence| evidence.is_object());
        let Some(evidence) = evidence else {
            let why = "This passkey has no archived attestation evidence.";
            return Ok(no(404, codes::STS_AUTHN_0422, why));
        };
        let whole = json!({ "username": username, "credentialId": id,
                            "evidence": evidence });
        let plain = |c: char| {
            let is_plain = c.is_ascii_alphanumeric() || "._-".contains(c);
            if is_plain {
                c
            } else {
                '_'
            }
        };
        let stem: String = id.chars().map(plain).collect();
        let text = serde_json::to_string_pretty(&whole);
        Ok(Answered::ok(json!({
            "filename": format!("passkey-evidence-{stem}.json"),
            "contentType": "application/json",
            "content": text.map_err(|e| e.to_string())?,
        })))
    }

    /// `act()`: the recount, queued where every job is.
    fn recount_asked(&self, asked: &Asked<'_>) -> Answered {
        let Some(scheduler) = self.scheduler() else {
            let why = "The recount could not be queued.".to_string();
            return refused(400, codes::STS_AUTHN_0418, why);
        };
        let by = By {
            actor: asked.caller.map_or("", |caller| &caller.name),
            via: "api",
            channel: "api",
        };
        let id = realm::current_id();
        match scheduler.request_run(JOB, Some(&id), Json::Null, &by) {
            Err(no) => refused(400, no.error_code, no.why),
            Ok(done) => Answered::ok(json!({
                "ok": true, "action": "recount", "runId": done.run_id,
                "alreadyQueued": done.already_queued,
                "message": if done.already_queued {
                    "A recount was already queued; it runs at the \
                     scheduler's next tick."
                } else {
                    "A recount was queued; it runs at the scheduler's next \
                     tick. Monitoring → Scheduler shows it."
                },
            })),
        }
    }

    /// The four operations.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        let query = json!(asked.query);
        let (what, done) = match asked.operation_id {
            "getPasskeyReport" => ("the report", self.report(&query)),
            "exportPasskeyReport" => ("the export", self.export(&query)),
            "exportPasskeyAttestationEvidence" => {
                ("passkey evidence", self.evidence(&query))
            }
            "recountPasskeyReport" => return Some(self.recount_asked(asked)),
            _ if !asked.action.is_empty() => {
                let why = format!(
                    "Unknown action \"{}\". Monitoring → Passkeys has one \
                     action: recount.",
                    asked.action
                );
                return Some(refused(400, codes::STS_AUTHN_0418, why));
            }
            _ => return None,
        };
        Some(done.unwrap_or_else(|why| {
            let why =
                format!("Passkey report: {what} could not be read: {why}.");
            refused(500, codes::STS_AUTHN_0415, why)
        }))
    }

    /// `recountAsync()`: the realm counted, and the day's row.
    fn recount(&self, ctx: &RunContext) -> Result<Json, String> {
        let id = realm::current_id();
        let started = Utc::now().timestamp_millis();
        let (mut counts, mut names) = (Counts::new(), Names::new());
        let (mut holders, mut evidence_due) = (0_i64, 0_i64);
        let mut after = String::new();
        loop {
            if !(ctx.still_owner)() {
                tracing::info!(
                    "passkey report: the recount of realm {id} stopped \
                     after {holders} holder(s): the run is no longer this \
                     process's. The baseline is unchanged."
                );
                return Ok(json!({ "summary": format!(
                    "Stopped after {holders} holder(s); the baseline is \
                     unchanged."
                ) }));
            }
            let read = self.scan(false, &after, PAGE, usize::MAX, |one| {
                let facets = facets_of(&one.keys);
                add(&mut counts, &facets.counts, 1);
                add_names(&mut names, &facets.names);
                holders += 1;
                evidence_due += i64::from(self.is_evidence_due(&one, started));
                true
            });
            let read = read.inspect_err(|why| {
                tracing::error!(
                    "{}passkey report: the recount of realm {id} failed \
                     after {holders} holder(s), and the baseline is \
                     unchanged: {why}",
                    tag(codes::STS_AUTHN_0414)
                );
            })?;
            if read.is_done {
                break;
            }
            after = read.next;
        }
        if evidence_due > 0 {
            // Nothing here asks a time-stamping authority yet.
            tracing::error!(
                "{}passkey evidence of {evidence_due} holder(s) in realm \
                 {id} is due for renewal, which this runtime does not do",
                tag(codes::STS_AUTHN_0419)
            );
        }
        let finished = Utc::now().timestamp_millis();
        let took = finished - started;
        let epoch = sts_crypto::random::random_token(None)
            .map_err(|e| e.to_string())?;
        let base = json!({
            "epoch": epoch, "counts": counts, "names": names,
            "holders": holders, "startedAt": iso(started),
            "countedAt": iso(finished), "durationMs": took,
            "trigger": ctx.trigger,
        });
        self.baseline.set(BASELINE_KEY, base.clone());
        tracing::info!(
            "passkey report: realm {id} counted {holders} passkey holder(s) \
             in {took} ms."
        );
        let day = day_of(finished);
        let profiles = self.day_profiles(ctx);
        let is_written = profiles.is_some();
        let count = profiles.as_ref().map_or(0, Vec::len);
        if let Some(profiles) = profiles {
            let kept = passkeys::without_models(&counts);
            let of = passkeys::tables(&kept, &Names::new(), self.people());
            let mut row = json!({
                "day": day, "people": of["people"],
                "keys": key_totals(&of, &["total", "postQuantum", "classical",
                                          "byLane", "byAlgorithm"]),
                "attestation": of["attestation"]["rows"],
                "profiles": profiles,
            });
            for name in
                ["countedAt", "epoch", "trigger", "holders", "durationMs"]
            {
                row[name] = base[name].clone();
            }
            self.history.set(&day, row);
        }
        let pruned = self.prune(finished);
        let wrote = if is_written {
            format!("; the history row for {day} was written")
        } else {
            "; no history row was written".to_string()
        };
        let removed = match pruned {
            0 => ".".to_string(),
            n => format!(" and {n} older one(s) removed."),
        };
        Ok(json!({
            "summary": format!("Counted {holders} passkey holder(s) in \
                                {took} ms{wrote}{removed}"),
            "history": { "written": is_written, "day": day,
                         "pruned": pruned, "profiles": count },
            "holders": holders, "durationMs": took,
            "evidenceRenewed": 0, "evidenceFailures": evidence_due,
        }))
    }

    /// Whether evidence of a key's attestation is to be renewed now: its
    /// time has come, or a stronger hash is configured than it has.
    fn is_evidence_due(&self, one: &Person, now: i64) -> bool {
        let rank = |name: &str| match name {
            "sha256" => 1,
            "sha384" => 2,
            "sha512" => 3,
            _ => 0,
        };
        let name = "webauthn.attestationEvidenceHashAlgorithm";
        let settings = &self.shared.deps.settings;
        passkeys::keys_of(&one.keys).iter().any(|key| {
            let evidence = &key["attestation"]["evidence"];
            let has = evidence["hashAlgorithm"].as_str().unwrap_or("sha256");
            evidence.is_object()
                && (number(evidence, "renewAfter") <= now
                    || rank(settings.value_of(name).as_str()) > rank(has))
        })
    }

    /// `historyProfilesAsync()`: the population of each profile a group
    /// names; `None` once the run is another process's.
    fn day_profiles(&self, ctx: &RunContext) -> Option<Vec<Json>> {
        let mut out = Vec::new();
        for profile in self.profiles() {
            let selectors = selectors_of(&profile);
            if profile["name"] == "default" || selectors.is_empty() {
                continue;
            }
            let mut row = json!({
                "name": profile["name"], "counted": false,
                "postQuantumRequired": profile["postQuantumRequired"],
                "selectGroups": selectors,
            });
            if out.len() >= HISTORY_PROFILES {
                row["why"] = json!(format!(
                    "past the {HISTORY_PROFILES} profiles a history row counts"
                ));
                out.push(row);
                continue;
            }
            if !(ctx.still_owner)() {
                return None;
            }
            match self.population(&selectors) {
                Ok(of) => {
                    let read = of.rows.len();
                    let kept = passkeys::without_models(&of.counts);
                    let people = i64::try_from(read).ok();
                    let t = passkeys::tables(&kept, &Names::new(), people);
                    row["counted"] = json!(true);
                    row["members"] = json!(of.members);
                    row["read"] = json!(read);
                    row["complete"] = json!(of.is_complete());
                    row["people"] = t["people"].clone();
                    let totals = ["total", "postQuantum", "classical"];
                    row["keys"] = key_totals(&t, &totals);
                }
                Err(why) => {
                    tracing::error!(
                        "{}passkey history: the population of passkey \
                         profile {} could not be read; the day's row is \
                         written without it: {why}",
                        tag(codes::STS_AUTHN_0522),
                        profile["name"]
                    );
                    row["why"] = json!("its population could not be read");
                }
            }
            out.push(row);
        }
        Some(out)
    }

    /// `pruneHistory()`: the days past `webauthn.passkeyHistoryDays`.
    fn prune(&self, now: i64) -> usize {
        let setting = "webauthn.passkeyHistoryDays";
        let days = self.shared.deps.settings.value_of(setting).as_int();
        let first = day_of(now - (days.max(1) - 1) * DAY_MS);
        let old = self.history.keys().into_iter().filter(|day| *day < first);
        old.filter(|day| self.history.delete(day)).count()
    }

    /// The daily job.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn job(self: &Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            JOB,
            "Passkey report recount",
            "Counts the realm's passkeys for Monitoring → Passkeys (#942): \
             by algorithm and lane, the people holding post-quantum only, \
             classical only or both, and which authenticator models hold \
             which algorithms. Reads only the people holding a passkey, a \
             page at a time; the changes made after it are added as they \
             are written.",
            "common/passkey_report.ts",
            Schedule::Every(Arc::new(|| DAY_MS as f64)),
        );
        job.scope = Scope::Realm;
        job.manual = true;
        job.timeout_s = Some(Arc::new(|| TIMEOUT_S));
        let me = self.clone();
        job.run = Some(Arc::new(move |ctx: RunContext| {
            let me = me.clone();
            Box::pin(async move {
                let shared = me.shared.clone();
                let work = move || me.recount(&ctx);
                shared.waiting(String::new(), work).await?
            })
        }));
        job
    }
}

fn selectors_of(profile: &Json) -> Vec<String> {
    let all = profile["selectGroups"].as_array().into_iter().flatten();
    all.filter_map(|one| one.as_str().map(str::to_string))
        .collect()
}

fn row_of(one: Person, facets: Facets) -> Json {
    passkeys::person(&one.username, &one.dn, facets)
}

fn keys_in(entry: Option<&Arc<StoredEntry>>) -> Vec<String> {
    let attributes = entry.map(|entry| entry.attributes.iter());
    let mut all = attributes.into_iter().flatten();
    let held = all.find(|(name, _)| name.eq_ignore_ascii_case(ATTRIBUTE));
    held.map(|(_, values)| values.to_vec()).unwrap_or_default()
}

impl Follower for Passkeys {
    /// `noteKeysChanged()`: what a write changed of the counts.
    // A hot path (every write of the directory), so it carries no span.
    fn wrote(&self, realm: &str, writes: &[EntryWrite]) {
        let (mut delta, mut names) = (Counts::new(), Names::new());
        for write in writes {
            let before = keys_in(write.before.as_ref());
            let after = keys_in(write.after.as_ref());
            if before == after {
                continue;
            }
            let now = facets_of(&after);
            add(&mut delta, &now.counts, 1);
            add(&mut delta, &facets_of(&before).counts, -1);
            add_names(&mut names, &now.names);
        }
        if delta.is_empty() {
            return;
        }
        let base = self.baseline.in_realm(realm).get(BASELINE_KEY);
        let epoch = base.map_or_else(String::new, |b| member(&b, "epoch"));
        let _one = self.noting.lock().unwrap_or_else(PoisonError::into_inner);
        let rows = self.changes.in_realm(realm);
        let held = rows
            .get(CHANGES_KEY)
            .filter(|row| member(row, "epoch") == epoch)
            .unwrap_or_else(|| json!({}));
        let mut counts = passkeys::counts_in(&held);
        let mut known = passkeys::names_in(&held);
        add(&mut counts, &delta, 1);
        add_names(&mut known, &names);
        rows.set(
            CHANGES_KEY,
            json!({ "epoch": epoch, "counts": counts, "names": known,
                    "notes": number(&held, "notes") + 1,
                    "lastAt": iso(Utc::now().timestamp_millis()) }),
        );
    }
}
