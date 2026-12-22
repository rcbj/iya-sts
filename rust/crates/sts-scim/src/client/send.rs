// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! One queued delivery, whole: `sendRow()`, `syncUser()` and `syncGroup()`.
//!
//! A row says WHICH entry changed and never how. What is sent is worked out
//! from the entry as it is when the row is delivered, so ten changes are one
//! request, and a row delivered twice says the same thing twice.

use std::sync::Arc;

use chrono::NaiveDateTime;
use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_directory::Entry;

use super::outbound::{
    owned_after, owned_of, unsendable, user, with_clears, GROUP_SCHEMA,
};
use super::pause::Pauses;
use super::provider::{
    Answer, Discovered, Found, Problem, Provider, Remembered, PATCH_OP,
};
use super::rules::{eq_filter, problems, retryable};
use super::scope::{group_name, uuid_of, Scope};
use super::{
    Audit, Channels, Client, ClientStore, Event, Failure, Host, Kept, Queue,
    Remote, Roster, Row, Secrets, Settings, What,
};
use crate::js;
use crate::realm_schema::RealmAttributes;
use crate::store::{Directory, GroupEntry};

const MOST_RETRY_AFTER_MS: f64 = 86_400_000.0;

/// What a delivery came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement {
    /// The service provider has what there is to have; with the status of
    /// the last answer that says so, or 200.
    Done(u16),
    NotDone {
        /// Whether trying again could help; if not, it is a dead letter.
        retry: bool,
        status: u16,
        code: ErrorCode,
        why: String,
        /// How long the service provider asked for.
        retry_after_ms: i64,
    },
}

/// Everything the client uses, for one realm.
pub struct Provisioner {
    pub directory: Arc<dyn Directory>,
    pub attributes: Arc<dyn RealmAttributes>,
    pub roster: Arc<dyn Roster>,
    pub store: Arc<dyn ClientStore>,
    pub queue: Arc<dyn Queue>,
    pub channels: Arc<dyn Channels>,
    pub secrets: Arc<dyn Secrets>,
    pub host: Arc<dyn Host>,
    pub audit: Arc<dyn Audit>,
    pub remembered: Remembered,
}

type Done = Result<u16, Problem>;

fn not_known(what: What) -> Problem {
    let why = match what {
        What::Group => {
            "whether the group confers one of this service's roles, or its \
             members administer the realm, could not be read; nothing is sent"
        }
        What::User => {
            "whether the person administers the realm could not be read; \
             nothing is sent"
        }
    };
    Problem {
        answer: Box::new(Answer {
            failure: Some(Failure::Local),
            why: why.to_string(),
            ..Answer::default()
        }),
        code: Some(codes::STS_SCIMC_0038),
        why: why.to_string(),
    }
}

// `codeFor()`.
fn code_for(answer: &Answer) -> ErrorCode {
    if let Some(code) = answer.code {
        return code;
    }
    match (answer.failure, answer.status) {
        (Some(Failure::Timeout), _) => codes::STS_SCIMC_0005,
        (Some(Failure::Network), _) => codes::STS_SCIMC_0006,
        (Some(Failure::Url), _) => codes::STS_SCIMC_0002,
        (Some(Failure::Build), _) => codes::STS_SCIMC_0004,
        (_, 401 | 403) => codes::STS_SCIMC_0009,
        (_, status @ 400..=499) if !retryable(status) => codes::STS_SCIMC_0007,
        _ => codes::STS_SCIMC_0008,
    }
}

// A `Retry-After`, as milliseconds from now: seconds, or an HTTP-date.
fn retry_after(header: &str, now: i64) -> i64 {
    if header.is_empty() {
        return 0;
    }
    let seconds = js::to_number(header);
    let wait = if seconds.is_finite() {
        seconds * 1000.0
    } else {
        let format = "%a, %d %b %Y %H:%M:%S GMT";
        let at = NaiveDateTime::parse_from_str(js::trim(header), format)
            .map(|t| t.and_utc().timestamp_millis());
        match at {
            Ok(at) => at.saturating_sub(now) as f64,
            Err(e) => {
                tracing::debug!("Caught in retry_after(): {e}");
                0.0
            }
        }
    };
    wait.clamp(0.0, MOST_RETRY_AFTER_MS) as i64
}

// The members a group has at the service provider.
fn members_of(current: &Answer) -> Vec<String> {
    let list = current.member("members").and_then(Value::as_array);
    list.into_iter()
        .flatten()
        .map(|one| js::or_empty(one.get("value")))
        .collect()
}

fn removal(id: &str) -> Value {
    let path = format!("members[{}]", eq_filter("value", id));
    json!({ "op": "remove", "path": path })
}

impl Provisioner {
    // A hot path: two borrows, once per entry.
    pub(super) fn scope(&self) -> Scope<'_> {
        Scope {
            directory: self.directory.as_ref(),
            roster: self.roster.as_ref(),
        }
    }

    /// The client's pause, for the queue to ask before a delivery.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pauses<'a>(&'a self, settings: &'a Settings) -> Pauses<'a> {
        Pauses {
            store: self.store.as_ref(),
            queue: self.queue.as_ref(),
            host: self.host.as_ref(),
            settings,
        }
    }

    // A hot path: borrows, once per delivery.
    pub(super) fn provider<'a>(
        &'a self,
        client: &'a Client,
        settings: &'a Settings,
    ) -> Provider<'a> {
        Provider {
            client,
            channels: self.channels.as_ref(),
            secrets: self.secrets.as_ref(),
            host: self.host.as_ref(),
            settings,
            remembered: &self.remembered,
        }
    }

    #[tracing::instrument(level = "debug", skip_all, fields(uuid = uuid))]
    pub(super) fn enqueue(
        &self,
        c: &Client,
        what: What,
        uuid: &str,
        name: &str,
    ) {
        self.queue.enqueue(Row {
            client: c.identifier.clone(),
            what,
            uuid: uuid.to_string(),
            name: name.to_string(),
        });
    }

    fn set_link(&self, row: &Row, link: Option<Remote>) {
        let (client, uuid) = (&row.client, &row.uuid);
        self.store.set_link(client, row.what, uuid, link);
    }

    /// `sendRow()`: delivers one row the caller has claimed.
    #[tracing::instrument(level = "debug", skip_all, fields(row = row.id()))]
    pub fn deliver(&self, row: &Row, settings: &Settings) -> Judgement {
        let refused = |code, why: String| Judgement::NotDone {
            retry: false,
            status: 0,
            code,
            why,
            retry_after_ms: 0,
        };
        let client = self.store.client(&row.client);
        let Some(c) = client.as_ref().filter(|c| c.enabled) else {
            let how = if client.is_some() { "disabled" } else { "gone" };
            let why = format!("SCIM client \"{}\" is {how}", row.client);
            return refused(codes::STS_SCIMC_0001, why);
        };
        let wrong = problems(c, settings.http_allowed);
        if let Some(first) = wrong.into_iter().next() {
            return refused(codes::STS_SCIMC_0002, first);
        }
        match self.sync(c, row, settings) {
            Ok(None) => Judgement::Done(200),
            Ok(Some(status)) => {
                self.pauses(settings).succeeded(row);
                Judgement::Done(status)
            }
            Err(problem) => self.failed(row, problem, settings),
        }
    }

    // `failure()`.
    fn failed(
        &self,
        row: &Row,
        problem: Problem,
        settings: &Settings,
    ) -> Judgement {
        let answer = &problem.answer;
        let status = answer.status;
        let network = answer.is_unanswered();
        let local = answer.failure == Some(Failure::Local);
        let header = answer.header("retry-after");
        let retry_after_ms = retry_after(header, self.host.now_ms());
        if network || status == 429 || status >= 500 {
            self.pauses(settings).struggled(row, retry_after_ms);
        }
        let why = [&problem.why, &answer.why]
            .into_iter()
            .find(|why| !why.is_empty());
        Judgement::NotDone {
            retry: network || local || retryable(status),
            status,
            code: problem.code.unwrap_or_else(|| code_for(answer)),
            why: why.map_or("it failed", String::as_str).to_string(),
            retry_after_ms,
        }
    }

    // `sendInRealm()`, past the definition: nothing where nothing was asked
    // of the service provider.
    fn sync(
        &self,
        c: &Client,
        row: &Row,
        settings: &Settings,
    ) -> Result<Option<u16>, Problem> {
        let scope = self.scope();
        let kept = scope.kept_out(c, row);
        let link = self.store.link(&c.identifier, row.what, &row.uuid);
        let role = match row.what {
            What::User => None,
            What::Group => {
                scope.role_of_row(&row.uuid, &row.name, link.as_ref())
            }
        };
        if role == Some(Kept::NotKnown) || kept == Some(Kept::NotKnown) {
            return Err(not_known(row.what));
        }
        self.note_kept(c, row, kept.as_ref());
        let there = link.as_ref().is_some_and(|l| !l.remote_id.is_empty());
        if (kept.is_some() || role.is_some()) && !there {
            if link.is_some() {
                self.set_link(row, None);
            }
            return Ok(None);
        }
        // One that names no resource there says nothing about one.
        let link = link.filter(|_| there);
        let provider = self.provider(c, settings);
        let found = provider.discovery(false);
        let unread = found.answer.as_ref().filter(|_| !found.ok);
        if let Some(answer) =
            unread.filter(|a| a.is_unanswered() || retryable(a.status))
        {
            provider.forget();
            return Err(Problem {
                answer: Box::new(answer.clone()),
                code: Some(code_for(answer)),
                why: found.why.clone(),
            });
        }
        let done = match row.what {
            What::User => self.sync_user(&provider, &found, row, link),
            What::Group if role.is_some() => {
                self.leave_role_group(&provider, &found, row, link)
            }
            What::Group => self.sync_group(&provider, &found, row, link),
        };
        done.map(Some)
    }

    // `noteKeptOut()`: said once, when it becomes so and when it ends.
    fn note_kept(&self, c: &Client, row: &Row, kept: Option<&Kept>) {
        let id = &c.identifier;
        let held = self.store.kept(id, row.what, &row.uuid);
        if held.as_ref().map(|(_, why)| why) == kept {
            return;
        }
        let before = held.map(|(name, _)| name).unwrap_or_default();
        let of = [&row.name, &before, &row.uuid];
        let name = of.into_iter().find(|n| !n.is_empty());
        let name = name.map_or("", String::as_str);
        let named = Row {
            name: name.to_string(),
            ..row.clone()
        };
        self.store.set_kept(&named, kept.cloned());
        let who = format!("{} {name}", row.what.as_str());
        let why = match kept {
            None => None,
            Some(Kept::Bootstrap(_)) => {
                Some("the realm's bootstrap administrator".to_string())
            }
            Some(Kept::ConsoleRole(roles)) => {
                Some(format!("holds the console role(s) {}", roles.join(", ")))
            }
            Some(Kept::RoleGroup(role)) => {
                Some(format!("its members hold the role {role}"))
            }
            Some(Kept::NotKnown) => Some(
                "whether they administer the realm could not be read"
                    .to_string(),
            ),
        };
        let event = match why {
            None => Event {
                action: "scim-client.kept-out",
                outcome: "success",
                code: None,
                target: id.clone(),
                summary: format!(
                    "{who} is no longer kept out of SCIM client {id}."
                ),
            },
            Some(why) => {
                tracing::info!(
                    "{}scim client \"{id}\": {} {} is kept out.",
                    tag(codes::STS_SCIMC_0037),
                    row.what.as_str(),
                    row.uuid
                );
                Event {
                    action: "scim-client.kept-out",
                    outcome: "refused",
                    code: Some(codes::STS_SCIMC_0037),
                    target: id.clone(),
                    summary: format!(
                        "{who} is kept out of SCIM client {id}: {why}."
                    ),
                }
            }
        };
        self.audit.happened(&event);
    }

    // `remoteOf()`.
    fn remote_of(
        &self,
        provider: &Provider<'_>,
        found: &Discovered,
        row: &Row,
        link: Option<&Remote>,
    ) -> Result<Found, Problem> {
        match link.filter(|l| !l.remote_id.is_empty()) {
            Some(link) => Ok(Found {
                id: link.remote_id.clone(),
                etag: link.etag.clone(),
                ..Found::default()
            }),
            None => provider.find_by(found, row.what, "externalId", &row.uuid),
        }
    }

    fn sync_user(
        &self,
        provider: &Provider<'_>,
        found: &Discovered,
        row: &Row,
        link: Option<Remote>,
    ) -> Done {
        let c = provider.client;
        let scope = self.scope();
        let entry = self.directory.person(&row.uuid);
        // Asked again, for the entry as it is now.
        let wanted = match entry.as_ref().map(|e| scope.sends(c, e)) {
            Some(Err(Kept::NotKnown)) => return Err(not_known(What::User)),
            Some(Ok(sent)) => sent,
            Some(Err(_)) | None => false,
        };
        match entry.as_ref().filter(|_| wanted) {
            Some(entry) => self.send_user(provider, found, row, link, entry),
            None => {
                self.withdraw_user(provider, found, row, link, entry.as_ref())
            }
        }
    }

    // Somebody who is not to be there: deactivated, or deleted.
    fn withdraw_user(
        &self,
        provider: &Provider<'_>,
        found: &Discovered,
        row: &Row,
        link: Option<Remote>,
        entry: Option<&Entry>,
    ) -> Done {
        let remote = self.remote_of(provider, found, row, link.as_ref())?;
        if remote.id.is_empty() {
            self.set_link(row, None);
            return Ok(200);
        }
        let path = found.path(What::User, &remote.id);
        let delete = provider.client.deprovision == "delete";
        let answer = if delete {
            provider.write(found, "DELETE", &path, None, &remote.etag)
        } else {
            provider.deactivate(found, &path, &remote.etag)
        };
        let gone = answer.status == 404;
        if !answer.ok && !gone {
            return Err(answer.into());
        }
        let after = (!delete && !gone).then(|| Remote {
            remote_id: remote.id,
            etag: answer.etag(),
            inactive: true,
            dn: entry.map_or(String::new(), |e| e.dn.clone()),
            name: row.name.clone(),
            ..link.unwrap_or_default()
        });
        self.set_link(row, after);
        Ok(answer.status)
    }

    fn send_user(
        &self,
        provider: &Provider<'_>,
        found: &Discovered,
        row: &Row,
        link: Option<Remote>,
        entry: &Entry,
    ) -> Done {
        let c = provider.client;
        let manager = |dn: &str| {
            let uuid = self.directory.id_of_dn(dn).to_lowercase();
            let link = self.store.link(&c.identifier, What::User, &uuid)?;
            Some(link.remote_id).filter(|id| !id.is_empty())
        };
        let name = self.directory.user_name_of(entry);
        let realm = self.attributes.as_ref();
        let uuid = uuid_of(entry);
        let mut body = user(entry, &name, &uuid, realm, found, manager);
        if let Some((code, why)) = unsendable(found, What::User, &mut body) {
            return Err(Problem {
                code: Some(code),
                why,
                ..Problem::default()
            });
        }
        let remote = self.remote_of(provider, found, row, link.as_ref())?;
        let link = link.unwrap_or_default();
        let mut owned = owned_of(&body);
        let mut result = None;
        if !remote.id.is_empty() {
            let path = found.path(What::User, &remote.id);
            let full = with_clears(&body, &link.owned, found);
            let put =
                provider.write(found, "PUT", &path, Some(&full), &remote.etag);
            if put.ok {
                owned = owned_after(&body, &link.owned, found);
                let there = Found {
                    id: remote.id.clone(),
                    etag: put.etag(),
                    ..Found::default()
                };
                result = Some((there, false));
            } else if put.status != 404 {
                return Err(put.into());
            }
        }
        let user_name = js::or_empty(body.get("userName"));
        let (there, created) = match result {
            Some(result) => result,
            None => {
                let named = ("userName", user_name.as_str());
                provider.create(found, What::User, &body, named)?
            }
        };
        let active = body.get("active") != Some(&json!(false));
        self.set_link(
            row,
            Some(Remote {
                remote_id: there.id,
                etag: there.etag,
                inactive: !active,
                dn: entry.dn.clone(),
                name: user_name,
                owned,
                members: Vec::new(),
            }),
        );
        // Their groups could not name them until now.
        if (created || (link.inactive && active)) && c.group_mode != "none" {
            for (dn, _) in self.directory.groups_of(&entry.dn) {
                self.enqueue_group(c, &dn);
            }
        }
        Ok(200)
    }

    fn sync_group(
        &self,
        provider: &Provider<'_>,
        found: &Discovered,
        row: &Row,
        link: Option<Remote>,
    ) -> Done {
        let c = provider.client;
        let scope = self.scope();
        let group = self.directory.group(&row.uuid);
        let asked = group.as_ref().map(|g| scope.sends_group(c, g));
        let (wanted, doubt) = asked.unwrap_or((false, false));
        if doubt {
            return Err(not_known(What::Group));
        }
        let remote = self.remote_of(provider, found, row, link.as_ref())?;
        let Some(group) = group.filter(|_| wanted) else {
            if !remote.id.is_empty() {
                let path = found.path(What::Group, &remote.id);
                let gone =
                    provider.write(found, "DELETE", &path, None, &remote.etag);
                if !gone.ok && gone.status != 404 {
                    return Err(gone.into());
                }
            }
            self.set_link(row, None);
            return Ok(200);
        };
        let mut body = self.group_body(c, row, &group)?;
        if let Some((code, why)) = unsendable(found, What::Group, &mut body) {
            return Err(Problem {
                code: Some(code),
                why,
                ..Problem::default()
            });
        }
        let mut result = None;
        if !remote.id.is_empty() {
            let path = found.path(What::Group, &remote.id);
            let etag = &remote.etag;
            let answer = if found.patch {
                patch_group(provider, found, &path, &body, etag)
            } else {
                provider.write(found, "PUT", &path, Some(&body), etag)
            };
            if answer.ok {
                result = Some(Found {
                    id: remote.id.clone(),
                    etag: answer.etag(),
                    ..Found::default()
                });
            } else if answer.status != 404 {
                return Err(answer.into());
            }
        }
        let name = js::or_empty(body.get("displayName"));
        let there = match result {
            Some(there) => there,
            None => {
                let named = ("displayName", name.as_str());
                provider.create(found, What::Group, &body, named)?.0
            }
        };
        self.set_link(
            row,
            Some(Remote {
                remote_id: there.id,
                etag: there.etag,
                dn: group.entry.dn,
                name,
                ..Remote::default()
            }),
        );
        Ok(200)
    }

    // The Group a group is sent as: the people of it the service provider
    // has. One it does not have yet is queued, and brings the group back.
    fn group_body(
        &self,
        c: &Client,
        row: &Row,
        group: &GroupEntry,
    ) -> Result<Value, Problem> {
        let (people, doubt) = self.scope().members(c, group);
        if doubt {
            return Err(not_known(What::Group));
        }
        let mut members: Vec<Value> = Vec::new();
        for person in &people {
            let uuid = uuid_of(person);
            if uuid.is_empty() {
                continue;
            }
            let link = self.store.link(&c.identifier, What::User, &uuid);
            match link.filter(|l| !l.remote_id.is_empty() && !l.inactive) {
                Some(link) => members
                    .push(json!({ "value": link.remote_id, "type": "User" })),
                None => {
                    let name = self.directory.user_name_of(person);
                    self.enqueue(c, What::User, &uuid, &name);
                }
            }
        }
        let name = group_name(group);
        let name = if name.is_empty() {
            &group.entry.dn
        } else {
            &name
        };
        Ok(json!({
            "schemas": [GROUP_SCHEMA],
            "displayName": name,
            "externalId": row.uuid,
            "members": members,
        }))
    }

    // `leaveRoleGroup()`: a group that came to confer a role. The people
    // this service put in it there are taken out, and it is forgotten; the
    // group itself is the service provider's now.
    fn leave_role_group(
        &self,
        provider: &Provider<'_>,
        found: &Discovered,
        row: &Row,
        link: Option<Remote>,
    ) -> Done {
        let link = link.filter(|l| !l.remote_id.is_empty() && found.patch);
        if let Some(link) = link {
            let path = found.path(What::Group, &link.remote_id);
            let answer = self.withdraw_members(provider, found, &path, &link);
            let settled = [403, 404, 405, 501].contains(&answer.status);
            if !answer.ok && !settled {
                return Err(answer.into());
            }
        }
        self.set_link(row, None);
        Ok(200)
    }

    // `patchShare()` with a share of nobody.
    fn withdraw_members(
        &self,
        provider: &Provider<'_>,
        found: &Discovered,
        path: &str,
        link: &Remote,
    ) -> Answer {
        let current = read_group(provider, path);
        if !current.ok {
            return current;
        }
        let client = &provider.client.identifier;
        let linked = self.store.links(client, What::User);
        let ours = |id: &String| {
            link.members.contains(id)
                || linked.iter().any(|(_, one)| one.remote_id == *id)
        };
        let operations: Vec<Value> = members_of(&current)
            .iter()
            .filter(|id| !id.is_empty() && ours(id))
            .map(|id| removal(id))
            .collect();
        patch(provider, found, path, operations, current, &link.etag)
    }

    // `enqueueGroupByDn()`: by the group, or by what is remembered of one
    // that is gone.
    #[tracing::instrument(level = "debug", skip(self, c))]
    pub(super) fn enqueue_group(&self, c: &Client, dn: &str) {
        let group = self.directory.group(dn);
        let known = group.map(|g| (uuid_of(&g.entry), group_name(&g)));
        let known = known.filter(|(uuid, _)| !uuid.is_empty()).or_else(|| {
            let links = self.store.links(&c.identifier, What::Group);
            links
                .into_iter()
                .find(|(_, link)| self.directory.same_dn(&link.dn, dn))
                .map(|(uuid, link)| (uuid, link.name))
        });
        if let Some((uuid, name)) = known {
            self.enqueue(c, What::Group, &uuid, &name);
        }
    }
}

fn read_group(provider: &Provider<'_>, path: &str) -> Answer {
    let wanted = js::encode_uri_component("members,displayName");
    let path = format!("{path}?attributes={wanted}");
    provider.request("GET", &path, None, None)
}

// The operations, over the version they were worked out from; none is that
// the group is as it should be.
fn patch(
    provider: &Provider<'_>,
    found: &Discovered,
    path: &str,
    operations: Vec<Value>,
    current: Answer,
    etag: &str,
) -> Answer {
    if operations.is_empty() {
        return current;
    }
    let body = json!({ "schemas": [PATCH_OP], "Operations": operations });
    let now = current.etag();
    let etag = if now.is_empty() { etag } else { &now };
    provider.write(found, "PATCH", path, Some(&body), etag)
}

// `patchGroup()`.
fn patch_group(
    provider: &Provider<'_>,
    found: &Discovered,
    path: &str,
    body: &Value,
    etag: &str,
) -> Answer {
    let current = read_group(provider, path);
    if !current.ok {
        return current;
    }
    let have = members_of(&current);
    let listed = body.get("members").and_then(Value::as_array);
    let want: Vec<String> = listed
        .into_iter()
        .flatten()
        .map(|one| js::or_empty(one.get("value")))
        .collect();
    let mut operations: Vec<Value> = Vec::new();
    let name = body.get("displayName");
    let read = current.json.as_ref().is_some_and(js::truthy);
    if read && current.member("displayName") != name {
        operations.push(json!({
            "op": "replace", "path": "displayName", "value": name,
        }));
    }
    let adding: Vec<Value> = want
        .iter()
        .filter(|id| !have.contains(id))
        .map(|id| json!({ "value": id }))
        .collect();
    if !adding.is_empty() {
        operations.push(json!({
            "op": "add", "path": "members", "value": adding,
        }));
    }
    let leaving = have
        .iter()
        .filter(|id| !id.is_empty() && !want.contains(id))
        .map(|id| removal(id));
    operations.extend(leaving);
    patch(provider, found, path, operations, current, etag)
}
