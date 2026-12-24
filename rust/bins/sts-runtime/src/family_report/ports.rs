// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who a caller of the reports is, what they hold now, and what the runs of
//! the jobs are done with. Every answer is this service's own registers', as
//! they are when it is asked.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::{json, Value as Json};
use sts_core::realm;
use sts_core::settings::Settings;
use sts_core::windows::{SharedWindows, RATE_LIMIT_SCOPE};
use sts_directory::entry::EntryExt as _;
use sts_directory::{Directory, Entry};
use sts_mail::channel::SendRequest;
use sts_mgmt_api::acts::{ActCounter, ProcessCounter};
use sts_mgmt_api::router::KeySource;
use sts_registers::port::RosterRoles as _;
use sts_registers::role_permissions::RolePermissions;
use sts_registers::roles::Who;
use sts_report::api::{ApiPorts, OwnerAsked};
use sts_report::jobs::Reports;
use sts_report::properties::GROUP_PAGE;
use sts_report::query::Plan;
use sts_report::rights::RightsPorts;
use sts_report::rows::Rows;
use sts_report::runs::{Control, Group, Halt, Ports, Sent};
use sts_store::key_sets::KeySet;
use sts_store::persistence::Persistence;
use sts_store::windows::StoreWindows;
use tokio::runtime::Handle;

use super::sources;
use crate::account_events::Holder;
use crate::admin_api::LiveDir;
use crate::family::Shared;

const SURFACE: &str = "report";

/// The realm's keys, and the nonce of a proof.
pub(super) struct Keys {
    pub persistence: Arc<Persistence>,
    pub dpop: Arc<sts_oauth::dpop_stores::DpopStores>,
}

impl KeySource for Keys {
    fn key_set(&self, realm_id: &str) -> Option<KeySet> {
        let id = match realm_id {
            realm::DEFAULT_ID => "",
            other => other,
        };
        self.persistence.key_sets().and_then(|sets| sets.open(id))
    }
    fn issue_nonce(&self) -> String {
        self.dpop.issue_nonce().unwrap_or_else(|e| {
            tracing::error!("report-api: no DPoP nonce could be drawn: {e}");
            String::new()
        })
    }
}

/// What the reports read of this service.
pub(super) struct Here {
    pub(super) shared: Arc<Shared>,
    permissions: Arc<RolePermissions>,
    counted: ProcessCounter,
    windows: StoreWindows,
    /// The reports themselves, which one source lists.
    reports: OnceLock<Weak<Reports>>,
    /// The passkeys' days, which another lists.
    pub(super) passkeys: OnceLock<Arc<super::passkeys::Passkeys>>,
}

/// `ldap.directoryIsWindowed()`: whether the people are a window over a
/// database, where nobody asks for everybody.
// A hot path: no span.
pub(super) fn is_windowed(settings: &Settings) -> bool {
    let chosen = settings.value_of("ldap.workerDirectory");
    settings.value_of("persistence.mode").as_str() == "postgres"
        && ["postgres-lru", "auto"].contains(&chosen.as_str())
}

fn shown_name<'a>(entry: &'a Entry, username: &'a str) -> &'a str {
    let first = |name| entry.first(name).filter(|value| !value.is_empty());
    first("displayname").or(first("cn")).unwrap_or(username)
}

fn group_of(entry: &Entry) -> Group {
    let first = |name| entry.first(name).unwrap_or("").to_string();
    Group {
        dn: entry.dn.clone(),
        name: match first("cn") {
            none if none.is_empty() => entry.dn.clone(),
            name => name,
        },
        mail: first("mail"),
    }
}

impl Here {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn new(
        shared: Arc<Shared>,
        counted: ProcessCounter,
        windows: StoreWindows,
    ) -> Here {
        let deps = &shared.deps;
        let permissions = shared.registers.permissions_in(
            &deps.mode,
            &deps.registry,
            deps.audit.clone(),
        );
        Here {
            shared,
            permissions,
            counted,
            windows,
            reports: OnceLock::new(),
            passkeys: OnceLock::new(),
        }
    }

    /// Names the reports whose jobs are a source, once they are made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn reads_jobs_of(&self, reports: &Arc<Reports>) {
        if self.reports.set(Arc::downgrade(reports)).is_err() {
            tracing::warn!("report: the reports were given twice");
        }
    }

    /// Names the passkey report whose days are a source.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn reads_history_of(&self, of: Arc<super::passkeys::Passkeys>) {
        if self.passkeys.set(of).is_err() {
            tracing::warn!("report: the passkey report was given twice");
        }
    }

    // A hot path, an accessor: no span.
    pub(super) fn reports(&self) -> Option<Arc<Reports>> {
        self.reports.get()?.upgrade()
    }

    // The directory, and a realm of it by its id: '' is the ambient one.
    fn tree<T>(
        &self,
        realm_id: &str,
        f: impl FnOnce(&Directory, usize, &str) -> T,
    ) -> Option<T> {
        let id = match realm_id {
            "" => realm::current_id(),
            named => named.to_string(),
        };
        self.shared.door.dir().with(|tree| {
            let r = LiveDir::realm_index(tree, &id)?;
            Some(f(tree, r, &id))
        })
    }

    // The window in the store every process shares; `None` where there is
    // none, or it could not be asked.
    fn shared_window(&self, key: &str, window_ms: i64) -> Option<(i64, i64)> {
        if !self.windows.shares() {
            return None;
        }
        let asked = self.windows.count(RATE_LIMIT_SCOPE, key, window_ms);
        match Handle::current().block_on(asked) {
            Ok(one) => Some((one.count, one.remaining_ms)),
            Err(e) => {
                tracing::warn!(
                    "report-api: the shared count of a caller's requests \
                     could not be asked, so this process's own decides: {e}"
                );
                None
            }
        }
    }
}

impl RightsPorts for Here {
    fn effective_roles(&self, claims: &Json, carried: &[String]) -> Json {
        self.permissions.effective_roles(claims, carried)
    }

    fn held_roles(
        &self,
        realm_id: &str,
        application: bool,
        name: &str,
    ) -> Vec<String> {
        let id = match realm_id {
            "" => realm::current_id(),
            named => named.to_string(),
        };
        // A realm that is not defined holds nobody a role.
        let Some(realm) = self.shared.deps.registry.get(&id) else {
            return Vec::new();
        };
        realm::run_sync(realm, || {
            let registers = &self.shared.registers;
            let who = Who::subject(application, name, true);
            let mut held = registers.roles.roles_of(&who);
            if !application {
                let roster = registers.roster.roles_of(name, &id);
                // Nobody on the roster yet lets everybody in at the
                // console, and is a role held by nobody.
                let is_open = roster["open"] == json!(true);
                for (word, role) in
                    [("read", "ADMIN_READ"), ("write", "ADMIN_WRITE")]
                {
                    let is_held = roster[word] == json!(true) && !is_open;
                    if is_held && !held.iter().any(|one| one == role) {
                        held.push(role.to_string());
                    }
                }
            }
            held
        })
    }

    fn name_for_subject(&self, realm_id: &str, subject: &str) -> String {
        self.tree(realm_id, |tree, _, id| tree.name_for_subject(id, subject))
            .unwrap_or_default()
    }

    fn realm_exists(&self, realm_id: &str) -> bool {
        self.shared.deps.registry.get(realm_id).is_some()
    }

    fn group_exists(&self, dn: &str) -> bool {
        !Ports::groups(self, &[dn.to_string()]).is_empty()
    }

    fn check(&self, question: &Json) -> Result<(), String> {
        let answer = self.shared.access.check(question);
        if answer.allowed {
            Ok(())
        } else {
            Err(answer.why.to_string())
        }
    }
}

impl Ports for Here {
    fn record(&self, row: &Json) {
        self.shared.deps.audit.audit(row);
    }

    fn read(
        &self,
        plan: &Plan,
        rows: &mut Rows<'_>,
        control: &Control<'_>,
    ) -> Result<(), Halt> {
        sources::read(self, plan, rows, control)
    }

    fn realm_name(&self) -> String {
        realm::current().name.clone()
    }

    fn prefix(&self) -> String {
        self.shared.deps.registry.prefix_of(&realm::current())
    }

    fn owner_disabled(&self, realm_id: &str, username: &str) -> bool {
        self.tree(realm_id, |tree, r, _| {
            tree.existing_user_entry(r, username).is_some_and(|entry| {
                let since = entry.first("pwdaccountlockedtime");
                since.is_some_and(|since| !since.is_empty())
            })
        })
        .unwrap_or(false)
    }

    fn groups(&self, dns: &[String]) -> Vec<Group> {
        self.tree("", |tree, r, _| {
            let found = dns.iter().filter_map(|dn| tree.get(r, dn));
            found
                .filter(|e| {
                    !tree.group_rule(r, &e.dn, &e.attributes).is_empty()
                })
                .map(group_of)
                .collect()
        })
        .unwrap_or_default()
    }

    fn send(&self, id: &str, request: &Json) -> Sent {
        // An owner's own realm, where their entry and their address are.
        let Some(theirs) = self.shared.deps.registry.get(id) else {
            return Sent::No(format!("there is no realm {id}"));
        };
        let mail = &self.shared.deps.mail.mail;
        let done = realm::run_sync(theirs, || {
            mail.send(&SendRequest::from_json(request))
        });
        if done.ok {
            return Sent::Yes;
        }
        match done.error {
            Some(why)
                if why.contains("no mail transport")
                    || why.contains("publicBaseUrl") =>
            {
                Sent::NotSetUp
            }
            Some(why) => Sent::No(why),
            None => Sent::No(
                done.refused
                    .first()
                    .map_or_else(String::new, |one| one.why.clone()),
            ),
        }
    }
}

impl ApiPorts for Here {
    fn name_for_subject(&self, sub: &str) -> String {
        RightsPorts::name_for_subject(self, "", sub)
    }

    fn subject_is_gone(&self, sub: &str) -> bool {
        sub.trim().to_lowercase().starts_with("urn:uuid:")
            && ApiPorts::name_for_subject(self, sub).is_empty()
    }

    fn session_id_of(&self, jti: &str) -> String {
        let register = &self.shared.deps.oauth.tokens.register;
        let row = register.get(&realm::current_id(), jti);
        row.and_then(|row| row["sessionId"].as_str().map(str::to_string))
            .unwrap_or_default()
    }

    fn session_ended(&self, sid: &str) -> bool {
        let sessions = self.shared.deps.sessions.as_ref();
        !sts_oauth::token_endpoint::GrantSessions::ended(sessions, sid)
            .is_empty()
    }

    fn revoked(&self, jti: &str) -> bool {
        self.shared.deps.oauth.tokens.register.is_revoked(jti)
    }

    fn disabled(&self, name: &str) -> bool {
        self.shared.deps.credentials.account_disabled(name)
    }

    fn client_method(&self, client: &str) -> String {
        let clients = &self.shared.registers.clients;
        clients.client_config_of(client)["token_endpoint_auth_method"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    fn declares(&self, client: &str, scope: &str) -> bool {
        self.shared.declares(client, scope)
    }

    fn over_budget(
        &self,
        what: &str,
        subject: &str,
        most: i64,
        window_s: i64,
    ) -> Option<i64> {
        let key = format!("{what}|id|{}", subject.to_lowercase());
        let now = chrono::Utc::now().timestamp();
        // Counted here as well, so a store that goes away starts nobody
        // afresh.
        let (count, until) = self.counted.count(&key, window_s, now);
        let (count, wait) = self
            .shared_window(&key, window_s * 1000)
            .map_or((count, until - now), |(count, left)| {
                (count, (left + 999) / 1000)
            });
        (count > most).then_some(wait.max(1))
    }

    fn text(&self, key: &str, params: &[(&str, &str)]) -> String {
        let catalogs = &self.shared.deps.oauth.catalogs;
        catalogs.translator(&[], "en").text(key, params)
    }

    fn owner_names(&self, owners: &[OwnerAsked]) -> Vec<String> {
        let named = |one: &OwnerAsked| {
            self.tree(&one.realm, |tree, r, id| {
                let username = tree.name_for_subject(id, &one.subject);
                let entry = tree.existing_user_entry(r, &username);
                let shown = entry.map(|e| shown_name(e, &username).to_string());
                shown.unwrap_or(username)
            })
        };
        owners
            .iter()
            .map(|one| named(one).unwrap_or_default())
            .collect()
    }

    fn subject_for_name(&self, name: &str) -> String {
        self.tree("", |tree, _, id| tree.subject_for_name(id, name))
            .unwrap_or_default()
    }

    fn group_search(&self, q: &str, page: i64) -> Json {
        let needle = q.trim().to_lowercase();
        let mut found = Vec::new();
        sources::each_group(self, |entry| {
            let one = group_of(entry);
            let (name, dn) = (one.name.to_lowercase(), one.dn.to_lowercase());
            if name.contains(&needle) || dn.contains(&needle) {
                found.push((name, one));
            }
            true
        });
        found.sort_by(|a, b| a.0.cmp(&b.0));
        let pages = found.len().div_ceil(GROUP_PAGE).max(1);
        let at = usize::try_from(page).unwrap_or(1).clamp(1, pages);
        let shown: Vec<Json> = found
            .iter()
            .skip((at - 1) * GROUP_PAGE)
            .take(GROUP_PAGE)
            .map(|(_, one)| {
                json!({ "dn": one.dn, "name": one.name, "mail": one.mail })
            })
            .collect();
        json!({ "q": needle, "page": at, "pages": pages, "per": GROUP_PAGE,
                "total": found.len(), "groups": shown })
    }

    fn signals(&self, about: Option<(&str, &str)>) -> Json {
        let signals = &self.shared.deps.signals;
        let Some((username, sub)) = about else {
            return signals.inbox_about(SURFACE, None);
        };
        let mail = self.tree("", |tree, r, _| {
            let entry = tree.existing_user_entry(r, username)?;
            entry.first("mail").map(str::to_string)
        });
        let mail = mail.flatten().unwrap_or_default();
        let person = Holder {
            username,
            sub,
            mail: &mail,
        };
        signals.inbox_about(SURFACE, Some(&person))
    }

    fn announcements(&self, since: i64) -> Json {
        let deps = &self.shared.deps;
        crate::admin_api::announcements_for(
            &deps.announcements,
            &deps.settings,
            SURFACE,
            since,
        )
    }

    // The photos themselves (#719) are not ported, so there is no path.
    fn photo(&self, _name: &str) -> String {
        String::new()
    }
}
