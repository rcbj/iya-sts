// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY REACH WHAT (`report/rights.ts`), asked of the access-control
//! policy and decided nowhere here. A caller is the roles its subject holds
//! NOW, less any whose permission the token does not carry; every
//! definition and job is a question of its own, with the row's owner as the
//! question's owner; and a source for report administrators is asked twice,
//! of the catalog's mark and of the policy.
//!
//! Nothing here is remembered: the live directory and the live policy are
//! asked at each read, run and download.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_registers::js::string;
use sts_registers::ownership::dn_key;

use crate::catalog::Catalog;
use crate::refusal::Refusal;

/// The two report roles, in the order the API names them.
pub const REPORT_ROLES: [&str; 2] = ["REPORT_USE", "REPORT_ADMIN"];
/// The two report scopes.
pub const REPORT_SCOPES: [&str; 2] = ["report:use", "report:admin"];
/// The scope a read takes as well (#2168).
pub const READ_SCOPE: &str = "report:read";

/// What the rights are asked of. A port that cannot answer holds nobody a
/// role and permits nothing.
pub trait RightsPorts: Send + Sync {
    /// `rolePermissions.effectiveRoles()` in the ambient realm.
    fn effective_roles(&self, claims: &Json, carried: &[String]) -> Json;
    /// Every role a subject holds now in a realm.
    fn held_roles(
        &self,
        realm: &str,
        application: bool,
        name: &str,
    ) -> Vec<String>;
    /// The username a subject has in a realm, or ''.
    fn name_for_subject(&self, realm: &str, subject: &str) -> String;
    /// Whether a realm is defined.
    fn realm_exists(&self, realm: &str) -> bool;
    /// Whether a DN is a group of the ambient realm.
    fn group_exists(&self, dn: &str) -> bool;
    /// The access gate: `Err` with why it refused.
    fn check(&self, question: &Json) -> Result<(), String>;
}

/// Who is calling, as every decision sees them (`ReportCaller`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Caller {
    /// The token's `sub`.
    pub subject: String,
    /// The person's username; a client's id for an application.
    pub username: String,
    pub application: bool,
    /// Held ∩ carried, the built-in roles with them.
    pub roles: Vec<String>,
    pub scope: String,
    pub client_id: String,
    /// The default realm's id for a service administrator reaching another
    /// realm (#1038), '' otherwise.
    pub realm: String,
}

/// What a decision is about: a definition, a job or an ad hoc query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Object {
    pub kind: &'static str,
    pub owner: String,
    pub groups: Vec<String>,
}

impl Object {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn definition(row: &Json) -> Object {
        Object {
            kind: "definition",
            owner: row["owner"].as_str().unwrap_or("").into(),
            groups: groups_of(Some(row)),
        }
    }

    /// A job, with the definition it ran if it ran one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job(job: &Json, definition: Option<&Json>) -> Object {
        Object {
            kind: "job",
            owner: job["owner"].as_str().unwrap_or("").into(),
            groups: groups_of(definition),
        }
    }
}

fn groups_of(row: Option<&Json>) -> Vec<String> {
    let groups = row.and_then(|row| row["groups"].as_array());
    groups.into_iter().flatten().map(string).collect()
}

/// A client's own subject without its prefix (`clientIdOf()`).
#[tracing::instrument(level = "debug")]
pub fn client_id_of(subject: &str) -> &str {
    subject.strip_prefix("urn:sts:client:").unwrap_or(subject)
}

/// The rights of the reports.
#[derive(Clone)]
pub struct Rights {
    ports: Arc<dyn RightsPorts>,
}

impl Rights {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(ports: Arc<dyn RightsPorts>) -> Rights {
        Rights { ports }
    }

    /// `callerOf()`: the caller a verified token is.
    ///
    /// # Errors
    /// A report scope that no role its subject holds now authorizes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn caller_of(
        &self,
        claims: &Json,
        carried: &[String],
    ) -> Result<Caller, Refusal> {
        let now = self.ports.effective_roles(claims, carried);
        let list = |key: &str| -> Vec<String> {
            let all = now[key].as_array().into_iter().flatten();
            all.map(string).collect()
        };
        let mut withdrawn = list("withdrawn");
        withdrawn.retain(|one| {
            REPORT_SCOPES.contains(&one.as_str()) || one == READ_SCOPE
        });
        if !withdrawn.is_empty() {
            let said = format!(
                "This token carries {}, and no role its subject holds now \
                 authorizes it: {}. REPORT_USE and REPORT_ADMIN are held \
                 through the groups report-users and report-admins, as a \
                 member, or by an application as a member.",
                withdrawn.join(" and "),
                now["why"].as_str().unwrap_or("")
            );
            let code = codes::STS_REPORT_0018;
            return Err(Refusal::new(code, "forbidden", said).logged());
        }
        let says = |key: &str| claims[key].as_str().unwrap_or("").to_string();
        let first = |a: String, b: String| if a.is_empty() { b } else { a };
        let subject = says("sub");
        let application = now["subject"]["kind"] == "application";
        let username = if application {
            let own = first(subject.clone(), says("client_id"));
            client_id_of(&own).to_string()
        } else {
            let named = says("username");
            if named.is_empty() {
                self.username(&subject)
            } else {
                named
            }
        };
        Ok(Caller {
            subject,
            username,
            application,
            roles: list("roles"),
            scope: carried.join(" "),
            client_id: says("client_id"),
            realm: String::new(),
        })
    }

    /// The username a subject has in this realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn username(&self, subject: &str) -> String {
        self.ports.name_for_subject(&realm::current_id(), subject)
    }

    /// A subject's username in the realm a row says its owner lives in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn name_in(&self, named: &str, subject: &str) -> String {
        let lives = self.owner_realm(named);
        self.ports.name_for_subject(&lives, subject)
    }

    /// `inOwnerRealm()`: the realm a row's owner lives in, the ambient one
    /// where it names none, itself or one that is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owner_realm(&self, named: &str) -> String {
        if !named.is_empty() && self.ports.realm_exists(named) {
            named.to_string()
        } else {
            realm::current_id()
        }
    }

    /// `serviceAdministrator()`: Admin Read or Admin Write on the DEFAULT
    /// realm's roster, now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn service_administrator(&self, username: &str) -> bool {
        let name = username.trim();
        let held = || self.ports.held_roles(realm::DEFAULT_ID, false, name);
        !name.is_empty()
            && held()
                .iter()
                .any(|r| r == "ADMIN_READ" || r == "ADMIN_WRITE")
    }

    /// `groupExists()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn group_exists(&self, dn: &str) -> bool {
        self.ports.group_exists(dn)
    }

    // ONE QUESTION TO THE GATE, `object` none for the API itself.
    fn decide(
        &self,
        who: &Caller,
        action: &str,
        object: Option<(&Object, &[String], &[String])>,
    ) -> Result<(), String> {
        let row = object.map(|(object, sources, admin)| {
            let groups = object.groups.iter().map(|dn| dn_key(dn));
            let groups: Vec<String> =
                groups.filter(|one| !one.is_empty()).collect();
            // The person's groups are read by USERNAME in this realm, so a
            // caller of another realm names nobody here.
            let ours = !who.application && who.realm.is_empty();
            json!({
                "kind": object.kind, "owner": object.owner, "groups": groups,
                "person": if ours { who.username.as_str() } else { "" },
                "sources": sources, "adminSources": admin,
            })
        });
        self.ports.check(&json!({
            "resource": "report-api", "action": action,
            "owner": object.map_or("", |(object, ..)| object.owner.as_str()),
            "requiredRoles": REPORT_ROLES,
            "reportObject": row,
            "subject": {
                "name": who.subject, "label": who.username,
                "kind": if who.application { "application" } else { "user" },
                "authenticated": true, "roles": who.roles, "effective": true,
                "sessionId": null,
            },
            "context": { "object": object.map_or("api", |(o, ..)| o.kind) },
        }))
    }

    fn allowed(&self, who: &Caller, action: &str, object: &Object) -> bool {
        self.decide(who, action, Some((object, &[], &[]))).is_ok()
    }

    /// `mayReach()`: whether the caller may use the API at all.
    ///
    /// # Errors
    /// Why the policy refused.
    #[tracing::instrument(level = "debug", skip(self, who))]
    pub fn may_reach(&self, who: &Caller, method: &str) -> Result<(), String> {
        let read = method.eq_ignore_ascii_case("GET");
        self.decide(who, if read { "read" } else { "write" }, None)
    }

    /// `isAdmin()`: a PERSON holding REPORT_ADMIN.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn is_admin(who: &Caller) -> bool {
        !who.application && who.roles.iter().any(|one| one == "REPORT_ADMIN")
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn can_see(&self, who: &Caller, definition: &Json) -> bool {
        self.allowed(who, "read", &Object::definition(definition))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn can_run(&self, who: &Caller, definition: &Json) -> bool {
        self.allowed(who, "run", &Object::definition(definition))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn can_edit(&self, who: &Caller, definition: &Json) -> bool {
        self.allowed(who, "write", &Object::definition(definition))
    }

    /// Whether the caller may see everything about a job, and stop it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn can_edit_job(&self, who: &Caller, job: &Json) -> bool {
        self.allowed(who, "write", &Object::job(job, None))
    }

    /// `canSeeJob()`: its owner, a report administrator, or — through the
    /// definition it ran — a member of a group that is shared with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn can_see_job(
        &self,
        who: &Caller,
        job: &Json,
        definition: Option<&Json>,
    ) -> bool {
        self.allowed(who, "read", &Object::job(job, definition))
    }

    /// `sourceRefusal()` (#2126): whether a report over a source may be
    /// saved (`write`), run (`run`) or downloaded (`read`). `object` is none
    /// for an ad hoc query, which has no owner.
    ///
    /// # Errors
    /// The source is for report administrators, or the policy refused it.
    #[tracing::instrument(level = "debug", skip(self, who, object))]
    pub fn source_allowed(
        &self,
        who: &Caller,
        action: &str,
        object: Option<&Object>,
        source: &str,
    ) -> Result<(), Refusal> {
        let refused = || {
            Refusal::new(
                codes::STS_REPORT_0061,
                "forbidden",
                format!(
                    "The source {source} is for report administrators: a \
                     report over it needs REPORT_ADMIN."
                ),
            )
        };
        let admin = Catalog::every().admin_only(source);
        if admin && !who.roles.iter().any(|one| one == "REPORT_ADMIN") {
            return Err(refused());
        }
        let named = |there: bool| -> Vec<String> {
            let there = there && !source.is_empty();
            there.then(|| source.to_string()).into_iter().collect()
        };
        let query = Object {
            kind: "query",
            ..Object::default()
        };
        let object = object.unwrap_or(&query);
        self.decide(who, action, Some((object, &named(true), &named(admin))))
            .map_err(|_| refused())
    }

    /// `ownerMayRun()`: whether a definition's owner may still run it, by
    /// the roles they hold now; their username.
    ///
    /// # Errors
    /// The owner is gone, holds no report role, or may not read the source.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn owner_may_run(&self, definition: &Json) -> Result<String, Refusal> {
        let refused = || {
            Refusal::new(
                codes::STS_REPORT_0028,
                "forbidden",
                "The owner can no longer run reports.",
            )
        };
        let says = |key: &str| definition[key].as_str().unwrap_or("");
        let (owner, home) = (says("owner"), says("ownerRealm"));
        let application = definition["ownerKind"] == "application";
        let here = realm::current_id();
        let crossing = !home.is_empty() && home != here;
        // A realm that is gone holds nobody: Node reads such an owner here,
        // where the crossing below refuses it all the same.
        let lives = if crossing { home } else { here.as_str() };
        let name = if application {
            client_id_of(owner).to_string()
        } else {
            self.ports.name_for_subject(lives, owner)
        };
        // An owner of another realm is a service administrator who defined
        // this here, and only while they are still one (#1038).
        let crosses = || {
            !application
                && home == realm::DEFAULT_ID
                && self.service_administrator(&name)
        };
        if name.is_empty() || (crossing && !crosses()) {
            return Err(refused());
        }
        let who = Caller {
            subject: owner.to_string(),
            roles: self.ports.held_roles(lives, application, &name),
            username: name,
            application,
            realm: if crossing { home.into() } else { String::new() },
            ..Caller::default()
        };
        if !self.can_run(&who, definition) {
            return Err(refused());
        }
        let source = definition["document"]["source"].as_str().unwrap_or("");
        let object = Object::definition(definition);
        self.source_allowed(&who, "run", Some(&object), source)
            .map_err(|why| Refusal {
                description: format!(
                    "The owner does not hold REPORT_ADMIN, which a report \
                     over {source} needs."
                ),
                ..why
            })?;
        Ok(who.username)
    }
}
