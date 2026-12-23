// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CAEP TOKEN-CLAIMS-CHANGE: what a token already issued says is not what
//! it would say now (`claimsAutoEmit()`, `claimsFanOut()`,
//! `announceClaimsReshaped()` and the directory's `noteMembershipChange()`
//! and `noteRoleChange()`).
//!
//! **THE DIRECTORY IS LISTENED TO, AND NO DOOR IS ASKED TO SAY IT.** A
//! person's entry, a group's members, a role's and a federation partner's
//! release list are entries, so whichever door wrote one is heard. What is
//! no entry says it itself: the claim sets and the settings that shape a
//! claim ([`Change::Reshaped`](crate::account_events::Change)).
//!
//! **ONE STEP IS ONE EVENT ABOUT A PERSON.** Adding somebody to a group
//! writes the group and their own `memberOf`; a role may come with it. The
//! groups and roles of a step are worked out together, over the entries as
//! they are once it is kept.
//!
//! An event is sent about those alone who hold something live that carries
//! the claims, and is not worked out where no stream takes the type.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use indexmap::{IndexMap, IndexSet};
use serde_json::json;
use sts_core::realm::{self, Realm};
use sts_credentials::js::{string_or, Object};
use sts_directory::{Directory as Tree, EntryExt as _};
use sts_ldap::service_dn::normalize_dn;
use sts_mgmt_api::identity_verifications::LevelChange;
use sts_registers::claim_rows::SETS;
use sts_ssf::caep::{
    claims_change_for, AttributeClaim, ClaimFacts, ClaimSource, ClaimsMoved,
    EntryFacts,
};
use sts_ssf::events::CAEP_PREFIX;
use sts_ssf::register::{Reasons, StoreError};
use sts_ssf::subjects::application_subject;
use sts_store::live_directory::EntryWrite;
use tokio::runtime::Handle;

use super::here::Here;
use super::observe::{field_of, Bearer, Emitted, Raising, Written};
use super::{Json, Ssf};
use crate::account_events::Reshaped;
use crate::claim_sets::Resolver;

/// What a configuration changed, and for whom.
pub(super) enum Shape {
    /// The claims named, in the artifacts of these sets.
    Names {
        sets: Vec<String>,
        names: Vec<String>,
    },
    /// What an application is released, `None` where nothing limits it.
    Release {
        application: String,
        was: Option<BTreeSet<String>>,
        now: Option<BTreeSet<String>>,
    },
    /// The roles of applications, in the tokens they hold themselves.
    Roles(HashSet<String>),
}

/// One announcement to everybody it reaches.
pub(super) struct FanOut {
    pub shape: Shape,
    pub protocol: &'static str,
    pub why: String,
}

/// The claim sets of a token's record, as its kind names them.
const SET_ACCESS: &str = "access_token";
const SET_ID: &str = "id_token";

const TO_A_PERSON: &str = "How information about you is put into tokens \
                           changed, and tokens already issued to you carry \
                           the old form.";
const TO_AN_APPLICATION: &str = "Claims in an access token already issued to \
                                 this application changed.";

impl From<Reshaped> for FanOut {
    fn from(of: Reshaped) -> FanOut {
        FanOut {
            shape: Shape::Names {
                sets: of.sets,
                names: of.names,
            },
            protocol: "Claim configuration",
            why: of.why,
        }
    }
}

impl Shape {
    fn reaches(&self, token: &Json, own: bool) -> bool {
        let is = |name: &str, value: &str| token[name] == value;
        match self {
            Shape::Names { sets, .. } => sets.iter().any(|set| is("kind", set)),
            Shape::Release { application, .. } => {
                let issued = is("kind", SET_ACCESS) || is("kind", SET_ID);
                let theirs = is("client_id", application)
                    || token["audience"]
                        .as_str()
                        .unwrap_or("")
                        .split_whitespace()
                        .any(|one| one == application);
                issued && theirs
            }
            Shape::Roles(names) => {
                let client = token["client_id"].as_str().unwrap_or("");
                own && is("kind", SET_ACCESS)
                    && names.contains(&client.to_lowercase())
            }
        }
    }

    // The names of the claims that moved in the artifact of one holder.
    fn names(
        &self,
        resolver: &Resolver,
        role_claim: &str,
        set: &str,
        username: &str,
    ) -> Vec<String> {
        match self {
            Shape::Names { names, .. } => names.clone(),
            Shape::Roles(_) => vec![role_claim.to_string()],
            Shape::Release { was, now, .. } => {
                // Everything the set would say of them unlimited, and what
                // either list names.
                let context =
                    json!({ "username": username, "subject": username });
                let said = resolver.jwt_claims(set, &context, now_ms());
                let said = said.keys().cloned();
                let lists = was.iter().chain(now).flatten().cloned();
                let all: IndexSet<String> = said.chain(lists).collect();
                let released = |list: &Option<BTreeSet<String>>, name: &str| {
                    list.as_ref().is_none_or(|list| list.contains(name))
                };
                all.into_iter()
                    .filter(|name| released(was, name) != released(now, name))
                    .collect()
            }
        }
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The claims a person's token would carry now.
struct Facts<'a>(&'a Resolver);

impl ClaimFacts for Facts<'_> {
    fn rows_in_realm(&self) -> Vec<ClaimSource> {
        let rows = self.0.rows().into_iter();
        rows.map(|row| ClaimSource {
            attribute: row.ldap.to_lowercase(),
            path: row.claim,
        })
        .collect()
    }

    // `attributeClaimRows()`: each once, whichever sets have it.
    fn attribute_claims(&self) -> Vec<AttributeClaim> {
        let mut out: Vec<AttributeClaim> = Vec::new();
        for claim in SETS.iter().flat_map(|set| self.0.sets.typed(set.id)) {
            let text = |name: &str| string_or(claim.get(name), "");
            let row = AttributeClaim {
                attribute: text("attribute"),
                name: text("name"),
                multi: claim["multi"] == json!(true),
            };
            let had = out.iter().any(|one| {
                one.name == row.name && one.attribute == row.attribute
            });
            if !row.attribute.is_empty() && !had {
                out.push(row);
            }
        }
        out
    }

    fn entry(&self, attributes: &Object) -> EntryFacts {
        let text = |concept: &str, field: &str| {
            let value = field_of(concept, field, attributes)?;
            Some(string_or(Some(&value), ""))
        };
        let groups = field_of("DirectoryEntry", "memberOf", attributes);
        let groups = groups.as_ref().and_then(Json::as_array);
        EntryFacts {
            member_of: groups
                .into_iter()
                .flatten()
                .map(|one| string_or(Some(one), ""))
                .collect(),
            email: text("User", "email"),
            mail_verified: text("PersonRecord", "mailVerified")
                .unwrap_or_default(),
        }
    }

    fn groups_of(&self, username: &str) -> Option<(String, Vec<String>)> {
        self.0.groups_held(username)
    }

    fn roles_of(&self, username: &str) -> Option<Vec<String>> {
        self.0.roles_held(username)
    }
}

/// The groups and roles one step wrote.
pub(super) struct Members(Vec<EntryWrite>);

/// Who is affected by them.
#[derive(Default)]
struct Affected {
    /// By name, and whether their groups and their roles moved.
    people: IndexMap<String, (bool, bool)>,
    /// The applications of a role, by role.
    applications: Vec<(String, HashSet<String>)>,
}

fn values(entry: Option<&sts_directory::Entry>, name: &str) -> Vec<String> {
    let held = entry.map(|e| e.values(name)).unwrap_or_default().iter();
    held.map(|one| one.trim().to_lowercase())
        .filter(|one| !one.is_empty())
        .collect()
}

// The values on one side and not on the other; all of both for `every`.
fn between(was: Vec<String>, now: Vec<String>, every: bool) -> Vec<String> {
    let (from, to): (HashSet<_>, HashSet<_>) =
        (was.iter().cloned().collect(), now.iter().cloned().collect());
    let left = was.into_iter().filter(|one| every || !to.contains(one));
    let came = now.into_iter().filter(|one| every || !from.contains(one));
    let all: IndexSet<String> = left.chain(came).collect();
    all.into_iter().collect()
}

impl Members {
    /// The step's, where it wrote any.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn among(writes: &[EntryWrite], base: &str) -> Option<Arc<Members>> {
        let base = base.to_lowercase();
        let under =
            |ou: &str, key: &str| key.ends_with(&format!(",ou={ou},{base}"));
        let lists = |one: &EntryWrite| {
            let sides = [&one.before, &one.after].into_iter().flatten();
            sides.into_iter().any(|entry| {
                ["member", "uniquemember", "memberuid"]
                    .iter()
                    .any(|name| !entry.values(name).is_empty())
            })
        };
        let held: Vec<EntryWrite> = writes
            .iter()
            .filter(|one| {
                under("roles", &one.key)
                    || under("groups", &one.key)
                    || (!under("users", &one.key) && lists(one))
            })
            .cloned()
            .collect();
        (!held.is_empty()).then(|| Arc::new(Members(held)))
    }

    // Each as it was and as it is: a rename is the entry gone and the same
    // one under another name.
    fn paired(&self) -> Vec<(EntryWrite, bool)> {
        let id = |one: &EntryWrite| {
            let entry = one.after.as_ref().or(one.before.as_ref());
            entry.map(|e| e.entry_uuid()).unwrap_or_default()
        };
        let mut left = self.0.clone();
        let mut out = Vec::new();
        while !left.is_empty() {
            let mut one = left.remove(0);
            let whole = one.before.is_some() && one.after.is_some();
            let mine = id(&one);
            let other = left.iter().position(|other| {
                !whole
                    && !mine.is_empty()
                    && id(other) == mine
                    && other.before.is_some() == one.after.is_some()
                    && other.after.is_some() == one.before.is_some()
            });
            let renamed = other.is_some();
            if let Some(at) = other {
                let other = left.remove(at);
                one.before = one.before.or(other.before);
                one.after = one.after.or(other.after);
            }
            out.push((one, renamed));
        }
        out
    }

    fn affected(&self, tree: &Tree, r: usize) -> Affected {
        let base = tree.realms()[r].base.to_lowercase();
        let users = normalize_dn(Some(&format!("ou=users,{base}")));
        let roles = format!(",ou=roles,{base}");
        let mut out = Affected::default();
        let person = |key: &str| {
            let entry = tree.get(r, key)?;
            tree.is_person_dn(r, &entry.dn)
                .then(|| Tree::person_name_of(entry))
        };
        let members = |entry: Option<&sts_directory::Entry>| {
            let mut out: Vec<String> = Vec::new();
            for name in ["member", "uniquemember"] {
                let held = values(entry, name).into_iter();
                out.extend(held.map(|dn| normalize_dn(Some(&dn))));
            }
            let named = values(entry, "memberuid").into_iter();
            out.extend(named.map(|uid| format!("uid={uid},{users}")));
            out
        };
        for (one, renamed) in self.paired() {
            let (was, now) = (one.before.as_deref(), one.after.as_deref());
            if one.key.ends_with(&roles) {
                let every = renamed || was.is_none() || now.is_none();
                let moved =
                    |name| between(values(was, name), values(now, name), every);
                let mut held: Vec<String> = moved("rolememberuser")
                    .iter()
                    .filter_map(|name| {
                        let entry = tree.locate(r, name)?;
                        person(&normalize_dn(Some(&entry.dn)))
                    })
                    .collect();
                for name in moved("rolemembergroup") {
                    for group in tree.in_container(r, "groups") {
                        if values(Some(group), "cn").contains(&name) {
                            let all = members(Some(group));
                            held.extend(all.iter().filter_map(|m| person(m)));
                        }
                    }
                }
                for name in held {
                    out.people.entry(name).or_default().1 = true;
                }
                let applications = moved("rolememberapplication");
                if !applications.is_empty() {
                    let named = now.or(was).and_then(|e| e.first("cn"));
                    out.applications.push((
                        named.unwrap_or(&one.key).to_string(),
                        applications.into_iter().collect(),
                    ));
                }
                continue;
            }
            let moved = between(members(was), members(now), renamed);
            let names: HashSet<String> = [values(was, "cn"), values(now, "cn")]
                .concat()
                .into_iter()
                .collect();
            // Under the name it had or has.
            let conferred = !moved.is_empty()
                && tree.in_container(r, "roles").into_iter().any(|role| {
                    values(Some(role), "rolemembergroup")
                        .iter()
                        .any(|one| names.contains(one))
                });
            for name in moved.iter().filter_map(|key| person(key)) {
                let row = out.people.entry(name).or_default();
                row.0 = true;
                row.1 |= conferred;
            }
        }
        out
    }
}

/// The release lists a step changed (`announceReleaseChange()`).
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn releases(
    ssf: &Ssf,
    realm: &Realm,
    writes: &[EntryWrite],
) -> Vec<FanOut> {
    let base = ssf.shared.deps.registry.base_dn_of(realm).to_lowercase();
    let under = format!(",ou=federations,{base}");
    let policy = |entry: Option<&sts_directory::Entry>| {
        let entry = entry?;
        let on = entry.first("fedenabled").is_some_and(|v| {
            let on = v.trim().to_uppercase();
            ["TRUE", "YES", "1", "ON"].contains(&on.as_str())
        });
        let application = entry.first("fedapplication").unwrap_or("").trim();
        let names: BTreeSet<String> = entry
            .values("fedrelease")
            .iter()
            .map(|one| one.trim().to_string())
            .filter(|one| !one.is_empty())
            .collect();
        let limits = entry.first("fedrole") == Some("identity-provider")
            && on
            && !application.is_empty()
            && !names.is_empty();
        limits.then(|| (application.to_string(), names))
    };
    let mut out = Vec::new();
    for one in writes.iter().filter(|one| one.key.ends_with(&under)) {
        let (was, now) =
            (policy(one.before.as_deref()), policy(one.after.as_deref()));
        let entry = one.after.as_deref().or(one.before.as_deref());
        let id = entry
            .and_then(|e| e.first("fedid").or(e.first("cn")))
            .unwrap_or("");
        let of = |side: &Option<(String, BTreeSet<String>)>, name: &str| {
            let held = side.as_ref().filter(|(app, _)| app == name);
            held.map(|(_, names)| names.clone())
        };
        let named: IndexSet<&String> =
            was.iter().chain(&now).map(|(app, _)| app).collect();
        for application in named {
            let (was, now) = (of(&was, application), of(&now, application));
            if was == now {
                continue;
            }
            out.push(FanOut {
                protocol: "Federation",
                why: format!(
                    "The release list of federation relationship \"{id}\" \
                     for \"{application}\" changed"
                ),
                shape: Shape::Release {
                    application: application.clone(),
                    was,
                    now,
                },
            });
        }
    }
    out
}

impl Here {
    // Whether anybody would be told: the cheapest question, asked first.
    fn tells_claims(&self) -> Result<bool, StoreError> {
        let uri = format!("{CAEP_PREFIX}token-claims-change");
        Ok(self.acts_on("claims") && !self.takers_of(&uri)?.is_empty())
    }

    /// `claimsAutoEmit()` of a person's own entry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn entry_claims(
        &self,
        rt: &Handle,
        written: &Written,
    ) -> Result<Emitted, StoreError> {
        if written.before.is_none()
            || written.after.is_none()
            || !self.tells_claims()?
        {
            return Ok(Emitted::default());
        }
        let before = super::observe::attributes(written.before.as_deref());
        let mut after = super::observe::attributes(written.after.as_deref());
        if written.with_groups {
            // The back links of groups the same step wrote, which is told
            // about those.
            match before.get("memberof") {
                Some(held) => after.insert("memberof".into(), held.clone()),
                None => after.remove("memberof"),
            };
        }
        let moved = ClaimsMoved::Entry {
            before: &before,
            after: &after,
        };
        let holds = || self.holders().contains(&written.username);
        self.person_claims(rt, &written.username, &moved, holds)
    }

    /// The people whose groups or roles a step moved, and the applications
    /// whose own tokens carry a role that did.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn member_claims(
        &self,
        rt: &Handle,
        of: &Members,
    ) -> Result<Emitted, StoreError> {
        let mut all = Emitted::default();
        if !self.tells_claims()? {
            return Ok(all);
        }
        let affected = self.shared.registers.dir.with(|tree| {
            let id = realm::current_id();
            crate::admin_api::LiveDir::realm_index(tree, &id)
                .map(|r| of.affected(tree, r))
        });
        let Some(affected) = affected else {
            return Ok(all);
        };
        // Once for the step: a group may gain thousands.
        let holders = if affected.people.is_empty() {
            HashSet::new()
        } else {
            self.holders()
        };
        for (name, (groups, roles)) in &affected.people {
            let moved = if *groups {
                ClaimsMoved::Membership {
                    roles_moved: *roles,
                }
            } else {
                ClaimsMoved::Roles
            };
            all.add(
                self.person_claims(rt, name, &moved, || {
                    holders.contains(name)
                })?,
            );
        }
        for (role, applications) in affected.applications {
            all.add(self.reshaped(
                rt,
                &FanOut {
                    protocol: "Directory",
                    why: format!(
                        "The role \"{role}\" changed which applications \
                         hold it"
                    ),
                    shape: Shape::Roles(applications),
                },
            )?);
        }
        Ok(all)
    }

    fn person_claims(
        &self,
        rt: &Handle,
        username: &str,
        moved: &ClaimsMoved<'_>,
        holds: impl FnOnce() -> bool,
    ) -> Result<Emitted, StoreError> {
        // A step over many people holding nothing reads no groups.
        let entry = matches!(moved, ClaimsMoved::Entry { .. });
        let held = if entry { None } else { Some(holds()) };
        if username.is_empty() || held == Some(false) {
            return Ok(Emitted::default());
        }
        let claims = self.shared.deps.issuing.ask(|resolver| {
            claims_change_for(self.world(), &Facts(resolver), username, moved)
        });
        let Some(claims) = claims else {
            return Ok(Emitted::default());
        };
        if held.is_none() && !self.holders().contains(username) {
            return Ok(Emitted::default());
        }
        let which: Vec<&str> = claims.keys().map(String::as_str).collect();
        let which = which.join(", ");
        self.claims_event(
            rt,
            "Directory",
            Some(self.person(username)),
            json!(claims),
            format!(
                "The directory entry of {username} changed {which}, which \
                 tokens already issued carry."
            ),
            "Information about you in tokens already issued changed.",
        )
    }

    /// `emitClaimsChange()` of a person's identity verifications, where they
    /// hold a live token.
    #[tracing::instrument(level = "debug", skip(self, rt, claims))]
    pub fn verified_claims(
        &self,
        rt: &Handle,
        username: &str,
        claims: &Json,
    ) -> Result<Emitted, StoreError> {
        if !self.tells_claims()? || !self.holders().contains(username) {
            return Ok(Emitted::default());
        }
        self.claims_event(
            rt,
            "Identity assurance",
            Some(self.person(username)),
            json!({ "verified_claims": claims }),
            format!(
                "The identity verifications recorded for this person changed \
                 ({username}: verified_claims)"
            ),
            "The verified information about you that tokens already issued \
             may carry changed.",
        )
    }

    /// `emitIdentityAssuranceChange()`: the assurance held of a person's
    /// identity, which is the person's and no session's.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub fn assurance(
        &self,
        rt: &Handle,
        username: &str,
        level: &LevelChange,
    ) -> Result<Emitted, StoreError> {
        // The act of the `acr` change, which is of the same type.
        if !self.acts_on("reauthenticated") {
            tracing::info!(
                "caep: an assurance-level-change about {username} was NOT \
                 emitted: caep.enabled, caep.autoEmit or caep.autoEmitTypes \
                 excludes it."
            );
            return Ok(Emitted::default());
        }
        let mut values = json!({ "namespace": level.namespace,
                                 "current_level": level.current });
        if !level.previous.is_empty() {
            values["previous_level"] = json!(level.previous);
        }
        if !level.direction.is_empty() {
            values["change_direction"] = json!(level.direction);
        }
        let was = match level.previous.as_str() {
            "" => "an unknown level",
            was => was,
        };
        self.protocol_event(
            rt,
            Raising {
                protocol: "Identity assurance",
                uri: format!("{CAEP_PREFIX}assurance-level-change"),
                subject: Some(self.person(username)),
                values,
                why: Reasons {
                    initiating_entity: "admin".into(),
                    admin: format!(
                        "The identity assurance of {username} went from \
                         {was} to {} ({}).",
                        level.current, level.namespace
                    ),
                    user: "The assurance this service holds about your \
                           identity changed."
                        .into(),
                    ..Reasons::default()
                },
            },
        )
    }

    /// `announceClaimsReshaped()`: everybody who holds a live artifact the
    /// configuration shaped, each with what theirs would say now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reshaped(
        &self,
        rt: &Handle,
        of: &FanOut,
    ) -> Result<Emitted, StoreError> {
        let mut all = Emitted::default();
        if !self.tells_claims()? {
            return Ok(all);
        }
        let role_claim = match self.text("roles.claimName") {
            name if name.is_empty() => "roles".to_string(),
            name => name,
        };
        let bearers = self.bearers(&|token, own| of.shape.reaches(token, own));
        for (who, token) in bearers {
            let username = match &who {
                Bearer::Person(name) => name.as_str(),
                Bearer::Application(_) => "",
            };
            let text = |name: &str| string_or(token.get(name), "");
            let set = text("kind");
            let claims = self.shared.deps.issuing.ask(|resolver| {
                let names =
                    of.shape.names(resolver, &role_claim, &set, username);
                if names.is_empty() {
                    return Object::new();
                }
                let context = json!({
                    "username": username, "subject": username,
                    "sub": text("sub"), "client_id": text("client_id"),
                    "audience": text("audience"),
                });
                let mut now = resolver.jwt_claims(&set, &context, now_ms());
                names
                    .into_iter()
                    .map(|name| {
                        let value = now.remove(&name).unwrap_or(Json::Null);
                        (name, value)
                    })
                    .collect()
            });
            if claims.is_empty() {
                continue;
            }
            let which: Vec<&str> = claims.keys().map(String::as_str).collect();
            let which = which.join(", ");
            let (subject, admin, user) = match &who {
                Bearer::Person(name) => (
                    Some(self.person(name)),
                    format!("{} ({name}: {which})", of.why),
                    TO_A_PERSON,
                ),
                Bearer::Application(id) => (
                    application_subject(id, ""),
                    format!(
                        "{} (the application {id}'s own token: {which})",
                        of.why
                    ),
                    TO_AN_APPLICATION,
                ),
            };
            let claims = json!(claims);
            all.add(self.claims_event(
                rt,
                of.protocol,
                subject,
                claims,
                admin,
                user,
            )?);
        }
        Ok(all)
    }

    fn claims_event(
        &self,
        rt: &Handle,
        protocol: &str,
        subject: Option<Json>,
        claims: Json,
        admin: String,
        user: &str,
    ) -> Result<Emitted, StoreError> {
        self.protocol_event(
            rt,
            Raising {
                protocol,
                uri: format!("{CAEP_PREFIX}token-claims-change"),
                subject,
                values: json!({ "claims": claims }),
                why: Reasons {
                    initiating_entity: "admin".into(),
                    admin,
                    user: user.into(),
                    ..Reasons::default()
                },
            },
        )
    }

    /// `holdsLiveIssuance()`: the people who hold a live token.
    // The assertions of SAML are recorded nowhere in this runtime.
    fn holders(&self) -> HashSet<String> {
        let live = self.live_tokens();
        live.into_iter()
            .filter(|token| {
                token["grant"] != "client_credentials"
                    && [SET_ACCESS, SET_ID, "refresh_token"]
                        .iter()
                        .any(|kind| token["kind"] == *kind)
            })
            .map(|token| string_or(token.get("username"), ""))
            .collect()
    }
}
