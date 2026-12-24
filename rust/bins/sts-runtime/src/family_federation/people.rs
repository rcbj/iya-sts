// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PEOPLE OF A PARTNER: a link given and taken away
//! (`writeFederationLink()`), what follows one that went
//! (`FederationLinks.linksRemoved()`), and the one place where somebody new
//! is let in through a relationship ([`Alone`]).
//!
//! **WHICHEVER DOOR TAKES A LINK AWAY** — this family, SCIM, LDAP, an
//! operation of the management API — the sessions its partner signed the
//! person in to end, because it is the directory that says so
//! ([`WriteObserver`]) and no door has to remember.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::time::now_ms_f64;
use sts_core::{realm, unit};
use sts_directory::{Directory, Entry, EntryExt};
use sts_federation::links::{self, Link};
use sts_federation::person;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_oauth::consent::ConsentRegister;
use sts_registers::js;
use sts_store::live_directory::{EntryWrite, WriteObserver};
use sts_store::persistence::Persistence;
use tokio::runtime::Handle;

use super::ports::{entry_of, record_of, relationship, relationships_in};
use super::{Federation, Turns};
use crate::admin_api::LiveDir;
use crate::family::Shared;

const CLAIM: &str = "federation.people";
// How long whoever has it may take, where it never says that it is done.
// Another waits for it as long at the most: it is free by then, so whoever
// gives up earlier refuses somebody because a node was slow.
const CLAIM_MS: f64 = 15_000.0;
const PATIENCE: Duration = Duration::from_millis(CLAIM_MS as u64 + 1_000);
const AGAIN: Duration = Duration::from_millis(40);
// How much of the claim's time may go to what the other nodes committed.
const READ_WITHIN: Duration = Duration::from_secs(10);

/// A link as it was left: whose it is, whether anything was written, and
/// every link they have now.
pub(super) struct Relinked {
    pub username: String,
    pub changed: bool,
    pub links: Vec<String>,
}

/// WHOEVER HOLDS THIS IS THE ONLY ONE, AT ANY NODE, WHO LETS SOMEBODY NEW IN
/// THROUGH ONE RELATIONSHIP. How many people it has made, and who carries a
/// link, are read and then written over: two at once would each read the
/// count the other is about to change. It has seen what every other node
/// stored, and is given back once what was written under it is stored too.
///
/// The registers' turn is taken before it, never after: a holder that waited
/// for the turn would wait for whoever has the turn and waits for this.
pub(crate) struct Alone {
    claims: Arc<dyn Claims>,
    persistence: Arc<Persistence>,
    rt: Handle,
    /// `None` where the operation gives it back.
    handle: Option<Json>,
}

impl Drop for Alone {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        self.rt.block_on(async {
            if let Err(e) = self.persistence.settle_writes().await {
                // It is owed to the store still, and the answer waits for it.
                tracing::warn!("directory: a person is not stored yet: {e}");
            }
            self.claims.release(&handle).await;
        });
    }
}

/// Why a claim was not had.
pub(crate) enum NotAlone {
    /// Somebody else has it still.
    Held,
    /// Whether anybody has it could not be found out, already logged.
    Unknown(String),
}

impl std::fmt::Display for NotAlone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NotAlone::Held => "another node is still busy",
            NotAlone::Unknown(why) => why,
        })
    }
}

/// What a claim is taken with, and `refresh`, which brings the caller's copy
/// of the directory up to what the other nodes stored.
pub(crate) struct Claiming<'a> {
    pub claims: &'a Arc<dyn Claims>,
    pub persistence: &'a Arc<Persistence>,
    pub refresh: &'a dyn Fn(),
    /// The longest it waits for whoever has it.
    pub patience: Duration,
}

/// [`alone`] over the families' own copy of the directory.
#[tracing::instrument(level = "debug", skip(shared, rt))]
fn alone_in(
    shared: &Shared,
    rt: &Handle,
    scope: &str,
    id: &str,
) -> Result<Alone, NotAlone> {
    let with = Claiming {
        claims: &shared.deps.claims,
        persistence: &shared.deps.persistence,
        refresh: &|| shared.door.refresh(),
        patience: PATIENCE,
    };
    alone(&with, rt, scope, id)
}

/// Takes `id` of a claim's scope, or says why it could not be had.
#[tracing::instrument(level = "debug", skip(with, rt))]
pub(crate) fn alone(
    with: &Claiming<'_>,
    rt: &Handle,
    scope: &str,
    id: &str,
) -> Result<Alone, NotAlone> {
    let (claims, persistence) = (with.claims, with.persistence);
    let here = realm::current_id();
    let patience = persistence.may_wait(unit::time()).min(with.patience);
    let until = Instant::now() + patience;
    let claim = rt.block_on(async {
        loop {
            match claims.claim(scope, id, &here, CLAIM_MS).await {
                Ok(claim) => return Ok(claim),
                Err(ClaimRefused::Store(why)) => {
                    // An answer carries what this says, and not what the
                    // store did.
                    tracing::error!(
                        "{}directory: whether another node is writing \
                         somebody could not be asked: {why}",
                        tag(codes::STS_CLUSTER_0013)
                    );
                    let why = "the store could not be asked".to_string();
                    return Err(NotAlone::Unknown(why));
                }
                Err(ClaimRefused::Held) if Instant::now() >= until => {
                    return Err(NotAlone::Held);
                }
                Err(ClaimRefused::Held) => tokio::time::sleep(AGAIN).await,
            }
        }
    })?;
    let mut mine = Alone {
        claims: claims.clone(),
        persistence: persistence.clone(),
        rt: rt.clone(),
        handle: Some(claim.handle.clone()),
    };
    // It has to be stored too while the claim is this operation's.
    let time = unit::time().at_most(READ_WITHIN);
    rt.block_on(persistence.caught_up(time))
        .map_err(|behind| NotAlone::Unknown(behind.to_string()))?;
    (with.refresh)();
    if unit::inside() {
        // What is written is stored when the operation is, or never.
        mine.handle = None;
        let (held, handle, on) =
            (claims.clone(), claim.handle.clone(), rt.clone());
        unit::after_commit(move || {
            let _in = on.enter();
            unit::background("the claim of who is written", async move {
                held.release(&handle).await
            });
        });
        let (claims, handle) = (claims.clone(), claim.handle);
        unit::compensate(move || async move {
            claims.release(&handle).await;
            Ok(())
        });
    }
    Ok(mine)
}

impl Federation {
    /// [`Alone`] in one relationship, or why it could not be had.
    #[tracing::instrument(level = "debug", skip(self, rt))]
    pub(super) fn alone(&self, rt: &Handle, id: &str) -> Result<Alone, String> {
        alone_in(&self.shared, rt, CLAIM, id).map_err(|no| no.to_string())
    }

    /// `writeFederationLink()`: the value given to a person, or taken away.
    #[tracing::instrument(level = "debug", skip(self, turns, value))]
    pub(super) fn relink(
        &self,
        turns: Turns,
        username: &str,
        value: &str,
        add: bool,
    ) -> Result<Relinked, (ErrorCode, String)> {
        let now = ConsentRegister::generalized_time(now_ms_f64());
        let not_written = |why: String| (codes::STS_FED_0109, why);
        turns.act(
            &self.shared,
            |dir| {
                let mut tree =
                    dir.tree.lock().unwrap_or_else(PoisonError::into_inner);
                let r = LiveDir::realm_index(&tree, &realm::current_id())
                    .ok_or_else(|| {
                        not_written("the realm has no directory".to_string())
                    })?;
                let found = tree
                    .locate(r, username)
                    .filter(|one| tree.is_person_dn(r, &one.dn));
                let Some(mut entry) = found.cloned() else {
                    return Err((
                        codes::STS_FED_0104,
                        format!(
                            "There is no person called \"{username}\" in \
                             this realm's directory."
                        ),
                    ));
                };
                if add {
                    let others = tree.people_linked(r, value);
                    let others: Vec<String> = others
                        .into_iter()
                        .filter(|one| !one.dn.eq_ignore_ascii_case(&entry.dn))
                        .map(Directory::person_name_of)
                        .collect();
                    if !others.is_empty() {
                        return Err((
                            codes::STS_FED_0107,
                            format!(
                                "That link is already carried by {}. A \
                                 partner's subject names one person here; \
                                 unlink it there first.",
                                others.join(", ")
                            ),
                        ));
                    }
                }
                let changed = person::relink(&mut entry, value, add, &now)?;
                if changed {
                    let all: Vec<_> =
                        entry.attributes.clone().into_iter().collect();
                    let origin = entry.origin.as_deref();
                    tree.put_entry(r, &entry.dn, &all, origin, None)
                        .map_err(|e| not_written(e.message))?;
                    if let Some(at) = entry.created_at.as_deref() {
                        tree.restamp_created(r, &entry.dn, at);
                    }
                }
                Ok(Relinked {
                    username: Directory::person_name_of(&entry),
                    changed,
                    links: entry.values("federationlink").to_vec(),
                })
            },
            || {
                not_written(
                    "The directory never held still. Try again.".to_string(),
                )
            },
        )
    }

    /// `federationLinkAction()`: `POST /admin-api/users/federation-link` and
    /// `federation-unlink`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn link_act(
        &self,
        rt: &Handle,
        asked: &Asked<'_>,
    ) -> Result<Json, (ErrorCode, Vec<String>)> {
        let add = asked.action == "federation-link";
        let said = |name: &str| js::or_empty(asked.body.get(name));
        let who = [said("user"), said("username")];
        let who = who
            .iter()
            .find(|w| !w.is_empty())
            .map_or("", |w| js::trim(w));
        let no = |(code, why): (ErrorCode, String)| (code, vec![why]);
        if who.is_empty() {
            let why = "Name the person in `user`.".to_string();
            return Err(no((codes::STS_FED_0104, why)));
        }
        let value = if !add && !said("link").is_empty() {
            said("link")
        } else {
            let get = |id: &str| relationship(&self.shared, id);
            links::resolve_request(asked.body, &get).map_err(no)?.value
        };
        let link = links::parse(&value);
        // Who carries it is asked, and answered for, at every node.
        let alone = match &link {
            Some(link) if add => {
                Some(self.alone(rt, &link.relationship).map_err(|why| {
                    no((
                        codes::STS_FED_0109,
                        format!("Who carries that link is not known: {why}."),
                    ))
                })?)
            }
            _ => None,
        };
        let done = self.relink(Turns::Held, who, &value, add).map_err(no)?;
        drop(alone);
        let (relationship, issuer, subject) = match link {
            Some(l) => (l.relationship, l.issuer, l.subject),
            None => Default::default(),
        };
        let person = &done.username;
        let (did, action) = match add {
            true => ("linked to", "federation.link.add"),
            false => ("unlinked from", "federation.link.remove"),
        };
        let already = if done.changed { "" } else { "; it already was" };
        let actor = asked.caller.map_or("", |c| c.name.as_str());
        self.shared.deps.audit.audit(&json!({
            "category": "admin", "action": action, "actor": actor,
            "target": person, "outcome": "success",
            "summary": format!(
                "{person} was {did} the subject {subject} of {issuer} \
                 through {relationship} (api){already}"
            ),
            "detail": {
                "username": person, "via": "api",
                "relationship": relationship, "issuer": issuer,
                "subject": subject,
                "changed": if done.changed { "yes" } else { "no" },
            },
        }));
        let message = match (add, done.changed) {
            (true, true) => format!(
                "{person} is linked to {subject} at {issuer}: that partner, \
                 through {relationship}, now signs them in."
            ),
            (true, false) => format!("{person} already carried that link."),
            _ => format!(
                "{person} is no longer linked to {subject} at {issuer}. The \
                 next sign-in through {relationship} does not find them, and \
                 every session that partner signed them in to is being ended."
            ),
        };
        Ok(json!({
            "ok": true, "username": person, "link": value,
            "changed": done.changed, "links": done.links, "message": message,
        }))
    }

    /// `endPartnerSessions()`: those the partners of these links signed a
    /// person in to. The links are gone whatever becomes of them.
    #[tracing::instrument(level = "debug", skip(self, gone))]
    fn end_partner_sessions(&self, username: &str, gone: &[Link]) {
        let deps = &self.shared.deps;
        let sessions = &deps.sessions;
        // The link's own subject says whose a sign-in was, whatever the
        // person is called now; one that names none goes by the name.
        let named = username.to_lowercase();
        let through = |row: &Json| {
            let name = js::or_empty(row["user"].get("username"));
            let same = name.to_lowercase() == named;
            let events = row["events"].as_array().into_iter().flatten();
            events.into_iter().any(|event| {
                let from = &event["authority"];
                let subject = js::or_empty(from.get("subject"));
                from["kind"] == "federation"
                    && gone.iter().any(|link| {
                        from["id"] == link.relationship.as_str()
                            && match subject.as_str() {
                                "" => same,
                                subject => subject == link.subject,
                            }
                    })
            })
        };
        let view = sessions.store().in_realm(&realm::current_id());
        let mine = view.pick(|_, row| through(row));
        let mut ended = 0;
        for (id, _) in &mine {
            let via = "an administrator removing the federation link it \
                       came through";
            match sessions.end_session_by_id(id, via, "admin") {
                Some(_) => ended += 1,
                None => tracing::warn!(
                    "{}federation: a session of {username} was gone before \
                     it was ended.",
                    tag(codes::STS_FED_0110)
                ),
            }
        }
        let ids: Vec<&str> =
            gone.iter().map(|link| link.relationship.as_str()).collect();
        let ids = ids.join(", ");
        let (s, were) = match gone.len() {
            1 => ("", "was"),
            _ => ("s", "were"),
        };
        deps.audit.audit(&json!({
            "action": "federation.unlink", "actor": "",
            "channel": "internal", "protocol": "Federation",
            "target": username,
            "summary": format!(
                "{username}'s federation link{s} through {ids} {were} removed \
                 (a directory write); {ended} session(s) that partner signed \
                 them in to were ended"
            ),
            "detail": { "username": username, "ended": ended.to_string(),
                        "relationships": ids },
        }));
        tracing::info!(
            "federation: {username} was unlinked from {ids}; {ended} \
             session(s) ended."
        );
    }
}

// The links one step of a directory's took from people who are still there,
// by name. A person deleted ends everything they held, whichever partner
// signed them in, and that is not this.
fn taken(writes: &[EntryWrite]) -> BTreeMap<String, Vec<Link>> {
    let mut out: BTreeMap<String, Vec<Link>> = BTreeMap::new();
    for write in writes {
        let Some(before) = write.before.as_deref() else {
            continue;
        };
        let had = before.values("federationlink");
        if had.is_empty() {
            continue;
        }
        // Renamed: gone here, and written under another name in this step.
        let uuid = before.first("entryuuid");
        let renamed = || {
            let mut all = writes.iter().filter_map(|w| w.after.as_deref());
            all.find(|one| uuid.is_some() && one.first("entryuuid") == uuid)
        };
        let Some(after) = write.after.as_deref().or_else(renamed) else {
            continue;
        };
        let has = after.values("federationlink");
        let gone = had.iter().filter(|one| !has.contains(one));
        let gone: Vec<Link> =
            gone.filter_map(|one| links::parse(one)).collect();
        if !gone.is_empty() {
            let name = Directory::person_name_of(after);
            out.entry(name).or_default().extend(gone);
        }
    }
    out
}

impl WriteObserver for Federation {
    // Called for every write of a directory, perhaps under a lock of the
    // writer's: what follows is done once it is stored. No span.
    fn wrote(&self, realm: &str, writes: Vec<EntryWrite>) {
        self.evidence.overwritten(&writes);
        let gone = taken(&writes);
        if gone.is_empty() {
            return;
        }
        let (Some(me), Some(rt)) = (self.me.upgrade(), self.rt.get()) else {
            return;
        };
        let deps = &self.shared.deps;
        let Some(one) = deps.registry.get(realm) else {
            return;
        };
        let rt = rt.clone();
        unit::after_commit(move || {
            let _in = rt.enter();
            unit::background("the sessions of a link that went", async move {
                let pool = me.shared.deps.threads.blocking.clone();
                let done = pool.run(move || {
                    realm::run_sync(one, || {
                        for (username, links) in &gone {
                            me.end_partner_sessions(username, links);
                        }
                    });
                });
                if let Err(e) = done.await {
                    tracing::error!(
                        "{}federation: a link was removed and the sessions \
                         that partner made could not be ended: {e}",
                        tag(codes::STS_FED_0110)
                    );
                }
            });
        });
    }
}

/// `federationLinksOf(query, person)`: a person's links as rows, and their
/// paging, for the person's page.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn links_of(
    dir: &LiveDir,
    entry: Option<&Entry>,
    query: &sts_mgmt_api::request::Query,
) -> (Json, Json) {
    let all = relationships_in(dir);
    let held = entry.map_or(&[][..], |one| one.values("federationlink"));
    let rows: Vec<Json> = held
        .iter()
        .map(|value| {
            let link = links::parse(value);
            let of = |part: fn(&Link) -> &String| {
                link.as_ref().map_or("", |l| part(l).as_str())
            };
            let id = of(|l| &l.relationship);
            let there =
                entry_of(&all, id).is_some_and(|e| record_of(e).is_relying());
            json!({
                "link": value, "relationship": id, "issuer": of(|l| &l.issuer),
                "subject": of(|l| &l.subject), "relationshipExists": there,
            })
        })
        .collect();
    let options = Options {
        name: "federationLinks",
        noun: "links",
        ..Options::default()
    };
    let paging = Paging::of(query, rows.len(), options);
    (json!(paging.slice(&rows)), paging.to_json())
}
