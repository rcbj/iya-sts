// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A TRUST REALM IS REMOVED (#444): `admin_actions.ts`'s `remove` and the
//! three owners that act before the realm goes (`realms.onRetire()`), in the
//! order Node registers them in — its mark is stored, so every node stops
//! signing anybody in there, its sessions end as a sign-out ends them, and
//! everybody in its directory is reported purged. Shared Signals, the
//! fourth, tells its streams (`family_ssf.rs`) and is registered after.
//!
//! What a realm holds goes in `RealmLifecycle::remove()`; that nothing is
//! stored for it afterwards, by a request that was running in it or a node
//! that still had it, is `sts-store`'s `realm_rows.rs`.
//!
//! **NOT HERE YET**: back-channel Logout Tokens and Provider Commands wait
//! in no queue of this runtime, so none is waited for.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_authn::sessions::Sessions;
use sts_core::errors::codes;
use sts_core::realm_lifecycle::{
    BoxFuture, RealmLifecycle, RetireContext, Retirement, Retirer,
};
use sts_directory::Directory;
use sts_mgmt_api::setup::{retiring_json, Answered};
use sts_store::live_directory::{EntryWrite, MemoryDirectory};
use sts_store::persistence::Persistence;

use crate::account_events::{Change, Signals};

/// How many people are reported at a time.
const PEOPLE_AT_ONCE: usize = 100;

/// What acts before a realm goes.
#[derive(Clone)]
pub struct Leaving {
    pub sessions: Arc<Sessions>,
    pub directory: Arc<MemoryDirectory>,
    pub persistence: Arc<Persistence>,
    pub signals: Signals,
}

/// Registers the three, in Node's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn declare(lifecycle: &RealmLifecycle, of: &Leaving) {
    lifecycle.on_retire(Arc::new(Ending(of.sessions.clone())));
    lifecycle
        .on_retire(Arc::new(Purging(of.directory.clone(), of.signals.clone())));
    lifecycle.on_retire(Arc::new(Marking(of.persistence.clone())));
}

struct Ending(Arc<Sessions>);

impl Retirer for Ending {
    fn name(&self) -> &str {
        "authn"
    }
    fn announce(&self, id: &str, ctx: &RetireContext) -> Result<(), String> {
        let ended = self.0.end_every_session(&ctx.via, &ctx.initiating_entity);
        tracing::info!(
            "authn: the \"{id}\" realm is being removed; {ended} session(s) \
             in it were ended first."
        );
        Ok(())
    }
}

struct Purging(Arc<MemoryDirectory>, Signals);

impl Retirer for Purging {
    fn name(&self) -> &str {
        "ldap"
    }
    fn announce(&self, id: &str, _: &RetireContext) -> Result<(), String> {
        let people: Vec<EntryWrite> = self
            .0
            .rows_of(id)
            .into_iter()
            .filter(|(key, entry)| {
                key.contains(",ou=users,")
                    && Directory::person_name_of(entry) != "anonymous"
            })
            .map(|(key, entry)| EntryWrite {
                key,
                before: Some(entry),
                after: None,
            })
            .collect();
        for some in people.chunks(PEOPLE_AT_ONCE) {
            self.1.say(Change::Entries {
                realm: id.to_string(),
                writes: some.to_vec(),
                reason: String::new(),
            });
        }
        tracing::info!(
            "ldap: the \"{id}\" realm is being removed; {} person(s) in its \
             directory were reported purged before it goes.",
            people.len()
        );
        Ok(())
    }
}

struct Marking(Arc<Persistence>);

impl Retirer for Marking {
    fn name(&self) -> &str {
        "persistence"
    }
    fn mark<'a>(
        &'a self,
        _: &'a str,
        _: &'a RetireContext,
    ) -> Option<BoxFuture<'a, Result<(), String>>> {
        Some(Box::pin(async { self.0.flush().await.map(|_| ()) }))
    }
}

/// The removal, and what an administrator is told of it. It is a task of its
/// own: whoever asked may hang up, and a realm half removed is nobody's.
#[tracing::instrument(level = "debug", skip(lifecycle, persistence))]
pub async fn retire(
    lifecycle: Arc<RealmLifecycle>,
    persistence: Arc<Persistence>,
    id: String,
) -> Answered {
    let (realm, asked) = (id.clone(), lifecycle.clone());
    let why = "a removal ends whoever asked for it";
    let done = sts_core::unit::background(why, async move {
        let done = lifecycle.retire(&realm, None, Some("admin")).await?;
        // Gone from the store too before anybody hears that it is gone; a
        // store that cannot be written now is written by the next flush.
        if let Err(why) = persistence.flush().await {
            tracing::warn!("realms: the removal is not stored yet: {why}");
        }
        Ok::<_, sts_core::realm_lifecycle::Refused>(done)
    })
    .await;
    match done {
        Ok(Ok((_, went))) => Answered::ok(answer(&id, &went)),
        Ok(Err(no)) => {
            let code = no.code.unwrap_or(codes::STS_ADMIN_0562);
            let mut said = Answered::refused(code, no.sentences);
            // One under way says since when, and when it ends.
            if code == codes::STS_CORE_0122 {
                said.body["retiring"] = retiring_json(&asked, &id);
            }
            said
        }
        Err(e) => Answered::refused(
            codes::STS_ADMIN_0562,
            vec![format!("The removal ended before it was done: {e}")],
        ),
    }
}

fn answer(id: &str, went: &Retirement) -> Json {
    let lost: Vec<String> = went
        .undelivered
        .iter()
        .map(|(what, count)| format!("{count} {what}"))
        .chain(went.late.iter().map(|one| format!("{one} still waiting")))
        .collect();
    let end = if lost.is_empty() {
        ".".to_string()
    } else {
        format!(
            "; not everything was delivered within \
             realms.removalDeliveryTimeoutS ({} s): {}.",
            went.bound_seconds,
            lost.join(", ")
        )
    };
    let undelivered: Vec<Json> = went
        .undelivered
        .iter()
        .map(|(what, count)| json!({ "what": what, "count": count }))
        .collect();
    json!({
        "ok": true, "realm": id,
        "retirement": {
            "late": went.late, "failed": went.failed,
            "undelivered": undelivered, "boundSeconds": went.bound_seconds,
        },
        "message": format!(
            "The realm \"{id}\" is gone, with its directory, its sessions, \
             its tokens, its Shared Signals streams, its statistics, its \
             audit log and its signing key. Before it went its sessions \
             were ended (CAEP session-revoked and back-channel Logout \
             Tokens), everybody in its directory was reported purged (RISC \
             account-purged) and every stream was told stream-updated \
             disabled{end}"
        ),
    })
}
