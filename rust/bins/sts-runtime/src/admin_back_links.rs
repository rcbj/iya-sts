// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BACK-LINK REPAIR (`ldap/ldap_server.js`'s `ldap.back-link-repair`,
//! #1622): once a realm a day, on one node, every entry's `memberOf` and
//! `stsMemberOfRole` set to the groups that list it and the roles that name
//! it (`sts_directory`'s `back_links`). A realm's first run records each
//! `memberOf` value it drops, which an entry had written for itself.
//!
//! A PAGE OF ENTRIES AT A TIME, each a unit of work of its own, where Node
//! walks the realm in one turn: the directory is one lock, and a sign-in
//! waits for a page and never for a realm. The realm is marked repaired
//! only once every page is stored, so a run that stops is made again whole.

use std::sync::Arc;

use serde_json::json;
use sts_cluster::schedule::{JobSpec, Schedule, Scope};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::unit::{Ended, Units};

use super::AdminStack;

/// `LdapProperties.BACK_LINK_REPAIR_EVERY_MS`.
const EVERY_MS: f64 = 86_400_000.0;
/// The entries of one page.
const PAGE: usize = 500;

/// What the job works with.
pub struct BackLinkRepair {
    pub admin: Arc<AdminStack>,
    pub audit: Arc<sts_audit::AuditLog>,
    pub units: Arc<Units>,
}

impl BackLinkRepair {
    /// The scheduler's job.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job(self: Arc<Self>) -> JobSpec {
        let mut job = JobSpec::new(
            "ldap.back-link-repair",
            "Directory back-link repair",
            "Sets every entry's memberOf and stsMemberOfRole to the groups \
             that list it and the roles that name it, taking out what a \
             failed write or two nodes at once left behind. A realm's first \
             run after #1622 drops every memberOf value an entry wrote for \
             itself that its group does not list, and records each in the \
             audit log so a real membership can be added back.",
            "ldap/ldap_server.js",
            Schedule::Every(Arc::new(|| EVERY_MS)),
        );
        job.scope = Scope::Realm;
        job.run = Some(Arc::new(move |ctx| {
            let this = self.clone();
            Box::pin(async move {
                let done = this.run(&ctx.realm, &*ctx.still_owner).await;
                done.inspect_err(|why| {
                    tracing::error!(
                        "{}ldap: the back-link repair failed in the \"{}\" \
                         realm: {why}",
                        tag(codes::STS_LDAP_0306),
                        ctx.realm
                    );
                })
            })
        }));
        job
    }

    /// One realm's repair.
    #[tracing::instrument(level = "debug", skip(self, still_owner))]
    pub async fn run(
        &self,
        realm: &str,
        still_owner: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<serde_json::Value, String> {
        let gone = || format!("the directory holds no realm \"{realm}\"");
        let upgrade = {
            let _one = self.admin.serial.lock().await;
            self.admin.dir.reload();
            self.admin.dir.with(|t| t.links_to_upgrade(realm))
        };
        let upgrade = upgrade.ok_or_else(gone)?;
        let (mut after, mut changed, mut dropped) = (None, 0, 0);
        loop {
            if !still_owner() {
                return Err("this node no longer owns the run".to_string());
            }
            let page = self
                .step(|tree| tree.repair_links(realm, after, PAGE, upgrade))
                .await?;
            // Once the values are gone, so a row never names one still
            // there.
            for (entry, group) in &page.dropped {
                self.audit.record_directory(&json!({
                    "action": "directory.memberof-dropped",
                    "actor": "directory", "target": entry, "protocol": "",
                    "channel": "internal",
                    "summary": format!(
                        "{entry} named {group} in its own memberOf and the \
                         group did not list it; the value was dropped \
                         (#1622)"),
                    "detail": { "entry": entry, "group": group } }));
            }
            changed += page.changed;
            dropped += page.dropped.len();
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        if upgrade {
            self.step(|tree| tree.links_upgraded(realm)).await?;
        }
        if dropped > 0 {
            tracing::warn!(
                "{}ldap: the memberOf upgrade dropped {dropped} value(s) in \
                 the \"{realm}\" realm that no group's member list backed; \
                 each is an audit row (directory.memberof-dropped) naming \
                 the entry and the group.",
                tag(codes::STS_LDAP_0307)
            );
        }
        Ok(json!({
            "summary": format!(
                "{dropped} unbacked memberOf value(s) dropped, {changed} \
                 entry/entries changed{}",
                if upgrade { ", the realm upgraded" } else { "" }),
            "dropped": dropped, "entriesChanged": changed, "version": "1" }))
    }

    /// One change of the directory, stored or not made.
    async fn step<R>(
        &self,
        work: impl FnOnce(&mut sts_directory::Directory) -> R,
    ) -> Result<R, String> {
        let _one = self.admin.serial.lock().await;
        self.admin.dir.reload();
        let work = async { self.admin.act(work) };
        match self
            .units
            .run("ldap.back-link-repair", work, |_| true)
            .await
        {
            Ended::Committed(out) | Ended::RolledBack(out) => Ok(out),
            Ended::Refused(_, why) => Err(why.to_string()),
        }
    }
}
