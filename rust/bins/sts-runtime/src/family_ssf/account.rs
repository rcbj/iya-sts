// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON IS SHOWN AND MAY CHOOSE at `/account-api/signals`
//! (`portal/account_overview.ts`): the events the portal's own receiver
//! took in that are about them, and whether RISC events of their account
//! are exchanged (RISC 1.0 section 2.8).
//!
//! **THE LIST IS NARROWED ON THE WAY OUT.** One stream brings every event of
//! the realm to the portal, so an event is shown only where
//! [`is_about`] finds the person in it.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_ssf::console;
use sts_ssf::received::{is_about, About};
use sts_ssf::receivers;
use sts_ssf::risc::{self, AccountNotice, ActContext, Risc};
use tokio::runtime::Handle;

use super::here::Here;
use super::Ssf;

impl Ssf {
    // One operation of the account API's, on a thread that may wait.
    fn at_the_portal(&self) -> Here {
        self.seed_once(&self.here("internal"));
        self.here("http")
    }

    /// `signals.view(surface, { person })`: the events of a surface, or
    /// those about the person, the newest first, and why nothing more may
    /// arrive.
    #[tracing::instrument(level = "debug", skip(self, person))]
    pub(super) fn inbox_of(
        &self,
        surface: &str,
        person: Option<&About>,
    ) -> Json {
        let Some(surface) = receivers::surface_of(surface) else {
            return json!({ "why": [], "received": [] });
        };
        let here = self.at_the_portal();
        let world = here.world();
        let held = self.stores.inbox_of(surface.id);
        let received: Vec<Json> = held
            .iter()
            .rev()
            .filter(|(_, entry)| {
                let claims = entry.get("claims").unwrap_or(&Json::Null);
                person.is_none_or(|one| is_about(world, claims, one))
            })
            .map(|(_, entry)| console::describe_entry(entry))
            .collect();
        let status = here.status_of(surface, held.len());
        json!({ "why": status["why"], "received": received })
    }

    /// `participation()`: `None` while RISC is off.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn participation(&self, username: &str) -> Option<Json> {
        let here = self.at_the_portal();
        let world = here.world();
        if !risc::enabled(world) {
            return None;
        }
        let mut rows = self.stores.risc_rows();
        let now = Risc::new(world, &mut rows).opt_out_of(username);
        let hours = world.number("risc.optOutDelayHours");
        Some(json!({
            "applies": now.why.is_empty(), "why": now.why,
            "state": now.state, "since": now.since,
            "hours": sts_credentials::js::num(hours),
            "moves": now.next.into_iter().collect::<Vec<_>>(),
        }))
    }

    /// `accountSignals.optOutMoved()`, by the person's own hand. What did
    /// not work is logged: whether the state moved is what says so.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn move_participation(&self, username: &str, act: &str) {
        let here = self.at_the_portal();
        if !here.on("ssf.enabled") {
            return;
        }
        let why = format!(
            "{username} changed their RISC participation on the portal."
        );
        let notice = AccountNotice {
            act,
            username,
            context: ActContext {
                reason_admin: &why,
                ..ActContext::default()
            },
            ..AccountNotice::default()
        };
        if let Err(e) = here.account_act(&Handle::current(), &notice) {
            tracing::error!(
                "{}risc: {username}'s {act} could not be turned into an \
                 event: {e}",
                tag(codes::STS_SSF_0090)
            );
        }
    }
}
