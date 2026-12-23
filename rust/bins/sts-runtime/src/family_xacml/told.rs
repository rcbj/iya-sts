// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN EMBEDDED POINT IS TOLD OVER SHARED SIGNALS that what it pulls moved
//! (`xacml.ts`'s `notePepPolicies()`, #2028): `pep-policies-changed`, on
//! its application's own stream, because a point inside an application has
//! no listener for the nudge.
//!
//! What moved is told by a token of what the point pulls, against the one it
//! was last sent or told of (`xacml.pepTokens`, a row for each point). A
//! change to another application's policy moves no token of this point's.
//!
//! **ONCE FOR EACH MOVE, HOWEVER MANY NODES RUN.** The check is an operation
//! of its own, after the change is kept: it writes the token and says so in
//! one unit of work, so of two that find one move the later is refused, and
//! looks again at what the other left. A point that misses the word
//! converges on its next poll.
//!
//! NOT HERE: the AuthZEN catalogue, which is AuthZEN's. Its token is empty,
//! which is told to nobody.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit::{self, Ended};
use sts_directory::{Directory, EntryExt as _};
use sts_pdp::ports::Asked;

use super::Xacml;
use crate::account_events::Change;
use crate::admin_api::LiveDir;
use crate::family_gate::{no_realm, within};
use crate::pep_ports::BOUND;

/// How often a check that met another looks again.
const TRIES: usize = 5;

/// A point, and the application it is in.
struct Bound {
    name: String,
    application: String,
}

/// What one point is to be told.
struct Moved {
    row: Json,
    is_news: bool,
}

fn text<'a>(row: &'a Json, name: &str) -> &'a str {
    row[name].as_str().unwrap_or("")
}

impl Xacml {
    /// From here on every change of a repository is looked into.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn listens(self: &Arc<Self>) {
        let me = Arc::downgrade(self);
        let watch = &self.shared.deps.watch;
        watch.tell_embedded(Box::new(move |realm, what| {
            if let Some(me) = me.upgrade() {
                me.repository_changed(realm, what);
            }
        }));
    }

    // `notePepPolicies()`.
    fn repository_changed(self: Arc<Self>, realm: &str, what: &str) {
        let registry = self.shared.deps.registry.clone();
        let what = what.to_string();
        let looked = within(&registry, realm, || {
            if !self.is_on("xacml.remotePeps") {
                return;
            }
            unit::after_commit(move || {
                let work = self.look(what);
                drop(unit::background(
                    "a point is told once a policy change is kept",
                    realm::run(realm::current(), work),
                ));
            });
        });
        if looked.is_none() {
            tracing::debug!("a change in no realm is told to no point");
        }
    }

    async fn look(self: Arc<Self>, what: String) {
        for _ in 0..TRIES {
            match self.looked().await {
                Ok(true) => return,
                Ok(false) => {}
                Err(why) => {
                    tracing::warn!(
                        "{}xacml: after {what}, whether an embedded PEP's \
                         policies moved could not be decided: {why}",
                        tag(codes::STS_XACML_0348)
                    );
                    return;
                }
            }
        }
        tracing::warn!(
            "{}xacml: after {what}, whether an embedded PEP's policies \
             moved could not be decided: other checks were under way",
            tag(codes::STS_XACML_0348)
        );
    }

    // One check, over what every node has stored. False where another wrote
    // meanwhile.
    async fn looked(self: &Arc<Self>) -> Result<bool, String> {
        let deps = &self.shared.deps;
        if let Some(synced) = deps.persistence.sync_now().await {
            if synced.coordinating && !synced.caught_up {
                return Err("what other nodes stored was not read".into());
            }
        }
        let me = self.clone();
        let work = self.shared.waiting(String::new(), move || {
            let _turn = me.shared.door.turn();
            me.check()
        });
        let kept =
            |done: &Result<Asked<()>, String>| matches!(done, Ok(Ok(())));
        match deps.units.run("xacml.pep-told", work, kept).await {
            Ended::Refused(_, refusal) if refusal.is_of_the_work() => Ok(false),
            Ended::Refused(_, refusal) => Err(refusal.to_string()),
            Ended::Committed(done) | Ended::RolledBack(done) => {
                done?.map_err(|fault| fault.to_string())?;
                Ok(true)
            }
        }
    }

    fn bound_points(&self) -> Asked<Vec<Bound>> {
        let here = realm::current_id();
        self.shared.registers.dir.with(|tree| {
            let r = LiveDir::realm_index(tree, &here)
                .ok_or_else(|| no_realm(&here))?;
            let people = tree.realms()[r].entries.values();
            let mut out: Vec<Bound> = people
                .filter(|one| tree.is_person_dn(r, &one.dn))
                .filter_map(|one| {
                    let application = one.first(BOUND)?.to_string();
                    (!application.is_empty()).then(|| Bound {
                        name: Directory::person_name_of(one),
                        application,
                    })
                })
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        })
    }

    // `checkPepPolicies()`.
    fn check(&self) -> Asked<()> {
        let rows = self.told.in_realm(&realm::current_id());
        let bound = self.bound_points()?;
        for name in rows.keys() {
            if !bound.iter().any(|one| one.name == name) {
                rows.delete(&name);
            }
        }
        for one in &bound {
            let held = rows.get(&one.name);
            let moved = self.moved(one, held.as_ref())?;
            if held.as_ref() != Some(&moved.row) {
                rows.set(&one.name, moved.row.clone());
            }
            if moved.is_news {
                self.shared.deps.signals.say(Change::PoliciesOfPoint {
                    application: one.application.clone(),
                    pep: one.name.clone(),
                    changed: vec!["policies".to_string()],
                    sync_token: text(&moved.row, "policies").to_string(),
                });
            }
        }
        Ok(())
    }

    fn moved(&self, one: &Bound, held: Option<&Json>) -> Asked<Moved> {
        let here = realm::current_id();
        let registry = &self.points.registry;
        let token = registry.bound_pull(&here, &one.application)?.token;
        let known =
            held.filter(|row| text(row, "application") == one.application);
        let is_news = match known {
            Some(row) => text(row, "policies") != token,
            // Nothing is known of it: what it says it holds.
            None => registry.read(&here, &one.name)?.is_some_and(|row| {
                row.kind == "embedded"
                    && row.mode == "local"
                    && !row.sync_token.is_empty()
                    && row.sync_token != token
            }),
        };
        let catalogue = held.map_or("", |row| text(row, "catalogue"));
        Ok(Moved {
            row: json!({ "application": one.application, "policies": token,
                         "catalogue": catalogue }),
            is_news,
        })
    }

    /// `notePepPulled()`: what a point was just sent is what a later check
    /// compares with. Nothing is written where nothing moved.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn note_pulled(&self, name: &str, application: &str, to: &str) {
        let rows = self.told.in_realm(&realm::current_id());
        let held = rows.get(name);
        let known = held.filter(|row| text(row, "application") == application);
        if known
            .as_ref()
            .is_some_and(|row| text(row, "policies") == to)
        {
            return;
        }
        let catalogue = known.as_ref().map_or("", |r| text(r, "catalogue"));
        let row = json!({ "application": application, "policies": to,
                          "catalogue": catalogue });
        rows.set(name, row);
    }
}
