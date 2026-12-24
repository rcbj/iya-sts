// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PAGE'S OPERATIONS (`view()`, `act()`,
//! `attribute-sources/attribute_sources_api.ts`): the sources and what each
//! last did, never a password, and the six acts.

use serde_json::{json, Map, Value as Json};
use sts_attribute_sources::definition::rules;
use sts_attribute_sources::{person, status, Source, Unread};
use sts_cluster::scheduler::By;
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_registers::js;
use tokio::runtime::Handle;

use super::refresh::{Due, Mode};
use super::register::{delete_source, sources_in, write_source, Turns};
use super::{now_ms, AttributeSources, REFRESH_JOB};
use crate::admin_api::roles::create_fields;
use crate::admin_api::LiveDir;
use crate::let_go::while_nothing_is_held;

/// Who acts, where the caller is the management API.
const ACTOR: &str = "admin-api";
const VIA: &str = "api";

/// An act's answer, or its refusal.
type Acted = Result<Json, (ErrorCode, String)>;

fn refused(code: ErrorCode, body: Json) -> Answered {
    Answered {
        status: 400,
        body,
        code: Some(code),
    }
}

fn answered(acted: Acted) -> Answered {
    match acted {
        Ok(body) => Answered::ok(body),
        Err((code, why)) => {
            refused(code, json!({ "ok": false, "errors": [why] }))
        }
    }
}

fn none_called(id: &str) -> (ErrorCode, String) {
    (
        codes::STS_ATTR_0011,
        format!("There is no source called \"{id}\"."),
    )
}

fn first_of(body: &Json, names: &[&str]) -> String {
    let given = names.iter().map(|name| js::or_empty(body.get(name)));
    let found = given.into_iter().find(|text| !text.is_empty());
    js::trim(&found.unwrap_or_default()).to_string()
}

fn unread(e: Unread) -> (ErrorCode, String) {
    (e.code, e.why)
}

impl AttributeSources {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn administer(&self, asked: &Asked<'_>) -> Option<Answered> {
        if asked.action.is_empty() {
            return Some(Answered::ok(if asked.path.ends_with("/new") {
                self.form()
            } else {
                self.view(asked)
            }));
        }
        let rt = Handle::try_current()
            .inspect_err(|e| tracing::error!("attribute sources: {e}"))
            .ok()?;
        Some(tokio::task::block_in_place(|| {
            self.shared.door.refresh();
            self.act(&rt, asked.action, asked.body)
        }))
    }

    fn rules(&self) -> Map<String, Json> {
        let settings = &self.shared.deps.settings;
        rules(&settings.text_named("attributeSources.hostPatterns"))
    }

    // The create form's closed sets; its sources are the list's.
    fn form(&self) -> Json {
        let mut out = self.rules();
        out.shift_remove("refused");
        out.insert("createFields".into(), create_fields("attributeSources"));
        Json::Object(out)
    }

    fn view(&self, asked: &Asked<'_>) -> Json {
        let sources = self.sources();
        let options = Options {
            noun: "sources",
            name: "sources",
            ..Options::default()
        };
        let paging = Paging::of(asked.query, sources.len(), options);
        let now = now_ms();
        let shown: Vec<Json> = paging
            .slice(&sources)
            .iter()
            .map(|source| {
                let mut row = source.members().clone();
                let own = self.status.get(source.id());
                let run = self.status.get(&status::run_key(source.id()));
                let last = status::shown(own.as_ref(), run.as_ref());
                row.insert("status".into(), last);
                row.insert("trust".into(), source.trust(now));
                Json::Object(row)
            })
            .collect();
        let mut out = Map::new();
        out.insert("sources".into(), json!(shown));
        out.extend(self.rules());
        out.insert("job".into(), json!(REFRESH_JOB));
        out.insert(
            "settings".into(),
            asked.setup.map_or(Json::Null, |setup| {
                setup.page_settings("/admin/attribute-sources")
            }),
        );
        out.insert("sourcesPaging".into(), paging.to_json());
        Json::Object(out)
    }

    fn audit(&self, what: &str, id: &str, detail: &str) {
        let row = json!({
            "action": format!("attribute-sources.{what}"),
            "actor": ACTOR, "target": id, "protocol": "SQL",
            "channel": VIA, "detail": detail,
        });
        if self.shared.deps.audit.audit(&row).is_none() {
            tracing::debug!("attribute sources: an audit row was not kept.");
        }
    }

    fn act(&self, rt: &Handle, action: &str, body: &Json) -> Answered {
        let id = first_of(body, &["id", "source"]);
        let record = || self.sources().into_iter().find(|one| one.id() == id);
        match action {
            "add-source" => answered(self.keep(&id, body, true)),
            "update-source" => answered(self.keep(&id, body, false)),
            "refresh-person" => self.refresh_person(rt, body, &id),
            "remove-source" => answered(self.remove(&id)),
            "test-source" => answered(match record() {
                Some(source) => self.test(rt, &source, body),
                None => Err(none_called(&id)),
            }),
            "refresh-source" => answered(match record() {
                Some(_) => self.refresh(&id),
                None => Err(none_called(&id)),
            }),
            other => answered(Err((
                codes::STS_ADMIN_0500,
                format!(
                    "Unknown action \"{other}\". The six are: add-source, \
                     update-source, remove-source, test-source, \
                     refresh-source, refresh-person."
                ),
            ))),
        }
    }

    // One act over the realm's tree, for a request that has the turn.
    fn on_tree<T>(
        &self,
        mut work: impl FnMut(
            &mut sts_directory::Directory,
            usize,
        ) -> Result<T, (ErrorCode, String)>,
        not_done: &str,
    ) -> Result<T, (ErrorCode, String)> {
        let no = || (codes::STS_ATTR_0014, not_done.to_string());
        self.shared.door.act_in_turn(
            |dir| {
                let mut tree = dir.tree();
                let here = LiveDir::realm_index(&tree, &realm::current_id());
                work(&mut tree, here.ok_or_else(no)?)
            },
            no,
        )
    }

    // `forget()`: what this process holds of a source as it was. Every other
    // process asks by the definition, and finds nothing under the new one.
    fn forget(&self, id: &str) {
        let here = realm::current_id();
        self.pools.close(&here, id);
        self.lookups.forget(&here, id);
    }

    // add-source and update-source. The others are read in the act that
    // writes: an attribute has one source.
    fn keep(&self, id: &str, body: &Json, new: bool) -> Acted {
        let settings = &self.shared.deps.settings;
        let patterns = settings.text_named("attributeSources.hostPatterns");
        let not = "The directory would not store the source.";
        let next = self.on_tree(
            |tree, r| {
                let all = sources_in(tree, r);
                let was = all.iter().find(|one| one.id() == id);
                match (new, was) {
                    (true, Some(_)) => {
                        return Err((
                            codes::STS_ATTR_0011,
                            format!(
                                "There is already a source called \"{id}\"."
                            ),
                        ))
                    }
                    (false, None) => return Err(none_called(id)),
                    _ => {}
                }
                let next = Source::from_body(body, was);
                let now = now_ms();
                if let Some(p) = next.problem(&all, &patterns, now) {
                    return Err((p.code, p.why));
                }
                if !write_source(tree, r, &next) {
                    return Err((codes::STS_ATTR_0014, not.to_string()));
                }
                Ok(next)
            },
            not,
        )?;
        self.forget(next.id());
        let (what, done) = if new {
            ("add", "added")
        } else {
            ("update", "changed")
        };
        let targets: Vec<&str> = next.columns().map(|(_, to)| to).collect();
        self.audit(
            what,
            next.id(),
            &format!(
                "{done} attribute source {} ({} at {}, writing {})",
                next.id(),
                next.text("dialect"),
                next.text("host"),
                targets.join(", ")
            ),
        );
        let modes = next.members()["refresh"].as_array();
        let modes: Vec<&str> = modes
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .collect();
        Ok(json!({
            "ok": true, "source": next.members(),
            "message": format!(
                "Attribute source {} is {done}. It is read {}.",
                next.id(),
                modes.join(", ")
            ),
        }))
    }

    fn remove(&self, id: &str) -> Acted {
        let not = "The directory would not remove the source.";
        self.on_tree(
            |tree, r| {
                if !sources_in(tree, r).iter().any(|one| one.id() == id) {
                    return Err(none_called(id));
                }
                if !delete_source(tree, r, id) {
                    return Err((codes::STS_ATTR_0014, not.to_string()));
                }
                Ok(())
            },
            not,
        )?;
        self.forget(id);
        self.status.delete(id);
        self.status.delete(&status::run_key(id));
        self.audit(
            "remove",
            id,
            &format!(
                "removed attribute source {id}; what it wrote on people's \
                 entries stays"
            ),
        );
        Ok(json!({
            "ok": true,
            "message": format!(
                "Attribute source {id} is removed. What it wrote on \
                 people's entries stays there."
            ),
        }))
    }

    fn test(&self, rt: &Handle, source: &Source, body: &Json) -> Acted {
        let username = first_of(body, &["username", "user"]);
        let held = (!username.is_empty())
            .then(|| {
                self.of_person(&username, |entry| {
                    person::key_of(entry, source).to_string()
                })
            })
            .flatten();
        let key = held.unwrap_or_else(|| js::or_empty(body.get("key")));
        if key.is_empty() {
            return Err((
                codes::STS_ATTR_0005,
                format!(
                    "Name a person whose entry has {} (username), or a key \
                     value (key).",
                    source.text("keyAttribute")
                ),
            ));
        }
        // What is asked is what the source says now, over a connection made
        // now.
        self.forget(source.id());
        let due = Due {
            username,
            source: source.clone(),
            key,
        };
        let row =
            while_nothing_is_held(rt, || rt.block_on(self.asked(&due, false)))
                .map_err(|refusal| (refusal.code, refusal.to_string()))?
                .map_err(unread)?;
        let key = &due.key;
        let message = match &row {
            Some(_) => format!(
                "Connected, and found the row for {key}. Nothing was written."
            ),
            None => format!(
                "Connected; no row has {} = {key}.",
                source.text("keyColumn")
            ),
        };
        let found = row.is_some();
        let row = row.map(|row| {
            row.into_iter()
                .map(|(column, values)| (column, json!(values)))
                .collect::<Map<_, _>>()
        });
        Ok(json!({
            "ok": true, "key": key, "found": found, "row": row,
            "message": message,
        }))
    }

    fn refresh(&self, id: &str) -> Acted {
        let not = |code: ErrorCode, why: &str| {
            (code, format!("The refresh could not be queued: {why}."))
        };
        let scheduler =
            self.shared.deps.scheduler.upgrade().ok_or_else(|| {
                let why = "there is no scheduler in this process";
                not(codes::STS_ATTR_0013, why)
            })?;
        let by = By {
            actor: ACTOR,
            via: VIA,
            channel: "http",
        };
        let queued = scheduler
            .request_run(
                REFRESH_JOB,
                Some(&realm::current_id()),
                json!({ "source": id }),
                &by,
            )
            .map_err(|e| not(e.error_code, &e.why))?;
        self.audit(
            "refresh",
            id,
            &format!(
                "asked for attribute source {id} to read every person now"
            ),
        );
        Ok(json!({
            "ok": true, "runId": queued.run_id,
            "message": format!(
                "Attribute source {id} reads the realm's people now, a page \
                 at a time, on the scheduler."
            ),
        }))
    }

    // One person, from every source that is read on demand or the one named.
    fn refresh_person(&self, rt: &Handle, body: &Json, only: &str) -> Answered {
        let username = first_of(body, &["username", "user"]);
        let due = (!username.is_empty())
            .then(|| self.due(&username, Mode::OnDemand, only))
            .flatten();
        let Some(due) = due else {
            return answered(Err((
                codes::STS_ATTR_0011,
                format!("There is no person \"{username}\" in this realm."),
            )));
        };
        let answers = while_nothing_is_held(rt, || {
            rt.block_on(self.ask_all(&due, false))
        });
        let answers = match answers {
            Ok(answers) => answers,
            Err(e) => return answered(Err((e.code, e.to_string()))),
        };
        self.shared.door.refresh();
        let out = self.settle(Turns::Held, Mode::OnDemand, due, answers);
        let changed = out.changed.join(", ");
        self.audit(
            "refresh",
            only,
            &format!(
                "read {username} from {}: {}",
                if only.is_empty() {
                    "the on-demand sources"
                } else {
                    only
                },
                if changed.is_empty() {
                    "nothing changed"
                } else {
                    &changed
                }
            ),
        );
        let failed = match out.failures.len() {
            0 => String::new(),
            n => format!("; {n} source(s) failed"),
        };
        let said = if changed.is_empty() {
            "nothing changed".to_string()
        } else {
            format!("{changed} changed")
        };
        let mut failures: Vec<Json> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        for (source, e) in &out.failures {
            failures.push(json!({ "source": source, "why": e.why }));
            errors.push(format!("{source}: {}", e.why));
        }
        let body = json!({
            "ok": out.failures.is_empty(), "changed": out.changed,
            "failures": failures, "errors": errors,
            "message": format!("{username} was read: {said}{failed}."),
        });
        match out.failures.first() {
            Some((_, e)) => refused(e.code, body),
            None => Answered::ok(body),
        }
    }
}
