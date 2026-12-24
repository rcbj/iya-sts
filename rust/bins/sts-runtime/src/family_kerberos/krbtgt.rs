// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KRBTGT KEY, ROTATED, AND THE ACCEPTOR'S
//! (`krb5_krbtgt_rotation.ts`, and `rotateKrbtgt()` and `krbtgtState()` of
//! `krb5_person_keys.ts`).
//!
//! **A ROTATION KEEPS THE KEY IT REPLACES** for the longest a ticket-granting
//! ticket under it can live, and none starts while that window is open: the
//! next would push out a version tickets still need. **ONE THAT INVALIDATES
//! KEEPS NOTHING**, so every ticket-granting ticket of the realm is refused
//! at its next use. It alone may replace a record that cannot be opened.
//!
//! An administrator's rotation is a run of a job too, so it is made on one
//! node however many are asked.
//!
//! **NO KEY LEAVES**: not in an answer, an audit row or a job's result.

use std::sync::Arc;

use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_cluster::schedule::{JobSpec, RunContext, Schedule, Scope};
use sts_cluster::scheduler::By;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm as ambient;
use sts_core::unit::Ended;
use sts_registers::applications::Marked;

use super::basics::KdcRules;
use super::keys::{instant, number, Keys, RECORD_VERSION};
use super::person_keys::{info_of, iso, kvnos_of, listed, Actor};
use super::realm::Context;
use super::service_keys::{etype_rows, expiries, Done};
use super::KerberosFamily;
use crate::account_events::Change;
use crate::family_saml::admin::no;

pub(super) const ROTATE_JOB: &str = "krb5.krbtgt-rotate";
pub(super) const ROTATE_NOW_JOB: &str = "krb5.krbtgt-rotate-now";
const SERVICE_ROTATE_JOB: &str = "krb5.service-key-rotate";
/// `KerberosProperties.CHECK_EVERY_MS`.
const CHECK_EVERY_MS: f64 = 3_600_000.0;
/// What confirms a rotation that keeps nothing.
const CONFIRM_WORD: &str = "invalidate";
const DAY_MS: i64 = 86_400_000;
const OWNER: &str = "kerberos/krb5_krbtgt_rotation.ts";

/// `decide()`: whether a key is due, and why or why not.
struct Decision {
    due: bool,
    first: bool,
    /// 0 where no rotation is to come.
    due_at: i64,
    why: String,
}

impl Decision {
    fn never(why: String) -> Decision {
        Decision {
            due: false,
            first: false,
            due_at: 0,
            why,
        }
    }

    // A key made at `last`, whose replaced version is accepted until
    // `open_until`.
    fn of(last: i64, open_until: i64, now: i64, interval: i64) -> Decision {
        let due_at = (last + interval).max(open_until);
        let due = interval > 0 && now >= due_at;
        let why = if due {
            format!("the key is {} day(s) old", (now - last) / DAY_MS)
        } else if open_until > now {
            format!(
                "the version the last rotation kept is still inside its \
                 window until {}",
                iso(open_until)
            )
        } else {
            format!("not due until {}", iso(due_at))
        };
        Decision {
            due,
            first: false,
            due_at,
            why,
        }
    }
}

fn first_of<'a>(of: &'a Json, names: &[&str]) -> &'a str {
    let said = |name: &&str| of[*name].as_str().filter(|t| !t.is_empty());
    names.iter().find_map(said).unwrap_or("")
}

fn at(text: &str) -> Option<i64> {
    instant(&json!(text))
}

fn or_null(text: &str) -> Json {
    match text {
        "" => Json::Null,
        text => json!(text),
    }
}

fn why_of(refused: &Marked) -> String {
    let errors = refused.answer["errors"].as_array().into_iter().flatten();
    let errors: Vec<&str> = errors.filter_map(Json::as_str).collect();
    errors.join(" ")
}

fn decide(state: &Json, now: i64, interval: i64) -> Decision {
    match state["source"].as_str().unwrap_or("") {
        "none" => {
            return Decision {
                due: true,
                first: true,
                due_at: now,
                why: "no krbtgt key is stored yet".to_string(),
            }
        }
        "stored" => {}
        "unreadable" => {
            return Decision::never(format!(
                "the stored krbtgt record cannot be opened ({}); only \
                 \"rotate and invalidate\" replaces it",
                state["why"].as_str().unwrap_or("unreadable")
            ))
        }
        _ => {
            return Decision::never(
                "the krbtgt is derived from a password here".to_string(),
            )
        }
    }
    let last = first_of(state, &["rotatedAt", "keyCreatedAt", "createdAt"]);
    let open = state["windowOpenUntil"].as_str().unwrap_or("");
    Decision::of(at(last).unwrap_or(0), at(open).unwrap_or(0), now, interval)
}

impl KerberosFamily {
    // A setting in days, in milliseconds; 0 for off.
    fn days(&self, key: &str) -> i64 {
        let days = self.shared.deps.settings.value_of(key).as_int();
        days.max(0) * DAY_MS
    }

    /// `krbtgtState()`: where the realm's key comes from, its version and
    /// the versions kept; never a key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn krbtgt_state(&self, ctx: &Context) -> Json {
        let ttl = self.keys.ttl_seconds(true);
        let id = Keys::krbtgt_identifier(ctx);
        let active = ctx.kerberos.active;
        let read = if active {
            self.keys.krbtgt_record(ctx)
        } else {
            Ok(None)
        };
        let entry = self.register.with(|v| v.service_entry(&id));
        let info = entry
            .filter(|_| active)
            .map_or(Json::Null, |e| info_of(&e.info));
        let from_password = ctx.krbtgt_from_password;
        let (source, record, why) = match read {
            Ok(Some(record)) => ("stored", Some(record), ""),
            Err(why) => ("unreadable", None, why),
            Ok(None) if from_password => ("password", None, ""),
            Ok(None) => ("none", None, ""),
        };
        let held = record.is_some();
        let said = |names: &[&str]| match held {
            true => first_of(&info, names).to_string(),
            false => String::new(),
        };
        let retained = match held {
            true => self.keys.retained_rows(&info["retained"], ttl),
            false => Vec::new(),
        };
        let (kvno, etypes) = match (&record, source) {
            (Some(record), _) => {
                (record["kvno"].clone(), info["etypes"].clone())
            }
            (None, "password") => {
                (json!(ctx.kerberos.kvno), json!(self.keys.offered(ctx)))
            }
            _ => (Json::Null, Json::Null),
        };
        let until = retained
            .iter()
            .filter_map(|one| one["expiresAt"].as_str())
            .max()
            .unwrap_or("");
        json!({
            "principal": if active { id } else { String::new() },
            "source": source, "kvno": kvno, "etypes": etype_rows(&etypes),
            "sealed": held && info["sealed"] == json!(true),
            "createdAt": said(&["createdAt"]),
            "keyCreatedAt": said(&["keyCreatedAt", "createdAt"]),
            "rotatedAt": said(&["rotatedAt"]),
            "invalidatedAt": said(&["invalidatedAt"]),
            "windowOpenUntil": until, "retained": retained,
            "retainedTtlSeconds": ttl, "why": why,
        })
    }

    // `offReason()` and `serviceOffReason()`.
    fn rotation_off(&self, ctx: &Context, of: &Rotated) -> String {
        let deps = &self.shared.deps;
        if !deps.mode.rotates_kerberos_keys() {
            return of.development.to_string();
        }
        if !ctx.kerberos.active {
            let state = super::admin::realm_state(self, ctx);
            let why = state["reason"].as_str().filter(|why| !why.is_empty());
            return format!(
                "this trust realm has no KDC ({})",
                why.unwrap_or("krb5.enabled is off")
            );
        }
        if self.days(of.setting) == 0 {
            return format!("{} is 0", of.setting);
        }
        let versions = deps.settings.value_of("krb5.retainedKeyVersions");
        if versions.as_int() < 1 {
            return format!(
                "krb5.retainedKeyVersions is 0, so a rotation would keep no \
                 previous version and {}",
                of.cost
            );
        }
        String::new()
    }

    /// `rotationView()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn rotation_view(&self, ctx: &Context) -> Json {
        let mut view = self.krbtgt_state(ctx);
        let off = self.rotation_off(ctx, &KRBTGT);
        let interval = self.days(KRBTGT.setting);
        let now = sts_core::time::now_ms_f64() as i64;
        let next = decide(&view, now, interval).due_at;
        let rotated = view["rotatedAt"].as_str().unwrap_or("").to_string();
        view["trustRealm"] = json!(ctx.kerberos.id);
        view["scheduled"] = json!(off.is_empty());
        view["intervalDays"] = json!(interval / DAY_MS);
        view["lastRotatedAt"] = or_null(&rotated);
        view["nextDueAt"] = match off.is_empty() && next != 0 {
            true => json!(iso(next)),
            false => Json::Null,
        };
        view["offReason"] = json!(off);
        view["jobs"] =
            json!({ "scheduled": ROTATE_JOB, "byHand": ROTATE_NOW_JOB });
        view["confirmWord"] = json!(CONFIRM_WORD);
        view
    }

    // Development's first rotation keeps the key made from the published
    // password, so what a reader decrypted with it still opens.
    fn password_krbtgt(&self, ctx: &Arc<Context>) -> Option<Json> {
        let mode = KdcRules(self.shared.deps.mode.clone());
        let realm = &ctx.kerberos.realm;
        let name = ["krbtgt".to_string(), realm.clone()];
        let held = self.accounts(ctx, &mode).find(&name, realm)?;
        if held.directory_keys {
            return None;
        }
        let engine = base64::engine::general_purpose::STANDARD;
        let mut keys = Map::new();
        for etype in self.keys.offered(ctx) {
            match sts_kdc::principals::long_term_key(&held, etype, &mode) {
                Ok(key) => {
                    keys.insert(etype.to_string(), json!(engine.encode(key)));
                }
                Err(e) => tracing::warn!(
                    "krb5-keys: the krbtgt key of {realm} for {etype} is not \
                     kept: {e}"
                ),
            }
        }
        Some(json!({ "kvno": held.kvno, "keys": keys, "createdAt": "" }))
    }

    /// `rotateKrbtgt()`, in the ambient realm. CPU work where development
    /// derives the key it replaces: on the crypto pool only.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn rotate_krbtgt(
        &self,
        invalidate: bool,
        reason: &str,
        by: &Actor,
    ) -> Done {
        let ctx = self.kdc_here()?;
        let realm = &ctx.kerberos.realm;
        let id = Keys::krbtgt_identifier(&ctx);
        let read = self.keys.krbtgt_record(&ctx);
        if let (Err(why), false) = (&read, invalidate) {
            return Err(no(
                codes::STS_KRB_0161,
                format!(
                    "The stored krbtgt key of {realm} cannot be opened on \
                     this service ({why}), so it cannot be rotated without \
                     dropping a key it cannot read. \"Rotate and \
                     invalidate\" replaces it and keeps nothing."
                ),
            ));
        }
        let unreadable = read.is_err();
        let mut outgoing = read.unwrap_or_default();
        if outgoing.is_none()
            && !unreadable
            && !invalidate
            && ctx.krbtgt_from_password
        {
            outgoing = self.password_krbtgt(&ctx);
        }
        let unstored = |what: &str| {
            tracing::error!(
                "{}krb5-keys: the krbtgt key of {realm} could not be {what}; \
                 nothing changed.",
                tag(codes::STS_KRB_0160)
            );
            no(
                codes::STS_KRB_0160,
                format!(
                    "The new krbtgt key of {realm} could not be {what}, so \
                     nothing changed."
                ),
            )
        };
        let entry = match self.register.with(|v| v.service_entry(&id)) {
            Some(entry) => entry,
            None => {
                self.register.with(|view| {
                    view.apps.create_application(&json!({
                        "identifier": id, "kind": "kerberos-service",
                        "protocols": ["krb5"], "actor": by.name,
                        "fields": { "krb5ServicePrincipalName": id },
                    }))
                });
                self.register
                    .with(|v| v.service_entry(&id))
                    .ok_or_else(|| unstored("given a directory entry"))?
            }
        };
        let before = info_of(&entry.info);
        let was = match &outgoing {
            Some(record) => number(&record["kvno"]),
            None => number(&before["kvno"]).or_else(|| {
                ctx.krbtgt_from_password.then_some(ctx.kerberos.kvno)
            }),
        };
        let kvno = was.map_or(ctx.kerberos.kvno, |was| was + 1);
        let now = sts_core::time::now_ms_f64() as i64;
        let ttl = self.keys.ttl_seconds(true);
        let kept = if invalidate {
            Vec::new()
        } else {
            self.keys.retire(outgoing.as_ref(), kvno, now, ttl, 0)
        };
        let made = self
            .keys
            .random_keys(&ctx)
            .map_err(|why| unstored(&format!("made ({why})")))?;
        let sealed = self.keys.seal(&json!({
            "v": RECORD_VERSION, "spn": format!("krbtgt/{realm}"),
            "realm": realm, "kvno": kvno, "createdAt": iso(now),
            "keys": made, "previous": kept,
        }));
        let (value, sealed) = sealed.ok_or_else(|| {
            unstored("encrypted under the key-encryption key")
        })?;
        let created = first_of(&before, &["createdAt"]);
        let etypes = self.keys.offered(&ctx);
        let info = json!({
            "kvno": kvno, "etypes": etypes, "sealed": sealed, "krbtgt": true,
            "createdAt": match created {
                "" => iso(now),
                at => at.to_string(),
            },
            "keyCreatedAt": iso(now), "rotatedAt": iso(now),
            "invalidatedAt": match invalidate {
                true => iso(now),
                false => first_of(&before, &["invalidatedAt"]).to_string(),
            },
            "retained": self.keys.retained_info(&json!(kept), now, ttl),
        });
        let text = info.to_string();
        if !self
            .register
            .write_service(&entry, Some(&value), Some(&text))
        {
            return Err(unstored(
                "written over the key another request had just stored",
            ));
        }
        let act = if invalidate { "invalidated" } else { "rotated" };
        let kvnos = kvnos_of(&kept);
        self.say_turned(
            &ctx,
            &json!({
                "kvno": kvno, "previousKvno": was, "etypes": etypes,
                "retainedKvnos": kvnos, "invalidated": invalidate,
                "reason": reason, "via": via_of(by),
            }),
            act,
            by,
        );
        // WHOEVER HOLDS A TICKET-GRANTING TICKET IS TOLD where the key that
        // sealed it is gone at once.
        let dropped = was.is_some_and(|was| !kvnos.contains(&was));
        if invalidate || dropped {
            self.shared.deps.signals.say(Change::TicketsInvalidated {
                kerberos_realm: realm.clone(),
                kvno,
                reason: match invalidate {
                    true => "invalidated",
                    false => "nothing-retained",
                },
            });
        }
        let retained = self.keys.retained_rows(&info["retained"], ttl);
        let then = if !retained.is_empty() {
            format!(
                "TGTs sealed under kvno {} are still accepted until {}.",
                listed(&kvnos),
                expiries(&retained)
            )
        } else if invalidate {
            "Nothing was kept: every TGT issued before now is refused, and \
             everybody runs a fresh AS exchange."
                .to_string()
        } else {
            String::new()
        };
        Ok(json!({
            "ok": true, "act": act, "principal": id, "kvno": kvno,
            "previousKvno": was, "etypes": etypes, "sealed": sealed,
            "retained": retained, "invalidated": invalidate,
            "message": format!(
                "The krbtgt key of {realm} was {act} at kvno {kvno}. {then} \
                 No key is shown, here or anywhere."
            ),
        }))
    }

    fn say_turned(&self, ctx: &Context, what: &Json, act: &str, by: &Actor) {
        let realm = &ctx.kerberos.realm;
        let kvno = &what["kvno"];
        let kept: Vec<i64> = what["retainedKvnos"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(number)
            .collect();
        let keeping = match kept.is_empty() {
            true => String::new(),
            false => format!(", keeping kvno {}", listed(&kept)),
        };
        let via = via_of(by);
        let manual = !by.name.is_empty() || via == "console" || via == "api";
        let admin = if manual { "admin." } else { "" };
        self.shared.deps.audit.audit(&json!({
            "action": format!("{admin}krb5.krbtgt.{act}"),
            "actor": by.name, "protocol": "Kerberos",
            "channel": "internal",
            "target": Keys::krbtgt_identifier(ctx),
            "summary": format!(
                "The krbtgt key of {realm} was {act} (kvno {kvno}{keeping}) \
                 through the {via}"
            ),
            "detail": what,
        }));
        tracing::info!(
            "krb5-keys: the krbtgt key of {realm} was {act} at kvno \
             {kvno}{keeping}."
        );
    }

    /// `requestRotation()`: a run of the job, queued.
    #[tracing::instrument(level = "debug", skip(self, by))]
    pub(super) fn request_rotation(
        &self,
        invalidate: bool,
        confirm: &str,
        by: &Actor,
    ) -> Done {
        let id = ambient::current_id();
        let ctx = self.principals.contexts.of(&id);
        if !ctx.kerberos.active {
            let state = super::admin::realm_state(self, &ctx);
            let why = state["reason"].as_str().filter(|why| !why.is_empty());
            return Err(no(
                codes::STS_KRB_0128,
                format!(
                    "Trust realm \"{id}\" has no KDC, so it has no krbtgt \
                     key to rotate: {}.",
                    why.unwrap_or("krb5.enabled is off for it")
                ),
            ));
        }
        if invalidate && confirm.trim() != CONFIRM_WORD {
            return Err(no(
                codes::STS_ADMIN_0610,
                format!(
                    "\"Rotate and invalidate\" ends EVERY ticket-granting \
                     ticket in the realm at once — everybody signs in to \
                     Kerberos again — and cannot be undone. Confirm it by \
                     sending confirm: \"{CONFIRM_WORD}\"."
                ),
            ));
        }
        let queued = self
            .shared
            .deps
            .scheduler
            .request_run(
                ROTATE_NOW_JOB,
                Some(&id),
                json!({ "invalidate": invalidate, "actor": by.name,
                        "via": by.via }),
                &By {
                    actor: &by.name,
                    via: &by.via,
                    channel: "http",
                },
            )
            .map_err(|refused| {
                no(
                    codes::STS_ADMIN_0611,
                    format!(
                        "The krbtgt rotation could not be queued: {}",
                        refused.why
                    ),
                )
            })?;
        let (what, after) = match invalidate {
            true => (
                "A rotation of the krbtgt key that keeps NOTHING was queued",
                " Every TGT issued before it is then refused.",
            ),
            false => ("A rotation of the krbtgt key was queued", ""),
        };
        Ok(json!({
            "ok": true, "queued": true, "runId": queued.run_id,
            "alreadyQueued": queued.already_queued,
            "invalidate": invalidate,
            "message": format!(
                "{what} (run {}). It runs on the scheduler's leader at its \
                 next tick; the kvno on this page moves when it has.{after}",
                queued.run_id
            ),
        }))
    }

    // One act of a job: a unit of its own, on the crypto pool. `None` where
    // another writer won, and the act is not to be believed.
    async fn item(
        self: &Arc<Self>,
        name: &str,
        work: impl FnOnce(&KerberosFamily) -> Done + Send + 'static,
    ) -> Result<Json, String> {
        let deps = &self.shared.deps;
        let me = self.clone();
        let running = deps.threads.crypto.run(move || work(&me));
        let ended = deps
            .units
            .run(name, running, |out| matches!(out, Ok(Ok(_))))
            .await;
        match ended {
            Ended::Refused(_, why) => Err(format!("not stored: {why:?}")),
            Ended::Committed(out) | Ended::RolledBack(out) => out
                .map_err(|e| format!("{e:?}"))?
                .map_err(|refused| why_of(&refused)),
        }
    }

    // `rotateDue()`.
    async fn rotate_due(
        self: &Arc<Self>,
        run: &RunContext,
    ) -> Result<Json, String> {
        let ctx = self.principals.contexts.of(&ambient::current_id());
        let now = (run.now_ms)() as i64;
        let interval = self.days(KRBTGT.setting);
        let state = self.krbtgt_state(&ctx);
        let next = |state: &Json| match decide(state, now, interval).due_at {
            0 => Json::Null,
            _ if interval == 0 => Json::Null,
            at => json!(iso(at)),
        };
        let due = decide(&state, now, interval);
        if due.first {
            self.keys.ensure(&ctx).await;
            let after = self.krbtgt_state(&ctx);
            return Ok(json!({
                "created": after["source"] == "stored",
                "kvno": after["kvno"], "rotated": false,
                "nextDueAt": next(&after),
            }));
        }
        let not = |why: String| {
            Ok(json!({
                "kvno": state["kvno"], "rotated": false, "why": why,
                "lastRotatedAt":
                    or_null(state["rotatedAt"].as_str().unwrap_or("")),
                "nextDueAt": next(&state),
            }))
        };
        if !due.due {
            return not(due.why);
        }
        if !(run.still_owner)() {
            return not("this node no longer owns the run".to_string());
        }
        let by = Actor {
            via: "scheduler".to_string(),
            ..Actor::default()
        };
        let work = move |me: &KerberosFamily| {
            me.rotate_krbtgt(false, "scheduled", &by)
        };
        match self.item("krb5 krbtgt rotation", work).await {
            Ok(done) => Ok(json!({
                "kvno": done["kvno"], "rotated": true,
                "previousKvno": done["previousKvno"],
                "lastRotatedAt": iso(now),
                "nextDueAt": next(&self.krbtgt_state(&ctx)),
            })),
            Err(why) => not(why),
        }
    }

    // The rotation an administrator asked for.
    async fn rotate_now(
        self: &Arc<Self>,
        run: &RunContext,
    ) -> Result<Json, String> {
        let said =
            |key: &str| run.params[key].as_str().unwrap_or("").to_string();
        let by = Actor {
            name: said("actor"),
            via: said("via"),
        };
        let invalidate = run.params["invalidate"] == json!(true);
        let reason = if invalidate {
            "invalidated"
        } else {
            "requested"
        };
        let work = move |me: &KerberosFamily| {
            me.rotate_krbtgt(invalidate, reason, &by)
        };
        let done = self
            .item("krb5 krbtgt rotation", work)
            .await
            .map_err(|why| format!("the krbtgt rotation was refused: {why}"))?;
        let kept = done["retained"].as_array().into_iter().flatten();
        Ok(json!({
            "kvno": done["kvno"], "previousKvno": done["previousKvno"],
            "invalidated": invalidate,
            "retained":
                kept.map(|one| one["kvno"].clone()).collect::<Vec<_>>(),
        }))
    }

    // `rotateServicesDue()`: only a key nobody holds a keytab of.
    async fn rotate_services(
        self: &Arc<Self>,
        run: &RunContext,
    ) -> Result<Json, String> {
        let id = ambient::current_id();
        let ctx = self.principals.contexts.of(&id);
        let now = (run.now_ms)() as i64;
        let interval = self.days(SERVICE.setting);
        let (mut rotated, mut due) = (Vec::new(), Vec::new());
        let (mut failed, mut names) = (Vec::new(), Vec::new());
        for (row, own) in self.services_keyed(&ctx) {
            let last = at(first_of(&row, &["rotatedAt", "createdAt"]));
            let (Some(last), Some(true)) = (last, row["held"].as_bool()) else {
                continue;
            };
            let kept = row["retained"].as_array().into_iter().flatten();
            let open = kept
                .filter_map(|one| instant(&one["expiresAt"]))
                .max()
                .unwrap_or(0);
            let decision = Decision::of(last, open, now, interval);
            if !decision.due {
                continue;
            }
            let principal = row["principal"].as_str().unwrap_or("");
            if !own {
                names.push(principal.to_string());
                due.push(json!({ "principal": principal,
                                 "kvno": row["kvno"], "why": decision.why }));
                continue;
            }
            if !(run.still_owner)() {
                break;
            }
            let spn = row["spn"].as_str().unwrap_or("").to_string();
            let by = Actor {
                via: "scheduler".to_string(),
                ..Actor::default()
            };
            let work = move |me: &KerberosFamily| me.rotate_service(&spn, &by);
            match self.item("krb5 service key rotation", work).await {
                Ok(done) => rotated.push(json!({
                    "principal": principal, "kvno": done["kvno"],
                    "previousKvno": row["kvno"],
                })),
                Err(why) => failed.push(format!("{principal} ({why})")),
            }
        }
        if !names.is_empty() {
            tracing::info!(
                "krb5 service key rotation: {} service principal key(s) of \
                 \"{id}\" with a keytab outstanding are due for rotation \
                 ({}); rotate each at /admin/kerberos/principals and install \
                 its new keytab.",
                names.len(),
                names.join(", ")
            );
        }
        if !failed.is_empty() {
            tracing::error!(
                "{}krb5 service key rotation: {} key(s) of \"{id}\" could \
                 not be rotated: {}. Each keeps its current key.",
                tag(codes::STS_KRB_0263),
                failed.len(),
                failed.join("; ")
            );
            return Err(format!(
                "{} service key rotation(s) failed: {}",
                failed.len(),
                failed.join(", ")
            ));
        }
        let mut out = json!({
            "summary": format!(
                "{} rotated, {} due with a keytab outstanding",
                rotated.len(),
                due.len()
            ),
            "rotated": rotated, "due": due,
        });
        if !names.is_empty() {
            out["why"] = json!(
                "a key whose keytab was handed out is rotated by its \
                 operator, who installs the new keytab"
            );
        }
        Ok(out)
    }

    // A job of every realm, run in it, and off where `off` says why.
    fn realm_job(self: &Arc<Self>, of: JobOf, schedule: Schedule) -> JobSpec {
        let mut job =
            JobSpec::new(of.id, of.title, of.describe, OWNER, schedule);
        job.scope = Scope::Realm;
        if let Some(rotated) = of.off {
            let family = Arc::downgrade(self);
            job.off = Some(Arc::new(move |id: &str| {
                let family =
                    family.upgrade().ok_or("the service is stopping")?;
                let realm = family.shared.deps.registry.get(id);
                let realm = realm.ok_or("there is no such realm")?;
                Ok(ambient::run_sync(realm, || {
                    let ctx = family.principals.contexts.of(id);
                    family.rotation_off(&ctx, rotated)
                }))
            }));
        }
        let family = Arc::downgrade(self);
        let which = of.id;
        job.run = Some(Arc::new(move |run: RunContext| {
            let family = family.clone();
            Box::pin(async move {
                let family =
                    family.upgrade().ok_or("the service is stopping")?;
                let realm = family.shared.deps.registry.get(&run.realm);
                let realm = realm.ok_or("there is no such realm")?;
                ambient::run(realm, async {
                    match which {
                        ROTATE_JOB => family.rotate_due(&run).await,
                        ROTATE_NOW_JOB => family.rotate_now(&run).await,
                        _ => family.rotate_services(&run).await,
                    }
                })
                .await
            })
        }));
        job
    }

    /// `registerJobs()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn rotation_jobs(self: &Arc<Self>) -> Vec<JobSpec> {
        let hourly = || Schedule::Every(Arc::new(|| CHECK_EVERY_MS));
        vec![
            self.realm_job(
                JobOf {
                    id: ROTATE_JOB,
                    title: "krbtgt key rotation",
                    describe: "Replaces each realm's krbtgt key — the key \
                        every TGT is sealed under — with a new random one at \
                        the next kvno once it is \
                        krb5.krbtgtRotationIntervalDays old, keeping the one \
                        it replaces for the longest a TGT under it can live, \
                        and never while the version the last rotation kept \
                        is still in its window. Gives a product realm with \
                        none its first key. Each run's result names the \
                        kvno, the last rotation and when the next is due.",
                    off: Some(&KRBTGT),
                },
                hourly(),
            ),
            self.realm_job(
                JobOf {
                    id: ROTATE_NOW_JOB,
                    title: "krbtgt key rotation, by hand",
                    describe: "Rotates the realm's krbtgt key now. With \
                        invalidate, keeps no previous version: every TGT \
                        issued before it is refused and a Shared Signals \
                        event says so.",
                    off: None,
                },
                Schedule::ManualOnly,
            ),
            self.realm_job(
                JobOf {
                    id: SERVICE_ROTATE_JOB,
                    title: "Kerberos service key rotation",
                    describe: "Replaces the key this service made for its \
                        own acceptor with a new random one at the next kvno \
                        once it is krb5.serviceKeyRotationIntervalDays old, \
                        keeping the one it replaces for the longest a ticket \
                        under it can live, and never while that window is \
                        open. A key whose keytab was handed out is reported \
                        as due rather than rotated: its service needs the \
                        new keytab installed.",
                    off: Some(&SERVICE),
                },
                hourly(),
            ),
        ]
    }
}

struct JobOf {
    id: &'static str,
    title: &'static str,
    describe: &'static str,
    off: Option<&'static Rotated>,
}

/// One kind of key a schedule rotates, and what its page says of it.
struct Rotated {
    setting: &'static str,
    development: &'static str,
    cost: &'static str,
}

static KRBTGT: Rotated = Rotated {
    setting: "krb5.krbtgtRotationIntervalDays",
    development: "development mode, whose krbtgt is derived from the \
        published krb5.krbtgtPassword so a reader can decrypt a TGT (a \
        rotation by hand still works)",
    cost: "sign every Kerberos user in the realm out unannounced — use \
        \"Rotate and invalidate\" for that",
};

static SERVICE: Rotated = Rotated {
    setting: "krb5.serviceKeyRotationIntervalDays",
    development: "development mode, whose keys are made at every start (a \
        rotation by hand still works)",
    cost: "refuse every ticket already issued",
};

fn via_of(by: &Actor) -> &str {
    if by.via.is_empty() {
        "scheduler"
    } else {
        &by.via
    }
}
