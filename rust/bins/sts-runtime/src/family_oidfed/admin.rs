// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OPENID FEDERATION ON `/admin-api` (`oidfed_api.ts`): the page's view and
//! the acts.
//!
//! **AN ACT ASKS OTHER ENTITIES BEFORE IT TAKES A TURN.** An entity may take
//! as long as it likes, so an act waits for what it asks outside every lock
//! and unit of work, the management API's turn given up meanwhile
//! ([`sts_core::unit::outside`]), and then decides over the register as it
//! stands, one act at a time. Nothing that has this family's turn takes the
//! management API's, so the two are always taken in one order.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_credentials::js::Object;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_oidfed::acts::{rotation_queued, Audit, Done, NotDone, Prepared};
use sts_oidfed::entity::Entity;
use sts_oidfed::federation_keys::ROTATE_NOW_JOB;
use sts_oidfed::view::{cut_history, LISTS};

use super::host::Here;
use super::Oidfed;
use crate::admin_families::views::with_protocol_endpoints;

const ACTOR: &str = "admin-api";
const VIA: &str = "api";

fn not_done(code: ErrorCode, why: impl Into<String>) -> NotDone {
    NotDone {
        code,
        message: why.into(),
        audit: None,
    }
}

impl Oidfed {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn administered(
        self: &Arc<Self>,
        asked: &Asked<'_>,
    ) -> Option<Answered> {
        let prefix = self.shared.deps.http.registry().current_prefix();
        let base = asked.base;
        let root = base.strip_suffix(prefix.as_str()).unwrap_or(base);
        let here = Here::new(self.clone(), root.to_string());
        let entity = Entity::of(here.clone(), &realm::current_id());
        if asked.action.is_empty() {
            if asked.operation_id != "getOidfed" {
                return None;
            }
            let body = self.drawn(&here, &entity, asked).await;
            return Some(Answered {
                status: 200,
                body: with_protocol_endpoints(body, asked),
                code: None,
            });
        }
        let mut body = asked.body.as_object().cloned().unwrap_or_default();
        body.insert("action".to_string(), json!(asked.action));
        Some(match Box::pin(self.act(&here, &entity, &body)).await {
            Ok(mut answer) => {
                answer.insert("ok".to_string(), json!(true));
                Answered {
                    status: 200,
                    body: Json::Object(answer),
                    code: None,
                }
            }
            Err(e) => {
                let code = Some(e.code.to_string());
                self.audited(e.audit.as_ref(), code.as_deref());
                Answered {
                    status: 400,
                    body: json!({ "ok": false, "errors": [e.message] }),
                    code: Some(e.code),
                }
            }
        })
    }

    async fn drawn(
        &self,
        here: &Here,
        entity: &Entity,
        asked: &Asked<'_>,
    ) -> Json {
        let id = entity.realm();
        let kept = self.caches.resolutions.all(id);
        let mut view = entity.view(&kept, &here.signing_alg(id)).await;
        let mut counts = Object::new();
        let mut paging = Object::new();
        for (member, name, noun) in LISTS {
            let rows = match view.remove(member) {
                Some(Json::Array(rows)) => rows,
                _ => Vec::new(),
            };
            let options = Options {
                name,
                noun,
                ..Options::default()
            };
            let page = Paging::of(asked.query, rows.len(), options);
            let mut shown = page.slice(&rows);
            if name == "subordinates" || name == "former" {
                shown.iter_mut().for_each(cut_history);
            }
            view.insert(member.to_string(), Json::Array(shown));
            counts.insert(member.to_string(), json!(rows.len()));
            paging.insert(member.to_string(), page.to_json());
        }
        view.insert("counts".to_string(), Json::Object(counts));
        view.insert("paging".to_string(), Json::Object(paging));
        if let Some(setup) = asked.setup {
            let settings = setup.page_settings("/admin/oidfed");
            view.insert("settings".to_string(), settings);
        }
        Json::Object(view)
    }

    async fn act(
        self: &Arc<Self>,
        here: &Arc<Here>,
        entity: &Entity,
        body: &Object,
    ) -> Result<Object, NotDone> {
        let prepared = sts_core::unit::outside(entity.prepare(body)).await;
        let prepared =
            prepared.map_err(|e| not_done(codes::STS_OIDFED_0050, e.why))??;
        // An act may wait for the realm's first key, which it reads.
        here.read_again();
        let turn = self.turn.clone().lock_owned().await;
        let done = self.decided(entity, body, &prepared);
        // To the end of the unit: what was written is read by the next act
        // once it is committed.
        sts_core::unit::hold(turn);
        let done = done?;
        if let Prepared::Crawled(got) = &prepared {
            super::jobs::left_out(&got.problems);
            self.caches.collections.clear(entity.realm());
        }
        match done.rotate {
            Some(emergency) => self.rotation(emergency),
            None => Ok(done.answer),
        }
    }

    fn decided(
        &self,
        entity: &Entity,
        body: &Object,
        prepared: &Prepared,
    ) -> Result<Done, NotDone> {
        let id = entity.realm();
        let mut done = entity.decide(body, prepared)?;
        if let Some(change) = &done.key_change {
            done.changes.extend(entity.key_event(change)?);
        }
        self.register.apply(id, &done.changes).map_err(|why| {
            tracing::error!(
                "{}oidfed: an act was not written: {why}",
                tag(codes::STS_OIDFED_0050)
            );
            not_done(
                codes::STS_OIDFED_0050,
                format!("the register was not written: {why}."),
            )
        })?;
        if done.forget {
            self.forget(id, None);
        }
        if let Some(change) = &done.key_change {
            self.keys.told(self, id, change);
        }
        self.audited(done.audit.as_ref(), None);
        Ok(done)
    }

    /// The rotation is the scheduler's, on one node.
    fn rotation(&self, emergency: bool) -> Result<Object, NotDone> {
        let id = realm::current_id();
        let reason = if emergency { "emergency" } else { "by hand" };
        let params = json!({ "emergency": emergency, "reason": reason });
        let scheduler = &self.shared.deps.scheduler;
        let by = sts_cluster::scheduler::By {
            actor: ACTOR,
            via: VIA,
            channel: "http",
        };
        scheduler
            .request_run(ROTATE_NOW_JOB, Some(&id), params, &by)
            .map(|queued| rotation_queued(&queued.run_id))
            .map_err(|e| not_done(e.error_code, e.why))
    }

    /// `audited()`.
    fn audited(&self, audit: Option<&Audit>, code: Option<&str>) {
        let Some(audit) = audit else {
            return;
        };
        let id = realm::current_id();
        self.shared.deps.audit.audit(&json!({
            "category": "admin", "action": audit.action, "actor": ACTOR,
            "target": audit.target,
            "outcome": if code.is_some() { "refused" } else { "success" },
            "errorCode": code.unwrap_or(""),
            "summary": format!(
                "{} (realm \"{id}\", via {VIA}).", audit.summary),
        }));
    }
}
