// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The status of the credentials this realm issued, as an administrator
//! reads and changes it (`admin-ui/vc_status_admin.ts`).

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_oid4vc::js;
use sts_oid4vc::status::{
    bitstring_uri, lifetime_s, name_of, tsl_uri, ttl_s, NotChanged,
    AGGREGATION_PATH, LIST_SIZE, PURPOSES, TSL_BITS,
};
use sts_oid4vc::status_codec::status;

use super::Vc;
use crate::admin_families::finish;

const VIA: &str = "the management API at /admin-api/vc-status";

fn done(body: Json) -> Answered {
    Answered {
        status: 200,
        body,
        code: None,
    }
}

fn no(why: String) -> Answered {
    Answered {
        status: 400,
        body: json!({ "ok": false, "errors": [why] }),
        code: Some(codes::STS_VC_0082),
    }
}

/// `String(b.idx).trim()`, and empty for none.
fn index_of(body: &Json) -> String {
    let given = match body.get("idx") {
        None => String::new(),
        Some(one) => sts_oauth::js::string_of(Some(one)),
    };
    given.trim_matches(js::is_space).to_string()
}

fn published(purpose: &str) -> Answered {
    if !PURPOSES.contains(&purpose) {
        return no(format!(
            "Name the list to publish: purpose is one of {}.",
            PURPOSES.join(", ")
        ));
    }
    done(json!({
        "ok": true, "purpose": purpose, "published": true,
        "message": format!(
            "The {purpose} Bitstring Status List is computed on every read, \
             so it already carries every status set here: the next fetch of \
             it serves them, signed afresh."
        ),
    }))
}

impl Vc {
    /// `GET /admin-api/vc-status`: `statusView()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn status_view(&self, asked: &Asked<'_>) -> Answered {
        let settings = &*self.shared.deps.settings;
        let statuses = self.statuses();
        let (counts, live) = statuses.live();
        let options = Options {
            noun: "credentials",
            ..Options::default()
        };
        let paging = Paging::of(asked.query, counts.allocated, options);
        let rows: Vec<Json> = paging
            .slice(&live)
            .into_iter()
            .filter_map(|(idx, _)| statuses.row_view(idx))
            .collect();
        let base = asked.base;
        done(json!({
            "size": LIST_SIZE, "bits": TSL_BITS,
            "tokenStatusList": tsl_uri(base),
            "aggregation": format!("{base}{AGGREGATION_PATH}"),
            "bitstring": PURPOSES.map(|one| bitstring_uri(base, one)),
            "ttlS": ttl_s(settings), "lifetimeS": lifetime_s(settings),
            "allocated": counts.allocated, "valid": counts.valid,
            "invalid": counts.invalid, "suspended": counts.suspended,
            "rows": rows, "rowsPaging": paging.to_json(),
        }))
    }

    /// `POST /admin-api/vc-status/{action}`: `statusAction()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn status_action(&self, asked: &Asked<'_>) -> Answered {
        let (action, body) = (asked.action, asked.body);
        let wanted = match action {
            "suspend" => status::SUSPENDED,
            "reinstate" => status::VALID,
            "revoke" => status::INVALID,
            "publish" => return published(&js::or_empty(body.get("purpose"))),
            other => {
                return no(format!(
                    "Unknown action \"{other}\". The four are: suspend, \
                     reinstate, revoke, publish."
                ))
            }
        };
        let idx = index_of(body);
        if idx.is_empty() || !idx.bytes().all(|one| one.is_ascii_digit()) {
            return no(
                "Name a status-list index, as the list gives it.".to_string()
            );
        }
        let statuses = self.statuses();
        let now = statuses.status_at(&idx);
        if action == "reinstate" && now != status::SUSPENDED {
            return no(format!(
                "Only a SUSPENDED credential can be reinstated; index {idx} \
                 is {}.",
                name_of(now)
            ));
        }
        let not = format!("Index {idx} was not changed: ");
        let refused = |status, code, why: &str| Answered {
            status,
            body: json!({ "ok": false, "errors": [format!("{not}{why}")] }),
            code: Some(code),
        };
        match finish(statuses.change(&idx, wanted, VIA, &self.once)) {
            Ok(()) => done(json!({
                "ok": true, "idx": idx.parse::<u64>().unwrap_or_default(),
                "status": name_of(wanted),
                "message": format!(
                    "Status-list index {idx} is now {}. Verifiers see it \
                     when they next fetch the list.",
                    name_of(wanted)
                ),
            })),
            Err(NotChanged::Raced) => refused(
                409,
                codes::STS_VC_0197,
                "somebody else changed it at the same moment. Read it again.",
            ),
            Err(NotChanged::Store(why)) => {
                tracing::warn!("vc_status: index {idx}: {why}");
                refused(
                    503,
                    codes::STS_VC_0198,
                    "the change could not be recorded. Try again.",
                )
            }
            Err(NotChanged::Revoked) => {
                no(format!("{not}the credential is revoked, which is final."))
            }
            Err(NotChanged::Unchanged) => no(format!(
                "{not}it is not a live credential here, it is already {}, \
                 or it is INVALID, which is final.",
                name_of(now)
            )),
        }
    }
}
