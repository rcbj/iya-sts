// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A PERSON SHARES, AND WHAT IS SHARED WITH THEM, on their own pages
//! (`portal/portal_shared.ts`). The person is the caller's token's, and
//! nothing else names them.

use serde_json::{json, Value as Json};
use sts_authn::ports::People as _;
use sts_core::errors::{codes, ErrorCode};
use sts_uma::js;
use sts_uma::permissions::Permission;
use sts_uma::properties::PROTOCOL;

use super::console::share_of;
use super::owner::Edited;
use super::stores::By;
use super::Uma;

const PER_PAGE: usize = 20;

// `paged()`: a page there is, whatever was asked for.
fn paged(rows: Vec<Json>, wanted: i64) -> (Vec<Json>, Json) {
    let total = rows.len();
    let pages = total.div_ceil(PER_PAGE).max(1);
    let page = usize::try_from(wanted).unwrap_or(1).clamp(1, pages);
    let shown = rows.into_iter().skip((page - 1) * PER_PAGE).take(PER_PAGE);
    (
        shown.collect(),
        json!({ "page": page, "pages": pages, "total": total }),
    )
}

impl Uma {
    fn or_subject(&self, subject: &str) -> String {
        match self.name_of(subject) {
            name if name.is_empty() => subject.to_string(),
            name => name,
        }
    }

    /// The person's subject, or `None` for nobody of this realm.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owner_of(&self, username: &str) -> Option<String> {
        let subject = self.shared.deps.people.subject_for_name(username);
        (!subject.is_empty()).then_some(subject)
    }

    /// `PortalShared.view()`, or the code of why it cannot be read.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sharing_of(
        &self,
        username: &str,
        page: i64,
    ) -> Result<Json, ErrorCode> {
        let owner = self.owner_of(username).ok_or(codes::STS_UMA_0310)?;
        let document = self.owner_document(&owner).map_err(|no| no.code)?;
        let shares = document["shares"].as_array();
        let resources = self.stores.resources_of(&owner).into_iter();
        let resources = resources.map(|row| {
            let id = js::member(&row, "_id");
            let its = shares.into_iter().flatten();
            let its: Vec<&Json> =
                its.filter(|share| share["resourceId"] == id).collect();
            json!({
                "id": id, "name": js::member(&row, "name"),
                "type": js::member(&row, "type"),
                "resourceServer": js::member(&row, "resourceServer"),
                "scopes": js::list(row.get("resource_scopes")),
                "shares": its,
            })
        });
        let (rows, paging) = paged(resources.collect(), page);
        let pending = self.stores.pending_of(&owner).into_iter();
        let pending = pending.map(|row| {
            let party = js::member(&row, "requestingParty");
            let asked = Permission::of(row.get("permissions"));
            json!({
                "id": js::member(&row, "id"),
                "client": js::member(&row, "client"),
                "requestingParty": self.or_subject(&party),
                "permissions": asked.iter().map(Permission::to_json)
                    .collect::<Vec<_>>(),
                "expiresAt": js::number(row.get("expiresAt")),
            })
        });
        let settings = &self.shared.deps.settings;
        let has_policies = settings.value_of("xacml.enabled").as_bool();
        Ok(json!({
            "ok": true, "enabled": self.enabled(), "resources": rows,
            "paging": paging, "custom": document["custom"],
            "pending": pending.collect::<Vec<_>>(),
            "alfaEditing": document["alfaEditing"] == true && has_policies,
            "alfa": document["alfa"], "version": document["version"],
            "recipients": ["person", "group", "realm", "claim"],
        }))
    }

    /// `PortalShared.withMe()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn shared_with(&self, username: &str, page: i64) -> Json {
        let held = self.owner_of(username).map(|party| {
            let mut held = self.stores.rpts_by(By::Party(&party));
            let now = self.stores.now();
            held.retain(|rpt| {
                let until = js::number(rpt.get("exp"));
                until <= 0 || until > now
            });
            held
        });
        let mut rows = Vec::new();
        for rpt in held.unwrap_or_default() {
            for one in Permission::of(rpt.get("permissions")) {
                let resource = self.stores.resource(&one.resource);
                let resource = resource.unwrap_or_default();
                let owner = js::member(&resource, "owner");
                rows.push(json!({
                    "resourceId": one.resource,
                    "name": js::member(&resource, "name"),
                    "resourceServer": js::member(&rpt, "resourceServer"),
                    "owner": self.or_subject(&owner), "scopes": one.scopes,
                    "client": js::member(&rpt, "client"),
                    "expiresAt": js::number(rpt.get("exp")),
                }));
            }
        }
        let (rows, paging) = paged(rows, page);
        json!({ "ok": true, "rows": rows, "paging": paging })
    }

    /// What `PortalShared.act()` does, and records of it.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn act_on_sharing(
        &self,
        username: &str,
        owner: &str,
        body: &Json,
    ) -> Edited {
        let said = |name: &str| js::member(body, name);
        let action = said("action");
        let (done, kind, did) = match action.as_str() {
            "share" => (
                self.share(owner, &share_of(body)),
                "uma.share.add",
                "shared a resource",
            ),
            "unshare" => (
                self.unshare(owner, &said("share")),
                "uma.share.remove",
                "removed a share",
            ),
            "approve" => (
                self.answer_pending(owner, &said("pending"), true),
                "uma.approval.answer",
                "approved a waiting request",
            ),
            "refuse" => (
                self.answer_pending(owner, &said("pending"), false),
                "uma.approval.answer",
                "refused a waiting request",
            ),
            _ => (
                self.set_alfa(owner, &said("alfa")),
                "uma.policy.alfa",
                "rewrote their sharing policy as ALFA",
            ),
        };
        let done = done?;
        let revoked = js::number(done.get("revoked"));
        let told = match revoked {
            0 => String::new(),
            n => format!("; {n} RPT(s) revoked"),
        };
        let target = match js::member(&done["share"], "resourceId") {
            id if id.is_empty() => owner.to_string(),
            id => id,
        };
        self.audit(json!({
            "action": kind, "actor": username, "protocol": PROTOCOL,
            "target": target, "summary": format!("{username} {did}{told}."),
            "detail": { "owner": owner, "revoked": revoked,
                        "share": js::member(&done["share"], "id") },
        }));
        Ok(done)
    }
}
