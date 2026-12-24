// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DELEGATED PERMISSIONS AS THEY ARE CONFIGURED:
//! `GET /admin-api/permissions` (`permissionsView()`) and
//! `GET /admin-api/permissions/groups` (`permissionGroupsView()`).

use serde_json::{json, Value as Json};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_registers::app_permissions::groups;

use super::views::{text_of, Views};

/// One list's page: its rows and what is said of the paging.
fn paged(
    asked: &Asked<'_>,
    rows: &Json,
    name: &str,
    noun: &str,
) -> (Vec<Json>, Json) {
    let rows = rows.as_array().map_or(&[][..], Vec::as_slice);
    let paging = Paging::of(
        asked.query,
        rows.len(),
        Options {
            name,
            noun,
            ..Options::default()
        },
    );
    (paging.slice(rows), paging.to_json())
}

/// `clusterSummary()`: the counts of a group and not its rows.
fn summary(group: &Json) -> Json {
    json!({ "key": group["key"], "members": group["members"],
            "counts": group["counts"] })
}

impl Views {
    /// The register and the picture of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn permissions_json(&self) -> Json {
        let mut register = self.app_permissions.register();
        let grants = register["grants"].as_array();
        let drawn = groups::graph(grants.map_or(&[], Vec::as_slice));
        register["graph"] = drawn;
        register
    }

    /// The groups a grant joins, or the one `application` is in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn permission_groups_json(&self, asked: &Asked<'_>) -> Json {
        let found = groups::clusters(&self.app_permissions.register());
        let named = text_of(asked.query, "application");
        let named = sts_registers::js::trim(&named);
        if named.is_empty() {
            let all = &found["clusters"];
            let (shown, paging) = paged(asked, all, "groups", "groups");
            return json!({
                "application": null,
                "groups": shown.iter().map(summary).collect::<Vec<_>>(),
                "counts": found["counts"], "paging": paging,
            });
        }
        let group = groups::cluster_for(&found, named);
        let rows = |member: &str| {
            group.map_or(Json::Null, |group| group[member].clone())
        };
        let all = rows("grants");
        let (grants, grants_paging) =
            paged(asked, &all, "groupGrants", "grants");
        let (permissions, permissions_paging) = paged(
            asked,
            &rows("permissions"),
            "groupPermissions",
            "permissions",
        );
        json!({
            "application": named,
            "group": group.map(summary),
            "grants": grants, "grantsPaging": grants_paging,
            "permissions": permissions,
            "permissionsPaging": permissions_paging,
            "graph": groups::graph(
                all.as_array().map_or(&[], Vec::as_slice)),
            "counts": found["counts"],
        })
    }
}
