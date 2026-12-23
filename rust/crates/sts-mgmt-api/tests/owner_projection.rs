// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What an owner is shown of a management answer.

use serde_json::json;
use sts_mgmt_api::gate::owner_projection;

#[test]
fn a_member_the_answer_lacks_is_left_out_and_not_null() {
    let group = json!({ "dn": "cn=crew", "cn": "crew", "members": [],
                        "memberCount": 0, "owners": [], "maxOwners": 25,
                        "rule": "groupOfNames" });
    let answer = json!({ "found": true, "group": group, "groups": ["others"],
                         "membersPaging": { "page": 1 } });
    assert_eq!(
        owner_projection("group", &answer),
        Some(json!({
            "found": true,
            "group": { "dn": "cn=crew", "cn": "crew", "members": [],
                       "memberCount": 0, "owners": [], "maxOwners": 25 },
            "membersPaging": { "page": 1 }
        }))
    );
    assert_eq!(
        owner_projection("group", &json!({ "found": false })),
        Some(json!({ "found": false, "group": null }))
    );
    let answer = json!({ "found": true, "identifier": "app",
                         "fields": { "appName": "App", "secret": "s" } });
    assert_eq!(
        owner_projection("application", &answer),
        Some(json!({ "found": true, "identifier": "app", "owners": [],
                     "fields": { "appName": "App" } }))
    );
}
